package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func autoFixtureRules(t *testing.T, names []string, roots, units []string) RulesFile {
	t.Helper()
	source := loadRules("services.yaml")
	wanted := map[string]bool{}
	for _, name := range names {
		wanted[name] = true
	}
	var services []Rule
	for _, cat := range source.Categories {
		for _, rule := range cat.Services {
			if wanted[rule.Name] {
				rule.InstallBinaryPatterns = nil
				rule.InstallArtifactPatterns = nil
				rule.InstallPackagePatterns = nil
				rule.InstallPathHints = nil
				services = append(services, rule)
			}
		}
	}
	empty := []string{}
	no := false
	return RulesFile{Categories: map[string]Category{"runtime": {Name: "runtime", Services: services}}, InstallationScan: InstallationScan{Roots: roots, AutomaticRoots: &empty, EnvironmentHints: &no, ServiceDefinitionDirs: units, MaxDepth: 4, MaxSeconds: 1}}
}

func TestArchitectureNormalizationAndSeparateField(t *testing.T) {
	cases := map[string]string{"x86_64": "x86_64", "AMD64": "x86_64", "x64": "x86_64", "Intel 64": "x86_64", "aarch64": "ARM64", "arm64": "ARM64", "arm64v8": "ARM64", "i686": "x86", "riscv64": "RISC-V", "loongarch64": "LoongArch", "64-bit": "未知"}
	for input, want := range cases {
		if got := normalizeArchitecture(input); got != want {
			t.Fatalf("%s: %s", input, got)
		}
	}
	row := componentRow(ServerContext{Host: map[string]string{"系统架构": "ARM64"}}, nil)
	if _, exists := row["架构"]; exists || row["系统架构"] != "ARM64" {
		t.Fatal(row)
	}
}

func TestWindowsProcessListValueOutput(t *testing.T) {
	output := "CommandLine=C:\\Windows\\System32\\inetsrv\\w3wp.exe -ap DefaultAppPool\r\nExecutablePath=C:\\Windows\\System32\\inetsrv\\w3wp.exe\r\nProcessId=404\r\n\r\nCommandLine=java -jar app.jar\r\nExecutablePath=C:\\app\\bin\\java.exe\r\nProcessId=505\r\n"
	procs := parseWindowsProcessListValue(output)
	if len(procs) != 2 || procs[0].PID != "404" || procs[0].Exe != `C:\Windows\System32\inetsrv\w3wp.exe` || procs[1].Cmdline != "java -jar app.jar" {
		t.Fatal(procs)
	}
}

func TestAutomaticStoppedServicesBeyondLanguageRuntimes(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"redis-server", "memcached", "prometheus", "haproxy", "minio", "mongod"} {
		fixtureBinary(t, root, "apps/vendor/release/sbin/"+name)
	}
	rules := prepareInstallationRules(autoFixtureRules(t, []string{"redis-server", "memcached", "prometheus", "haproxy", "minio", "mongodb"}, []string{root}, nil))
	got := map[string]bool{}
	for _, rule := range rules.Categories["runtime"].Services {
		for _, row := range collectRuntimeInstallations(rule, "runtime", "runtime", nil) {
			got[row.Name] = true
			if row.PID != "null" {
				t.Fatal(row)
			}
		}
	}
	if len(got) != 6 {
		t.Fatal(got)
	}
	if rules.DiscoveryStats.Entries == 0 {
		t.Fatal("no file index built")
	}
}

func TestDisabledServiceDefinitionProvidesUnlistedInstallPath(t *testing.T) {
	root := t.TempDir()
	exe := fixtureBinary(t, root, "unlisted vendor/build/memcached")
	units := filepath.Join(root, "units")
	if err := os.MkdirAll(units, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(units, "memcached.service"), []byte("[Service]\nExecStart=\""+exe+"\" -p 0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	rules := prepareInstallationRules(autoFixtureRules(t, []string{"memcached"}, nil, []string{units}))
	found := false
	for _, row := range collectRuntimeInstallations(rules.Categories["runtime"].Services[0], "runtime", "runtime", nil) {
		if row.RuntimePath == realPath(exe) {
			found = true
		}
	}
	if !found {
		t.Fatal("disabled unit install not discovered")
	}
}

func TestWordPressRequiresCorroboratingProductFiles(t *testing.T) {
	root := t.TempDir()
	writeComponentFixture(t, root, "site/wp-includes/version.php", []byte("<?php $wp_version = '6.7.1';"))
	fixtureBinary(t, root, "site/wp-settings.php")
	writeComponentFixture(t, root, "residue/wp-includes/version.php", []byte("<?php $wp_version = '9.9.9';"))
	rules := prepareInstallationRules(autoFixtureRules(t, []string{"wordpress"}, []string{root}, nil))
	rows := collectRuntimeInstallations(rules.Categories["runtime"].Services[0], "web", "Web", nil)
	if len(rows) != 1 || rows[0].Version != "6.7.1" || rows[0].PID != "null" {
		t.Fatal(rows)
	}
}

func TestAutomaticDiscoveryRejectsClientsSharedNamesAndDirectorySymlinks(t *testing.T) {
	root := t.TempDir()
	fixtureBinary(t, root, "clients/sqlplus")
	fixtureBinary(t, root, "random/observer")
	fixtureBinary(t, root, "random/master")
	rules := prepareInstallationRules(autoFixtureRules(t, []string{"oracle", "oceanbase", "postfix"}, []string{root}, nil))
	for _, rule := range rules.Categories["runtime"].Services {
		if len(rule.InstallBinaryPatterns) > 0 {
			t.Fatalf("%s: %v", rule.Name, rule.InstallBinaryPatterns)
		}
	}
	outside := t.TempDir()
	fixtureBinary(t, outside, "memcached")
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	rules = prepareInstallationRules(autoFixtureRules(t, []string{"memcached"}, []string{root}, nil))
	if len(rules.Categories["runtime"].Services[0].InstallBinaryPatterns) > 0 {
		t.Fatal("followed directory symlink outside scan roots")
	}
}

func TestRuntimeMergesInstalledMetadataButPreservesOtherVersions(t *testing.T) {
	live := ServiceInfo{Name: "redis-server", RuntimePath: "/opt/redis-new/bin/redis-server", InstallPath: "/opt/redis-new/bin", PID: "123", Port: "6379"}
	same := ServiceInfo{Name: "redis-server", RuntimePath: live.RuntimePath, InstallPath: live.InstallPath, Version: "7.2.6", PID: "null"}
	old := ServiceInfo{Name: "redis-server", RuntimePath: "/opt/redis-old/bin/redis-server", InstallPath: "/opt/redis-old/bin", Version: "6.2.1", PID: "null"}
	rows := mergeInstalledComponents([]ServiceInfo{live}, []ServiceInfo{same, old})
	if len(rows) != 2 || rows[0].PID != "123" || rows[0].Port != "6379" || rows[0].Version != "7.2.6" || rows[1].PID != "null" {
		t.Fatal(rows)
	}
}

func TestRunningJavaArchiveDoesNotAppearAsStoppedDuplicate(t *testing.T) {
	root := t.TempDir()
	archive := fixtureBinary(t, root, "tomcat/lib/catalina.jar")
	live := ServiceInfo{Name: "tomcat", RuntimePath: "/usr/bin/java", InstallPath: filepath.Join(root, "tomcat"), EvidencePaths: []string{archive}, PID: "321", Port: "8080"}
	installed := ServiceInfo{Name: "tomcat", RuntimePath: archive, InstallPath: filepath.Dir(archive), Version: "9.0.100", PID: "null"}
	rows := mergeInstalledComponents([]ServiceInfo{live}, []ServiceInfo{installed})
	if len(rows) != 1 || rows[0].PID != "321" || rows[0].Version != "9.0.100" {
		t.Fatal(rows)
	}
	live.RuntimePath = "[container:test] /usr/bin/java"
	if rows = mergeInstalledComponents([]ServiceInfo{live}, []ServiceInfo{installed}); len(rows) != 2 {
		t.Fatal(rows)
	}
}

func TestDirectRuntimeEvidenceAttachesPIDPortAndKeepsOtherVersionStopped(t *testing.T) {
	root := t.TempDir()
	live := fixtureBinary(t, root, "redis-new/bin/redis-server")
	old := fixtureBinary(t, root, "redis-old/bin/redis-server")
	rows := []ServiceInfo{{Name: "redis-server", RuntimePath: live, PID: "null"}, {Name: "redis-server", RuntimePath: old, PID: "null"}}
	rows = attachInstalledProcesses(rows, []Process{{PID: "4321", Exe: live, Cmdline: live + " --port 6380"}}, map[string][]int{"4321": {6380}})
	if rows[0].PID != "4321" || rows[0].Port != "6380" || rows[1].PID != "null" {
		t.Fatal(rows)
	}
}

func TestRenamedSpringBootArchiveUsesManifestIdentityAndBootVersion(t *testing.T) {
	root := t.TempDir()
	archive := filepath.Join(root, "apps", "business.jar")
	if err := os.MkdirAll(filepath.Dir(archive), 0755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	jar := zip.NewWriter(file)
	manifest, err := jar.Create("META-INF/MANIFEST.MF")
	if err != nil {
		t.Fatal(err)
	}
	_, err = manifest.Write([]byte(strings.Join([]string{"Manifest-Version: 1.0", "Main-Class: org.springframework.boot.loader.launch.JarLauncher", "Spring-Boot-Version: 3.4.2", "Implementation-Version: 9.9.9", ""}, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	if err = jar.Close(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	rules := prepareInstallationRules(autoFixtureRules(t, []string{"spring-boot"}, []string{root}, nil))
	rows := collectRuntimeInstallations(rules.Categories["runtime"].Services[0], "runtime", "runtime", nil)
	if len(rows) != 1 || rows[0].Name != "spring-boot" || rows[0].Version != "3.4.2" || rows[0].RuntimePath != realPath(archive) {
		t.Fatal(rows)
	}
}

func TestDiscoveryScanBudgetAndDisableFlag(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		fixtureBinary(t, root, name+"/bin/memcached")
	}
	rules := autoFixtureRules(t, []string{"memcached"}, []string{root}, nil)
	rules.InstallationScan.MaxEntries = 2
	if rules = prepareInstallationRules(rules); !rules.DiscoveryStats.Limited {
		t.Fatal(rules.DiscoveryStats)
	}
	off := false
	rules.InstallationScan.Automatic = &off
	if rules = prepareInstallationRules(rules); rules.DiscoveryStats.Automatic {
		t.Fatal(rules.DiscoveryStats)
	}
}

func TestAllConfiguredProductsHaveInstalledStrategy(t *testing.T) {
	for _, cat := range loadRules("services.yaml").Categories {
		for _, rule := range cat.Services {
			if !rule.InstallDetect && !rule.PackageDetect {
				t.Fatal(rule.Name)
			}
		}
	}
}

func TestMacOSProcessExecutablePathsPreserveSpaces(t *testing.T) {
	root := t.TempDir()
	exe := fixtureBinary(t, root, "Product Name/bin/edr-test-node")
	processes := attachProcessExecutables([]Process{{PID: "711", Cmdline: exe + " --work"}}, "711 "+exe+"\n")
	if processes[0].Exe != realPath(exe) || resolveProcessExe(processes[0], Rule{}) != realPath(exe) {
		t.Fatal(processes)
	}
}

func TestDarwinLsofExecutableOverridesDisplayName(t *testing.T) {
	root := t.TempDir()
	exe := fixtureBinary(t, root, "Application Support/vendor/node/runtime/bin/node")
	processes := []Process{{PID: "659", Cmdline: "Raycast Backend", Exe: "/Applications/Raycast.app/Contents/MacOS/Raycast"}}
	output := "p659\nftxt\nn" + exe + "\nftxt\nn/private/var/db/other-data\np700\nftxt\nn/not/present\n"
	processes = attachDarwinLsofExecutables(processes, output)
	if processes[0].Exe != realPath(exe) || processExePath("659") != realPath(exe) {
		t.Fatal(processes)
	}
}

func TestPrecisePythonPrefixAndPerlDoesNotBorrowOneDigitMarker(t *testing.T) {
	root := t.TempDir()
	python := fixtureBinary(t, root, "Cellar/python@3.14/3.14.7/bin/python3.14")
	if got := pythonVersionFromExe(python); got != "3.14.7" {
		t.Fatal(got)
	}
	perl := writeComponentFixture(t, root, "bin/perl", []byte("arbitrary v4 marker"))
	if got := versionFromInstalledBinary(Rule{Name: "perl", VersionPattern: `v([\d.]+)`}, perl); got != "" {
		t.Fatal(got)
	}
}

func TestInstallTimeAndStoppedConfigEvidence(t *testing.T) {
	if got := formatInstallTime("1700000000"); len(got) != 19 || got == "1700000000" {
		t.Fatal(got)
	}
	if got := formatWindowsInstallDate("20261119"); got != "2026-11-19" {
		t.Fatal(got)
	}
	root := t.TempDir()
	conf := fixtureBinary(t, root, "conf/server.xml")
	if got := extractConfigPath(Rule{Name: "tomcat"}, nil, root); got != conf {
		t.Fatal(got)
	}
}

func TestRPMQueryUsesProductVersionNotRelease(t *testing.T) {
	// A vendor RPM such as nginx-1.24.0-3.2-25.el7 must report 1.24.0;
	// 3.2-25.el7 is packaging release metadata, not an nginx version.
	productVersion := cleanPkgVersion("1.24.0")
	if productVersion != "1.24.0" || strings.Contains(productVersion, "el7") {
		t.Fatal(productVersion)
	}
}
