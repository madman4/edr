package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

func fixtureBinary(t *testing.T, root, rel string) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fixture, never execute"), 0644); err != nil {
		t.Fatal(err)
	}
	// Prevent package-owner queries on fixtures, including during Linux testing.
	osPkgCache[realPath(path)] = pkgMeta{}
	return path
}

func fixtureRule(root string) Rule {
	return Rule{Name: "php", InstallDetect: true,
		InstallBinaryNames:     []string{"edr-fixture-not-in-path"},
		InstallBinaryPatterns:  []string{filepath.Join(root, "*", "bin", "php*")},
		InstallBinaryRegex:     `php(?:[0-9]+(?:\.[0-9]+)*)?`,
		InstallPackagePatterns: []string{`php[0-9.]+-cli`}}
}

func TestUnknownVersionMultipleInstallations(t *testing.T) {
	root := t.TempDir()
	rule := fixtureRule(root)
	fixtureBinary(t, root, "old/bin/php")
	fixtureBinary(t, root, "new/bin/php")
	rows := collectRuntimeInstallations(rule, "runtime", "runtime", nil)
	if len(rows) != 2 {
		t.Fatalf("got %d rows", len(rows))
	}
	for _, row := range rows {
		if row.PID != "null" || row.Version != "" {
			t.Fatalf("unexpected %+v", row)
		}
	}
}

func TestSymlinkAndConfigExclusion(t *testing.T) {
	root := t.TempDir()
	rule := fixtureRule(root)
	exe := fixtureBinary(t, root, "old/bin/php")
	if err := os.Symlink(exe, filepath.Join(filepath.Dir(exe), "php8.4")); err != nil {
		t.Fatal(err)
	}
	fixtureBinary(t, root, "old/bin/php-config")
	fixtureBinary(t, root, "old/bin/php-fpm")
	if rows := collectRuntimeInstallations(rule, "runtime", "runtime", nil); len(rows) != 1 {
		t.Fatalf("%+v", rows)
	}
}

func TestEmptyDirectoryAndUnsetEnvironment(t *testing.T) {
	root := t.TempDir()
	rule := fixtureRule(root)
	if err := os.MkdirAll(filepath.Join(root, "empty", "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	rule.InstallPathHints = []string{root}
	if rows := collectRuntimeInstallations(rule, "runtime", "runtime", nil); len(rows) != 0 {
		t.Fatal(rows)
	}
	t.Setenv("EDR_TEST_ROOT", "")
	if paths := boundedInstallGlob("${EDR_TEST_ROOT}/bin/sh"); len(paths) != 0 {
		t.Fatal(paths)
	}
}

func TestPathAndEnvironmentDiscovery(t *testing.T) {
	root := t.TempDir()
	exe := fixtureBinary(t, root, "custom/bin/php8.5")
	rule := fixtureRule(root)
	rule.InstallBinaryPatterns = []string{filepath.Join(root, "missing")}
	rule.InstallBinaryNames = []string{"php8.5"}
	t.Setenv("PATH", filepath.Dir(exe))
	paths := installedBinaryCandidates(rule)
	if len(paths) != 1 || paths[0] != realPath(exe) {
		t.Fatal(paths)
	}
	rule.InstallBinaryNames = []string{"edr-fixture-not-in-path"}
	rule.InstallBinaryPatterns = []string{"${EDR_TEST_ROOT}/bin/php*"}
	t.Setenv("EDR_TEST_ROOT", filepath.Dir(filepath.Dir(exe)))
	paths = installedBinaryCandidates(rule)
	if len(paths) != 1 || paths[0] != realPath(exe) {
		t.Fatal(paths)
	}
}

func TestPackageFallbackAndOwnership(t *testing.T) {
	root := t.TempDir()
	rule := fixtureRule(root)
	packages := []pkgMeta{{Name: "php8.4-cli", Version: "8.4.1", Path: "package:dpkg:php8.4-cli"}, {Name: "php8.4-dev", Version: "8.4.1", Path: "package:dpkg:php8.4-dev"}}
	if rows := collectRuntimeInstallations(rule, "runtime", "runtime", packages); len(rows) != 1 {
		t.Fatal(rows)
	}
	exe := fixtureBinary(t, root, "custom/bin/php")
	osPkgCache[realPath(exe)] = packages[0]
	if rows := collectRuntimeInstallations(rule, "runtime", "runtime", packages); len(rows) != 1 {
		t.Fatal(rows)
	}
}

func TestMergeRunningAndInstalled(t *testing.T) {
	running := ServiceInfo{Name: "php", RuntimePath: "/opt/new/bin/php", Version: "8.4", PID: "123"}
	old := ServiceInfo{Name: "php", RuntimePath: "/opt/old/bin/php", Version: "7.4", PID: "null"}
	same := ServiceInfo{Name: "php", RuntimePath: running.RuntimePath, PID: "null"}
	rows := mergeInstalledComponents([]ServiceInfo{running}, []ServiceInfo{old, same})
	if len(rows) != 2 || rows[0].PID != "123" {
		t.Fatal(rows)
	}
	container := ServiceInfo{Name: "php", RuntimePath: "[docker:demo] /opt/old/bin/php", PID: "124"}
	if rows = mergeInstalledComponents([]ServiceInfo{container}, []ServiceInfo{old}); len(rows) != 2 {
		t.Fatal(rows)
	}
}

func TestCandidateLimit(t *testing.T) {
	root := t.TempDir()
	rule := fixtureRule(root)
	for i := 0; i < maxInstallCandidates+5; i++ {
		fixtureBinary(t, root, filepath.Join("v"+strconv.Itoa(i), "bin", "php"))
	}
	if rows := installedBinaryCandidates(rule); len(rows) != maxInstallCandidates {
		t.Fatalf("%d", len(rows))
	}
}

func TestRulesSynchronized(t *testing.T) {
	root, err := os.ReadFile("../rules/services.yaml")
	if err != nil {
		t.Fatal(err)
	}
	local, err := os.ReadFile("services.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(root) != string(local) || string(local) != string(embeddedRulesYAML) {
		t.Fatal("rule copies differ")
	}
	required := map[string]bool{"php": false, "php-fpm": false, "python": false, "java": false, "go": false, "node": false, "dotnet": false, "ruby": false, "perl": false, "gunicorn": false, "uwsgi": false}
	for _, cat := range loadRules("services.yaml").Categories {
		for _, rule := range cat.Services {
			if _, ok := required[rule.Name]; !ok {
				continue
			}
			if !rule.InstallDetect || len(rule.InstallBinaryPatterns) == 0 {
				t.Fatal(rule.Name)
			}
			if _, err := regexp.Compile(rule.InstallBinaryRegex); err != nil {
				t.Fatal(err)
			}
			for _, pattern := range rule.InstallPackagePatterns {
				if _, err := regexp.Compile(pattern); err != nil {
					t.Fatal(err)
				}
			}
			required[rule.Name] = true
		}
	}
	for name, found := range required {
		if !found {
			t.Fatal(name)
		}
	}
}

func TestReadOnlyLanguageVersionExtraction(t *testing.T) {
	for _, name := range []string{"php", "java", "go", "python"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			exe := fixtureBinary(t, root, "bin/"+name)
			expected := ""
			switch name {
			case "php":
				if err := os.WriteFile(exe, []byte("fixture PHP 8.4.2 fixture"), 0644); err != nil {
					t.Fatal(err)
				}
				expected = "8.4.2"
			case "java":
				fixtureBinary(t, root, "release")
				if err := os.WriteFile(filepath.Join(root, "release"), []byte("JAVA_VERSION=\"21.0.2\""), 0644); err != nil {
					t.Fatal(err)
				}
				expected = "21.0.2"
			case "go":
				if err := os.WriteFile(filepath.Join(root, "VERSION"), []byte("go1.24.1\n"), 0644); err != nil {
					t.Fatal(err)
				}
				expected = "1.24.1"
			case "python":
				header := fixtureBinary(t, root, "include/python3.12/patchlevel.h")
				if err := os.WriteFile(header, []byte("#define PY_VERSION \"3.12.3\""), 0644); err != nil {
					t.Fatal(err)
				}
				expected = "3.12.3"
			}
			if got := versionFromInstalledBinary(Rule{Name: name}, exe); got != expected {
				t.Fatalf("got %q want %q", got, expected)
			}
		})
	}
}

func TestCustomInstallRootsWithoutRunningProcesses(t *testing.T) {
	root := t.TempDir()
	fixtureBinary(t, root, "team/php84/bin/php")
	fixtureBinary(t, root, "team/jdk21/bin/java")
	fixtureBinary(t, root, "team/nginx/sbin/nginx")
	originals := loadRules("services.yaml")
	var selected []Rule
	for _, cat := range originals.Categories {
		for _, rule := range cat.Services {
			if rule.Name == "php" || rule.Name == "java" || rule.Name == "nginx" {
				rule.InstallBinaryPatterns = nil
				rule.InstallPathHints = nil
				rule.InstallBinaryNames = []string{"edr-missing"}
				rule.InstallPackagePatterns = nil
				selected = append(selected, rule)
			}
		}
	}
	rules := RulesFile{InstallationScan: InstallationScan{Roots: []string{root}}, Categories: map[string]Category{"runtime": {Services: selected}}}
	expanded := withInstallRoots(rules)
	got := map[string]bool{}
	for _, rule := range expanded.Categories["runtime"].Services {
		for _, row := range collectRuntimeInstallations(rule, "runtime", "runtime", nil) {
			got[row.Name] = true
			if row.PID != "null" {
				t.Fatal(row)
			}
		}
	}
	for _, name := range []string{"php", "java", "nginx"} {
		if !got[name] {
			t.Fatal(name)
		}
	}
	for _, rule := range rules.Categories["runtime"].Services {
		if len(rule.InstallBinaryPatterns) != 0 {
			t.Fatal("input rules mutated")
		}
	}
}

func TestInstallRootDepthAndResidualDirectory(t *testing.T) {
	root := t.TempDir()
	fixtureBinary(t, root, "one/two/three/bin/php")
	if err := os.MkdirAll(filepath.Join(root, "empty", "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	rule := Rule{Name: "php", InstallDetect: true, InstallBinaryNames: []string{"edr-missing"}, InstallRelativePatterns: []string{"bin/php", "../outside/php"}}
	expanded := withInstallRoots(RulesFile{InstallationScan: InstallationScan{Roots: []string{root}}, Categories: map[string]Category{"runtime": {Services: []Rule{rule}}}})
	if rows := installedBinaryCandidates(expanded.Categories["runtime"].Services[0]); len(rows) != 0 {
		t.Fatal(rows)
	}
}

func TestPackageVariantsForStoppedServices(t *testing.T) {
	rules := loadRules("services.yaml")
	packages := []pkgMeta{{Name: "libapache2-mod-php8.4", Version: "8.4.3", Path: "package:dpkg:libapache2-mod-php8.4"}, {Name: "java-21-amazon-corretto-headless", Version: "21.0.5", Path: "package:rpm:java-21-amazon-corretto-headless"}, {Name: "openjdk-21-jdk-headless", Version: "21.0.5", Path: "package:dpkg:openjdk-21-jdk-headless"}, {Name: "nginx1.26", Version: "1.26.2", Path: "package:rpm:nginx1.26"}, {Name: "php8.4-dev", Version: "8.4.3", Path: "package:dpkg:php8.4-dev"}}
	counts := map[string]int{"php": 1, "java": 2, "nginx": 1}
	for _, cat := range rules.Categories {
		for _, rule := range cat.Services {
			count, ok := counts[rule.Name]
			if !ok {
				continue
			}
			rule.InstallBinaryPatterns = nil
			rule.InstallPathHints = nil
			rule.InstallBinaryNames = []string{"edr-missing"}
			if rows := collectRuntimeInstallations(rule, "runtime", "runtime", packages); len(rows) != count {
				t.Fatalf("%s: %v", rule.Name, rows)
			}
		}
	}
}

func TestVersionedCollectorAndOutputVersion(t *testing.T) {
	for _, cmd := range []string{"python3 /tmp/collect_server_info_v1.5.0_20261119.py -f json", "/tmp/collect-linux-amd64_v1.5.0_20261119 -f json"} {
		if !isSelfCollector(Process{PID: "999999", Cmdline: cmd}) {
			t.Fatal(cmd)
		}
	}
	if isSelfCollector(Process{PID: "999999", Cmdline: "/usr/bin/php /srv/app.php"}) {
		t.Fatal("business program excluded")
	}
	if row := componentRow(ServerContext{}, nil); row["采集器版本"] != collectorVersionFull() {
		t.Fatal(row)
	}
}

func TestOpenRestyNginxProgramIdentification(t *testing.T) {
	root := t.TempDir()
	exe := fixtureBinary(t, root, "openresty/nginx/sbin/nginx")
	rules := loadRules("services.yaml")
	for _, rule := range rules.Categories["web_middleware"].Services {
		if rule.Name != "nginx" && rule.Name != "openresty" {
			continue
		}
		rule.InstallBinaryPatterns = []string{exe}
		rule.InstallPathHints = nil
		rule.InstallBinaryNames = []string{"edr-missing"}
		expected := 0
		if rule.Name == "openresty" {
			expected = 1
		}
		if paths := installedBinaryCandidates(rule); len(paths) != expected {
			t.Fatalf("%s: %v", rule.Name, paths)
		}
	}
}
