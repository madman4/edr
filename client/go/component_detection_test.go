package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

func testJar(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for path, data := range entries {
		f, err := writer.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}
func writeComponentFixture(t *testing.T, root, rel string, data []byte) string {
	t.Helper()
	path := fixtureBinary(t, root, rel)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStoppedTomcatArtifact(t *testing.T) {
	root := t.TempDir()
	valid := writeComponentFixture(t, root, "tomcat/lib/catalina.jar", testJar(t, map[string][]byte{"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\nImplementation-Version: 9.0.100\n")}))
	writeComponentFixture(t, root, "fake/lib/catalina.jar", []byte("not an archive"))
	rule := Rule{Name: "tomcat", InstallDetect: true, InstallArtifactPatterns: []string{filepath.Join(root, "*", "lib", "catalina.jar")}}
	rows := collectRuntimeInstallations(rule, "web_middleware", "Web", nil)
	if len(rows) != 1 || rows[0].Version != "9.0.100" || rows[0].PID != "null" || rows[0].RuntimePath != realPath(valid) {
		t.Fatal(rows)
	}
}

func TestStoppedNginxPackageAndUnknownProgram(t *testing.T) {
	root := t.TempDir()
	exe := fixtureBinary(t, root, "nginx/bin/nginx")
	rule := Rule{Name: "nginx", InstallBinaryNames: []string{"edr-nonexistent"}, InstallBinaryPatterns: []string{exe}, InstallPackagePatterns: []string{"nginx-core"}}
	packages := []pkgMeta{{Name: "nginx-core", Version: "1.26.2", Path: "package:dpkg:nginx-core"}}
	rows := collectRuntimeInstallations(rule, "web_middleware", "Web", packages)
	if len(rows) != 2 || rows[0].Version != "" || rows[1].Version != "1.26.2" {
		t.Fatal(rows)
	}
	for _, row := range rows {
		if row.PID != "null" {
			t.Fatal(rows)
		}
	}
}

func TestPythonMetadataWhitelist(t *testing.T) {
	root := t.TempDir()
	writeComponentFixture(t, root, "venv/lib/python3.12/site-packages/gunicorn-23.dist-info/METADATA", []byte("Metadata-Version: 2.1\nName: Gunicorn\nVersion: 23.0.0\n\nName: hidden\nVersion: 999\n"))
	writeComponentFixture(t, root, "venv/lib/python3.12/site-packages/flask-3.dist-info/METADATA", []byte("Name: Flask\nVersion: 3.0.0\n"))
	rules := RulesFile{Categories: map[string]Category{"runtime": {Services: []Rule{{Name: "gunicorn", PythonPackageNames: []string{"gunicorn"}}}}}, DependencyScan: DependencyScan{PythonMetadataPatterns: []string{filepath.Join(root, "venv", "lib", "python*", "site-packages", "*.dist-info", "METADATA")}}}
	rows := collectPythonMetadata(rules, nil)
	if len(rows) != 1 || rows[0].Name != "gunicorn" || rows[0].Version != "23.0.0" || rows[0].PID != "null" {
		t.Fatal(rows)
	}
}

func TestPythonMetadataDiscoveredEnvironment(t *testing.T) {
	root := t.TempDir()
	metadata := writeComponentFixture(t, root, "env/lib/python3.12/site-packages/supervisor-4.dist-info/METADATA", []byte("Name: supervisor\nVersion: 4.2.5\n"))
	rules := RulesFile{Categories: map[string]Category{"devops": {Services: []Rule{{Name: "supervisord", PythonPackageNames: []string{"supervisor"}}}}}}
	rows := collectPythonMetadata(rules, []ServiceInfo{{Name: "python", RuntimePath: filepath.Join(root, "env", "bin", "python")}})
	if len(rows) != 1 || rows[0].RuntimePath != realPath(metadata) {
		t.Fatal(rows)
	}
}

func TestStoppedNestedBootAndWAR(t *testing.T) {
	root := t.TempDir()
	renamed := testJar(t, map[string][]byte{"META-INF/maven/commons-beanutils/commons-beanutils/pom.properties": []byte("artifactId=commons-beanutils\nversion=1.9.4\n")})
	logback := testJar(t, map[string][]byte{"META-INF/MANIFEST.MF": []byte("Implementation-Title: logback-core\nImplementation-Version: 1.5.12\n")})
	outer := writeComponentFixture(t, root, "app.jar", testJar(t, map[string][]byte{"BOOT-INF/lib/renamed.jar": renamed, "BOOT-INF/lib/logback-custom.jar": logback, "BOOT-INF/lib/log4j-api-2.23.1.jar": testJar(t, nil)}))
	war := writeComponentFixture(t, root, "site.war", testJar(t, map[string][]byte{"WEB-INF/lib/gson-2.11.0.jar": testJar(t, nil)}))
	rows := collectJavaSCA(nil, RulesFile{DependencyScan: DependencyScan{JavaArchivePatterns: []string{outer, war}}})
	got := map[string]string{}
	for _, row := range rows {
		got[row.Name] = row.Version
		if row.PID != "null" {
			t.Fatal(rows)
		}
	}
	want := map[string]string{"commons-beanutils": "1.9.4", "logback-core": "1.5.12", "log4j-api": "2.23.1", "gson": "2.11.0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestRunningJarWithSpaces(t *testing.T) {
	root := t.TempDir()
	path := writeComponentFixture(t, root, "app with spaces.jar", testJar(t, map[string][]byte{"BOOT-INF/lib/netty-all-4.1.100.Final.jar": testJar(t, nil)}))
	exeCache["123"] = "/fixture/bin/java"
	rows := collectJavaSCA([]Process{{PID: "123", Cmdline: "java -jar \"" + path + "\""}, {PID: "123", Cmdline: "java -jar \"" + path + "\""}})
	if len(rows) != 1 || rows[0].Name != "netty" || rows[0].PID != "123" {
		t.Fatal(rows)
	}
}

func TestRenamedJarPOMVersion(t *testing.T) {
	root := t.TempDir()
	path := writeComponentFixture(t, root, "renamed.jar", testJar(t, map[string][]byte{"META-INF/maven/a/gson/pom.properties": []byte("artifactId=gson\nversion=2.10.1\n")}))
	budget := maxJavaExpandedBytes
	rows := scanJavaArchive(path, &budget)
	if len(rows) != 1 || rows[0].name != "gson" || rows[0].version != "2.10.1" {
		t.Fatal(rows)
	}
}

func TestJavaArchiveBudgetsAndCorruption(t *testing.T) {
	root := t.TempDir()
	path := writeComponentFixture(t, root, "broken.jar", []byte("PK\x03\x04garbage"))
	budget := 100
	if rows := scanJavaArchive(path, &budget); len(rows) != 0 {
		t.Fatal(rows)
	}
	inner := testJar(t, map[string][]byte{"padding": bytes.Repeat([]byte{'x'}, 10000)})
	path = writeComponentFixture(t, root, "bomb.jar", testJar(t, map[string][]byte{"BOOT-INF/lib/gson-2.11.0.jar": inner}))
	budget = 5
	if rows := scanJavaArchive(path, &budget); len(rows) != 0 {
		t.Fatal(rows)
	}
	// EOCD count is checked before allocating archive entries.
	data := testJar(t, nil)
	data[10] = 0xff
	data[11] = 0xff
	if archive := boundedZip(bytes.NewReader(data), int64(len(data))); archive != nil {
		t.Fatal("ZIP64/saturated count accepted")
	}
	path = writeComponentFixture(t, root, "traversal.jar", testJar(t, map[string][]byte{"../../outside": []byte("payload")}))
	budget = 100
	scanJavaArchive(path, &budget)
	if _, err := os.Stat(filepath.Join(root, "..", "outside")); err == nil {
		t.Fatal("archive was extracted")
	}
}

func TestLibssh2IdentityAndUnknownABI(t *testing.T) {
	root := t.TempDir()
	path := fixtureBinary(t, root, "libssh2.so.1")
	rule := Rule{Name: "libssh2", SOHints: []string{path}, VersionPattern: `libssh2[_/ -](\d+\.\d+(?:\.\d+)?)`}
	version, found := versionFromSOHints(rule)
	if version != "" || found != realPath(path) {
		t.Fatalf("%q %q", version, found)
	}
	rules := loadRules("services.yaml")
	for _, r := range rules.Categories["system_libs"].Services {
		if r.Name == "libssh" {
			for _, pkg := range r.PackageNames {
				if pkg == "libssh2" {
					t.Fatal("libssh2 counted as libssh")
				}
			}
		}
	}
}

func TestCoreCoverageAndSCASynchronization(t *testing.T) {
	rules := loadRules("services.yaml")
	byName := map[string]Rule{}
	for _, cat := range rules.Categories {
		for _, rule := range cat.Services {
			byName[rule.Name] = rule
		}
	}
	if len(byName) != 205 {
		t.Fatal(len(byName))
	}
	for _, name := range []string{"nginx", "httpd", "openresty", "tomcat", "mysqld", "postgres", "redis-server", "kafka", "rabbitmq", "mongodb", "elasticsearch", "opensearch", "jenkins", "nacos", "vastbase"} {
		if !byName[name].InstallDetect {
			t.Fatal(name)
		}
	}
	if !byName["libssh2"].PackageDetect {
		t.Fatal("libssh2")
	}
	if _, ok := byName["uvicorn"]; ok {
		t.Fatal("unrequested product")
	}
	if !reflect.DeepEqual(byName["vastbase"].BinaryNames, []string{"vastbase"}) {
		t.Fatal("Vastbase too broad")
	}
	cases := map[string]string{"commons-beanutils-1.9.4.jar": "commons-beanutils", "commons-collections4-4.4.jar": "commons-collections", "gson-2.11.0.jar": "gson", "hessian-4.0.66.jar": "hessian", "log4j-1.2.17.jar": "log4j", "logback-core-1.5.12.jar": "logback-core", "netty-all-4.1.100.Final.jar": "netty", "spring-cloud-gateway-server-4.1.0.jar": "spring-cloud-gateway"}
	for file, want := range cases {
		if name, _ := jarSCAMatch(file); name != want {
			t.Fatalf("%s: %s", file, name)
		}
	}
}

func TestJavaClasspathWildcard(t *testing.T) {
	root := t.TempDir()
	path := writeComponentFixture(t, root, "lib/gson-2.11.0.jar", testJar(t, nil))
	exeCache["125"] = "/fixture/bin/java"
	rows := collectJavaSCA([]Process{{PID: "125", Cmdline: "java -cp \"" + filepath.Dir(path) + "/*\" Main"}})
	if len(rows) != 1 || rows[0].Name != "gson" || rows[0].PID != "125" {
		t.Fatal(rows)
	}
}

func TestPythonMetadataNotStarvedByUnrelatedPackages(t *testing.T) {
	root := t.TempDir()
	for n := 0; n < 140; n++ {
		writeComponentFixture(t, root, filepath.Join("lib", "python3.12", "site-packages", "aaa"+strconv.Itoa(n)+"-1.dist-info", "METADATA"), []byte("Name: irrelevant\nVersion: 1\n"))
	}
	writeComponentFixture(t, root, "lib/python3.12/site-packages/supervisor-4.dist-info/METADATA", []byte("Name: supervisor\nVersion: 4.2.5\n"))
	rules := RulesFile{Categories: map[string]Category{"devops": {Services: []Rule{{Name: "supervisord", PythonPackageNames: []string{"supervisor"}}}}}}
	rows := collectPythonMetadata(rules, []ServiceInfo{{Name: "python", RuntimePath: filepath.Join(root, "bin", "python")}})
	if len(rows) != 1 {
		t.Fatal(rows)
	}
}

func TestVastbaseInstallation(t *testing.T) {
	rules := loadRules("services.yaml")
	rule := Rule{}
	for _, r := range rules.Categories["database"].Services {
		if r.Name == "vastbase" {
			rule = r
		}
	}
	root := t.TempDir()
	path := writeComponentFixture(t, root, "vastbase/bin/vastbase", []byte("fixture Vastbase G100 V2.2.15 fixture"))
	rule.InstallBinaryPatterns = []string{path}
	rule.InstallBinaryNames = []string{"edr-nonexistent"}
	rows := collectRuntimeInstallations(rule, "database", "Database", nil)
	if len(rows) != 1 || rows[0].Version != "2.2.15" || rows[0].PID != "null" {
		t.Fatal(rows)
	}
}

func TestLibssh2PkgConfigReleaseOverABI(t *testing.T) {
	root := t.TempDir()
	path := fixtureBinary(t, root, "lib/libssh2.so.1.0.1")
	if version := libssh2InstallVersion(path); version != "" {
		t.Fatal(version)
	}
	writeComponentFixture(t, root, "lib/pkgconfig/libssh2.pc", []byte("Name: libssh2\nVersion: 1.11.1\n"))
	if version := libssh2InstallVersion(path); version != "1.11.1" {
		t.Fatal(version)
	}
}
