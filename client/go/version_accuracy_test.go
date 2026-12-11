package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func findRuleByName(t *testing.T, rules RulesFile, name string) Rule {
	t.Helper()
	for _, cat := range rules.Categories {
		for _, r := range cat.Services {
			if r.Name == name {
				return r
			}
		}
	}
	t.Fatalf("rule %q not found", name)
	return Rule{}
}

func writeZipFile(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDeduplicateSubPackagesAndBinaryOverlap(t *testing.T) {
	rules := loadRules("services.yaml")
	root := t.TempDir()

	// 1. Java: 2 binaries + 6 dpkg sub-packages => only 2 binary rows.
	java11 := fixtureBinary(t, root, "jvm/java-11-openjdk/bin/java")
	java8 := fixtureBinary(t, root, "jvm/java-8-openjdk/jre/bin/java")
	osPkgCache[realPath(java11)] = pkgMeta{Name: "openjdk-11-jre-headless", Version: "11.0.9+11-1~deb10u1"}
	osPkgCache[realPath(java8)] = pkgMeta{Name: "openjdk-8-jre-headless", Version: "8u212-b01-1~deb9u1"}
	javaRule := findRuleByName(t, rules, "java")
	javaRule.InstallBinaryPatterns = []string{java11, java8}
	javaRule.InstallPathHints = nil
	javaRule.InstallBinaryNames = []string{"edr-missing"}
	javaPkgs := []pkgMeta{
		{Name: "openjdk-11-jdk", Version: "11.0.9+11-1~deb10u1", Path: "package:dpkg:openjdk-11-jdk"},
		{Name: "openjdk-11-jdk-headless", Version: "11.0.9+11-1~deb10u1", Path: "package:dpkg:openjdk-11-jdk-headless"},
		{Name: "openjdk-11-jre", Version: "11.0.9+11-1~deb10u1", Path: "package:dpkg:openjdk-11-jre"},
		{Name: "openjdk-8-jdk", Version: "8u212-b01-1~deb9u1", Path: "package:dpkg:openjdk-8-jdk"},
		{Name: "openjdk-8-jdk-headless", Version: "8u212-b01-1~deb9u1", Path: "package:dpkg:openjdk-8-jdk-headless"},
		{Name: "openjdk-8-jre", Version: "8u212-b01-1~deb9u1", Path: "package:dpkg:openjdk-8-jre"},
	}
	if rows := collectRuntimeInstallations(javaRule, "runtime", "runtime", javaPkgs); len(rows) != 2 {
		t.Fatalf("expected 2 java rows without package duplicates, got %d: %+v", len(rows), rows)
	}
	// Package-only fallback (no binaries on disk): still deduplicates 6 sub-packages to 2 rows.
	javaRule.InstallBinaryPatterns = nil
	if rows := collectRuntimeInstallations(javaRule, "runtime", "runtime", javaPkgs); len(rows) != 2 {
		t.Fatalf("expected 2 deduplicated java package rows, got %d: %+v", len(rows), rows)
	}

	// 2. Python: 2 binaries (3.7.3.5-1+security & 2.7.16.2-1+eagle) + 8 dpkg meta/sub-packages => only 2 rows.
	py3 := fixtureBinary(t, root, "usr/bin/python3.7")
	py2 := fixtureBinary(t, root, "usr/bin/python2.7")
	osPkgCache[realPath(py3)] = pkgMeta{Name: "python3.7-minimal", Version: "3.7.3.5-1+security"}
	osPkgCache[realPath(py2)] = pkgMeta{Name: "python2.7-minimal", Version: "2.7.16.2-1+eagle"}
	pyRule := findRuleByName(t, rules, "python")
	pyRule.InstallBinaryPatterns = []string{py3, py2}
	pyRule.InstallPathHints = nil
	pyRule.InstallBinaryNames = []string{"edr-missing"}
	pyPkgs := []pkgMeta{
		{Name: "python", Version: "2.7.16-1", Path: "package:dpkg:python"},
		{Name: "python-minimal", Version: "2.7.16-1", Path: "package:dpkg:python-minimal"},
		{Name: "python2", Version: "2.7.16-1", Path: "package:dpkg:python2"},
		{Name: "python2-minimal", Version: "2.7.16-1", Path: "package:dpkg:python2-minimal"},
		{Name: "python2.7-minimal", Version: "2.7.16.2-1+eagle", Path: "package:dpkg:python2.7-minimal"},
		{Name: "python3", Version: "3.7.3-1", Path: "package:dpkg:python3"},
		{Name: "python3-minimal", Version: "3.7.3-1", Path: "package:dpkg:python3-minimal"},
		{Name: "python3.7-minimal", Version: "3.7.3.5-1+security", Path: "package:dpkg:python3.7-minimal"},
	}
	if rows := collectRuntimeInstallations(pyRule, "runtime", "runtime", pyPkgs); len(rows) != 2 {
		t.Fatalf("expected 2 python rows without package duplicates, got %d: %+v", len(rows), rows)
	}
	// Package-only fallback: deduplicates 8 python packages to 2 rows (2.7 and 3.7).
	pyRule.InstallBinaryPatterns = nil
	if rows := collectRuntimeInstallations(pyRule, "runtime", "runtime", pyPkgs); len(rows) != 2 {
		t.Fatalf("expected 2 deduplicated python package rows, got %d: %+v", len(rows), rows)
	}
}

func TestJavaMiddlewareNeverBorrowsJDKVersion(t *testing.T) {
	rules := loadRules("services.yaml")
	root := t.TempDir()

	jdk8Bin := fixtureBinary(t, root, "usr/lib/jvm/java-1.8.0-openjdk/jre/bin/java")
	if err := os.WriteFile(filepath.Join(root, "usr/lib/jvm/java-1.8.0-openjdk/release"), []byte("JAVA_VERSION=\"1.8.0_181\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	osPkgCache[realPath(jdk8Bin)] = pkgMeta{Name: "java-1.8.0-openjdk-headless", Version: "1.8.0.181-7.b13.el7"}

	jdk11Bin := fixtureBinary(t, root, "usr/lib/jvm/java-11-openjdk/bin/java")
	osPkgCache[realPath(jdk11Bin)] = pkgMeta{Name: "openjdk-11-jre-headless", Version: "11.0.9+11-1~deb10u1"}

	// TongWeb: must report 7.0.8.81 from dir, NEVER JDK 1.8.0.181-7.b13.el7
	twDir := filepath.Join(root, "opt/TongWeb7.0.8.81")
	if err := os.MkdirAll(filepath.Join(twDir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	twRule := findRuleByName(t, rules, "tongweb")
	twProc := Process{PID: "1001", Exe: jdk8Bin, Cmdline: jdk8Bin + " -Dtongweb.home=" + twDir + " com.tongweb.server.ThorBootstrap"}
	if got := extractVersionFromProcess(twRule, twProc); got != "7.0.8.81" {
		t.Fatalf("tongweb version = %q, want 7.0.8.81", got)
	}

	// Tomcat with versioned directory: must report 9.0.123, NEVER JDK 11
	tcDir := filepath.Join(root, "opt/apache-tomcat-9.0.123")
	if err := os.MkdirAll(filepath.Join(tcDir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	tcRule := findRuleByName(t, rules, "tomcat")
	tcProc := Process{PID: "1002", Exe: jdk11Bin, Cmdline: jdk11Bin + " -Dcatalina.home=" + tcDir + " org.apache.catalina.startup.Bootstrap start"}
	if got := extractVersionFromProcess(tcRule, tcProc); got != "9.0.123" {
		t.Fatalf("tomcat version = %q, want 9.0.123", got)
	}

	// Tomcat in unversioned directory: must read ServerInfo.properties inside catalina.jar
	tcPlain := filepath.Join(root, "opt/tomcat")
	writeZipFile(t, filepath.Join(tcPlain, "lib/catalina.jar"), map[string]string{
		"org/apache/catalina/util/ServerInfo.properties": "server.info=Apache Tomcat/9.0.123\nserver.number=9.0.123.0\n",
	})
	tcPlainProc := Process{PID: "1003", Exe: jdk11Bin, Cmdline: jdk11Bin + " -Dcatalina.home=" + tcPlain + " org.apache.catalina.startup.Bootstrap start"}
	if got := extractVersionFromProcess(tcRule, tcPlainProc); got != "9.0.123" {
		t.Fatalf("unversioned tomcat version = %q, want 9.0.123", got)
	}

	// Kafka with wildcard classpath: must read kafka_2.13-3.5.1.jar, NEVER JDK 8
	kafkaDir := filepath.Join(root, "opt/kafka")
	writeZipFile(t, filepath.Join(kafkaDir, "libs/kafka_2.13-3.5.1.jar"), map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
	})
	kafkaRule := findRuleByName(t, rules, "kafka")
	kafkaProc := Process{PID: "1004", Exe: jdk8Bin, Cmdline: jdk8Bin + " -Dkafka.logs.dir=" + kafkaDir + "/logs -cp " + kafkaDir + "/libs/* kafka.Kafka " + kafkaDir + "/config/server.properties"}
	if got := extractVersionFromProcess(kafkaRule, kafkaProc); got != "3.5.1" {
		t.Fatalf("kafka version = %q, want 3.5.1", got)
	}

	// ZooKeeper: must report 3.8.4, NEVER JDK 8
	zkDir := filepath.Join(root, "opt/apache-zookeeper-3.8.4-bin")
	if err := os.MkdirAll(filepath.Join(zkDir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	zkRule := findRuleByName(t, rules, "zookeeper")
	zkProc := Process{PID: "1005", Exe: jdk8Bin, Cmdline: jdk8Bin + " -cp " + zkDir + "/lib/zookeeper-3.8.4.jar org.apache.zookeeper.server.quorum.QuorumPeerMain"}
	if got := extractVersionFromProcess(zkRule, zkProc); got != "3.8.4" {
		t.Fatalf("zookeeper version = %q, want 3.8.4", got)
	}

	// ActiveMQ: must report 5.18.3, NEVER JDK 8
	amqDir := filepath.Join(root, "opt/apache-activemq-5.18.3")
	if err := os.MkdirAll(filepath.Join(amqDir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	amqRule := findRuleByName(t, rules, "activemq")
	amqProc := Process{PID: "1006", Exe: jdk8Bin, Cmdline: jdk8Bin + " -Dactivemq.home=" + amqDir + " -jar " + amqDir + "/bin/activemq.jar start"}
	if got := extractVersionFromProcess(amqRule, amqProc); got != "5.18.3" {
		t.Fatalf("activemq version = %q, want 5.18.3", got)
	}

	// Kingbase: must extract V008R006C007B0024 from KESRealPro path
	kbBin := fixtureBinary(t, root, "opt/Kingbase/ES/V8/KESRealPro/V008R006C007B0024/Server/bin/kingbase")
	kbRule := findRuleByName(t, rules, "kingbase")
	kbProc := Process{PID: "1007", Exe: kbBin, Cmdline: kbBin + " -D /data/kingbase"}
	if got := extractVersionFromProcess(kbRule, kbProc); got != "V008R006C007B0024" {
		t.Fatalf("kingbase version = %q, want V008R006C007B0024", got)
	}

	// Dameng (dmdbms): must extract V8.1.2.128 from binary strings without executing it
	dmBin := filepath.Join(root, "opt/dmdbms/bin/dmserver")
	if err := os.MkdirAll(filepath.Dir(dmBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dmBin, []byte("DM Database Server 64 V8.1.2.128\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dmRule := findRuleByName(t, rules, "dmdbms")
	dmProc := Process{PID: "1008", Exe: dmBin, Cmdline: dmBin + " /data/dm.ini"}
	if got := extractVersionFromProcess(dmRule, dmProc); got != "V8.1.2.128" {
		t.Fatalf("dmdbms version = %q, want V8.1.2.128", got)
	}
}

func TestSystemdServicesNoBogusVersionsAndAliases(t *testing.T) {
	// Generic regexes with \d or v must NOT be treated as specific anchors.
	for _, generic := range []string{`([\d]+\.[\d.]+)`, `([\d.]+)`, `v([\d.]+)`, `(?i)([\d.]+)`, `v?(\d+\.\d+\.\d+)`} {
		if patternIsSpecific(generic) {
			t.Fatalf("patternIsSpecific(%q) = true, want false", generic)
		}
	}
	for _, specific := range []string{`OpenSSH_([\d.p]+)`, `BIND ([\d.]+)`, `Dovecot\s+v?([\d]+\.[\d.]+)`, `TongWeb[_/ -]?v?(\d+\.\d+\.\d+(?:\.\d+)?)`} {
		if !patternIsSpecific(specific) {
			t.Fatalf("patternIsSpecific(%q) = false, want true", specific)
		}
	}

	// Aliases must beat raw binary name and never match GLIBC_2.17 or placeholder 1.0.
	if got := matchNamedVersions("sshd 1.0\x00GLIBC_2.17\x00OpenSSH_7.4p1", []string{"sshd"}); got != "7.4p1" {
		t.Fatalf("sshd alias version = %q, want 7.4p1", got)
	}
	if got := matchNamedVersions("GLIBC_2.17\x00vsFTPd 3.0.2", []string{"vsftpd"}); got != "3.0.2" {
		t.Fatalf("vsftpd alias version = %q, want 3.0.2", got)
	}
	if got := matchNamedVersions("GLIBC_2.17\x00Dovecot v2.3.16", []string{"dovecot"}); got != "2.3.16" {
		t.Fatalf("dovecot alias version = %q, want 2.3.16", got)
	}
	if got := matchNamedVersions("GLIBC_2.17\x00BIND 9.11.4", []string{"named"}); got != "9.11.4" {
		t.Fatalf("named alias version = %q, want 9.11.4", got)
	}

	// Binary containing only GLIBC_2.17 and v1.0 must return empty (never 2.17 or 1.0 or 1).
	root := t.TempDir()
	fakeBin := filepath.Join(root, "opt/custom/bin/daemon")
	if err := os.MkdirAll(filepath.Dir(fakeBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeBin, []byte("GLIBC_2.17\x00HTTP/1.0\x00v1\x00"), 0o755); err != nil {
		t.Fatal(err)
	}
	genericRule := Rule{Name: "customd", BinaryNames: []string{"daemon"}, VersionPattern: `([\d]+\.[\d.]+)`}
	if got := extractVersionFromProcess(genericRule, Process{PID: "2001", Exe: fakeBin, Cmdline: fakeBin + " -v1"}); got != "" {
		t.Fatalf("generic rule returned bogus version %q, want empty", got)
	}
}
