// 单文件采集器：现场只需可执行文件（规则已内嵌；旁路 services.yaml 可覆盖）。
// 版本见 collectorVersion。编译：先复制规则再编，或直接 ./build.sh
//
//	./build.sh
//
// 构建前校验文件名、内部版本和发布日期，生成含版本号的可执行文件。
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/elf"
	_ "embed"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

//go:embed services.yaml
var embeddedRulesYAML []byte

const (
	collectorVersion = "1.6.12"
	collectorRelease = "2026-12-11"
)

func collectorVersionFull() string {
	return collectorVersion + " (" + collectorRelease + ")"
}

// ---- types.go ----
const (
	maxRuntimeSec        = 45
	maxProcesses         = 2000
	maxFDPerProc         = 400
	maxFDTotal           = 8000
	maxCmdOutput         = 64 * 1024
	maxPSOutput          = 2 * 1024 * 1024
	maxFileRead          = 32 * 1024
	maxExeHead           = 32 * 1024
	maxExePatternScan    = 256 * 1024
	cmdTimeoutSec        = 3
	niceLevel            = 10
	maxRulesBytes        = 1024 * 1024
	maxCSVCell           = 800
	maxDpkgStatusBytes   = 8 * 1024 * 1024
	maxDpkgListFiles     = 4000
	maxRPMFileQueries    = 1000
	maxGoMemoryBytes     = 384 * 1024 * 1024
	maxMapsBytes         = 512 * 1024
	maxSCAJarsPerProc    = 120
	maxSCAComponents     = 200
	maxInstallDetect     = 40
	versionCmdTimeoutSec = 3
)

var outputFields = []string{
	"本机IP", "操作系统", "组件类型", "组件名称", "组件版本", "安装路径", "端口号", "PID",
	"主机名", "UUID", "系统架构", "内核版本", "CPU型号", "内存容量",
	"IPv4地址", "IPv6地址", "MAC地址", "子网掩码", "默认网关", "DNS服务器",
	"发布商", "安装时间", "配置路径", "运行时路径",
	"采集器版本",
}

var enterpriseCategories = map[string]bool{
	"runtime": true, "web_middleware": true, "cache_mq": true, "database": true,
	"observability": true, "cloud_native": true, "gateway_proxy": true,
	"distributed_storage": true, "devops": true, "devtools": true,
	"host_security": true, "remote_access": true, "system_libs": true,
}

var enterpriseServices = map[string]bool{
	"sshd": true, "keepalived": true, "named": true, "dnsmasq": true, "snmpd": true, "svn": true,
}

var defaultExcludeExe = map[string]bool{
	"grep": true, "runsv": true, "runsvdir": true, "bash": true, "sh": true, "systemd": true,
}

var cmdlineFallbackNames = map[string]bool{
	"tomcat": true, "catalina": true, "bootstrap": true, "tongweb": true, "thorbootstrap": true,
	"tw_": true, "baolande": true, "bes": true, "besserver": true, "weblogic": true, "wls_": true,
	"kafka": true, "rocketmq": true, "mqnamesrv": true, "mqbroker": true, "zookeeper": true,
	"quorumpeermain": true, "zookeeperservermain": true, "activemq": true, "shardingsphere": true,
	"mycat": true, "canal": true, "elasticsearch": true, "logstash": true, "skywalking": true,
	"oap": true, "xxl-job": true, "xxljob": true, "apisix": true, "harbor": true, "rabbitmq": true,
	"jenkins": true, "nacos": true, "cassandra": true, "wildfly": true, "jboss": true, "jetty": true,
	"spring": true, "pulsar": true, "solr": true, "nexus": true, "sonar": true, "consul": true,
	"vault": true, "haproxy": true, "keepalived": true, "mongod": true, "clickhouse": true,
	"tidb": true, "supervisord": true, "gunicorn": true, "minio": true, "flink": true, "spark": true,
	"hadoop": true, "hive": true, "trino": true, "presto": true, "websphere": true, "resin": true,
	"apusic": true, "seata": true, "apollo": true, "neo4j": true, "hbase": true, "sentinel": true,
	"eureka": true, "opensearch": true, "inforsuite": true,
}

var skipProcessNames = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "csh": true, "fish": true,
	"sleep": true, "cat": true, "grep": true, "egrep": true, "fgrep": true, "awk": true, "sed": true,
	"tr": true, "sort": true, "uniq": true, "cut": true, "head": true, "tail": true, "less": true,
	"more": true, "tee": true, "ps": true, "top": true, "htop": true, "w": true, "who": true,
	"id": true, "pwd": true, "ls": true, "echo": true, "true": true, "false": true, "yes": true,
	"date": true, "uname": true, "hostname": true, "which": true, "basename": true, "dirname": true,
	"find": true, "xargs": true, "file": true, "strings": true, "cp": true, "mv": true, "rm": true,
	"mkdir": true, "chmod": true, "chown": true, "ln": true, "touch": true, "sudo": true, "su": true,
	"login": true, "ssh": true, "scp": true, "sftp": true,
	"collect_server_info.py": true, "collect": true,
}

type ServiceInfo struct {
	EvidencePaths []string
	Name          string
	CategoryID    string
	CategoryName  string
	Version       string
	InstallPath   string
	Port          string
	PID           string
	Publisher     string
	InstallTime   string
	ConfigPath    string
	RuntimePath   string
}

type Process struct {
	PID     string
	Cmdline string
	Exe     string
}

type Rule struct {
	InstallArtifactVersionlessNames []string            `yaml:"install_artifact_versionless_names"`
	ArtifactVersions                map[string]string   `yaml:"-"`
	InstallBinaryDisabled           bool                `yaml:"install_binary_disabled"`
	InstallArtifactNames            []string            `yaml:"install_artifact_names"`
	InstallScopedBinaries           []string            `yaml:"install_scoped_binaries"`
	InstallScopedArtifacts          []string            `yaml:"install_scoped_artifacts"`
	InstallIdentityKeywords         []string            `yaml:"install_identity_keywords"`
	InstallFileGroups               [][]string          `yaml:"install_file_groups"`
	InstallFileVersionPattern       string              `yaml:"install_file_version_pattern"`
	InstallRegistryPatterns         []string            `yaml:"install_registry_patterns"`
	DiscoveredFiles                 []string            `yaml:"-"`
	InstallRelativePatterns         []string            `yaml:"install_relative_patterns"`
	InstallRelativeArtifacts        []string            `yaml:"install_relative_artifacts"`
	InstallArtifactPatterns         []string            `yaml:"install_artifact_patterns"`
	PythonPackageNames              []string            `yaml:"python_package_names"`
	InstallBinaryRegex              string              `yaml:"install_binary_regex"`
	InstallBinaryPatterns           []string            `yaml:"install_binary_patterns"`
	InstallBinaryNames              []string            `yaml:"install_binary_names"`
	InstallPackagePatterns          []string            `yaml:"install_package_patterns"`
	Name                            string              `yaml:"name"`
	Enterprise                      *bool               `yaml:"enterprise"`
	PackageDetect                   bool                `yaml:"package_detect"`
	InstallDetect                   bool                `yaml:"install_detect"`
	LibraryDetect                   bool                `yaml:"library_detect"`
	AllowJVMInstallPath             bool                `yaml:"allow_jvm_install_path"`
	InstanceByPID                   bool                `yaml:"instance_by_pid"`
	ProcessKeywords                 []string            `yaml:"process_keywords"`
	ProcessExcludeKeywords          []string            `yaml:"process_exclude_keywords"`
	BinaryNames                     []string            `yaml:"binary_names"`
	PathKeywords                    []string            `yaml:"path_keywords"`
	PathExcludeKeywords             []string            `yaml:"path_exclude_keywords"`
	PackageNames                    []string            `yaml:"package_names"`
	SOHints                         []string            `yaml:"so_hints"`
	NPMPackages                     []string            `yaml:"npm_packages"`
	AppBundleIDs                    []string            `yaml:"app_bundle_ids"`
	AppNames                        []string            `yaml:"app_names"`
	InstallPathHints                []string            `yaml:"install_path_hints"`
	FSMarkers                       []string            `yaml:"fs_markers"`
	VersionPattern                  string              `yaml:"version_pattern"`
	InstallPathPattern              string              `yaml:"install_path_pattern"`
	Publisher                       string              `yaml:"publisher"`
	RegistryPreset                  string              `yaml:"registry_preset"`
	RegistryLookups                 []map[string]string `yaml:"registry_lookups"`
}

type Category struct {
	Name       string `yaml:"name"`
	Enterprise *bool  `yaml:"enterprise"`
	Services   []Rule `yaml:"services"`
}

type RulesFile struct {
	DiscoveryStats   discoveryStats      `yaml:"-"`
	InstallationScan InstallationScan    `yaml:"installation_scan"`
	DependencyScan   DependencyScan      `yaml:"dependency_scan"`
	Categories       map[string]Category `yaml:"categories"`
}

type ServerContext struct {
	Discovery  discoveryStats
	LocalIP    string
	OSName     string
	Host       map[string]string
	Components []ServiceInfo
}

type pkgMeta struct {
	Name        string
	Version     string
	Publisher   string
	Path        string
	InstallTime string
}

// ---- util.go ----
var (
	ipv4Re      = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}$`)
	semverRe    = regexp.MustCompile(`(?:^|[/\\._-])v?(\d+\.\d+\.\d+)(?:[/\\._-]|$)`)
	safeBinRe   = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	safeNPMRe   = regexp.MustCompile(`^@?[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)?$`)
	safeAppRe   = regexp.MustCompile(`^[A-Za-z0-9._+ -]+$`)
	safeRegKey  = regexp.MustCompile(`^[A-Za-z0-9 _./\\-]+$`)
	safeRegVal  = regexp.MustCompile(`^[A-Za-z0-9 _.-]+$`)
	safeSQLInst = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	noneEpochRe = regexp.MustCompile(`(?i)^\(none\)\s*[:：]\s*`)
	digitEpoch  = regexp.MustCompile(`^\d+:`)
	digitRe     = regexp.MustCompile(`\d`)
)

func clip(text string, limit int, keepNL bool) string {
	if keepNL {
		text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
		text = strings.TrimSpace(text)
	} else {
		text = strings.ReplaceAll(strings.ReplaceAll(text, "\r", " "), "\n", " ")
		text = strings.TrimSpace(text)
	}
	if limit <= 0 || len(text) <= limit {
		return text
	}
	if limit <= 3 {
		return text[:limit]
	}
	return text[:limit-3] + "..."
}

func joinUnique(items []string, sep string, limit int) string {
	seen := make([]string, 0, 8)
	for _, item := range items {
		value := clip(item, 120, false)
		if value == "" {
			continue
		}
		dup := false
		for _, s := range seen {
			if s == value {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		seen = append(seen, value)
		if len(seen) >= limit {
			break
		}
	}
	return strings.Join(seen, sep)
}

func plainIP(value string) string {
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	if i := strings.Index(value, "="); i >= 0 {
		value = strings.TrimSpace(value[i+1:])
	}
	if i := strings.Index(value, "%"); i >= 0 {
		value = strings.TrimSpace(value[:i])
	}
	if value == "" || value == "0.0.0.0" || value == "::" {
		return ""
	}
	if ipv4Re.MatchString(value) || strings.Contains(value, ":") {
		return value
	}
	return ""
}

func joinIPs(items []string, limit int) string {
	cleaned := make([]string, 0, len(items))
	for _, item := range items {
		cleaned = append(cleaned, plainIP(item))
	}
	return joinUnique(cleaned, "\n", limit)
}

func firstAddr(text string) string {
	if text == "" {
		return ""
	}
	return strings.TrimSpace(strings.Split(strings.ReplaceAll(text, "\n", ";"), ";")[0])
}

func readTextLimited(path string, maxBytes int) string {
	data := readBytesLimited(path, maxBytes)
	if len(data) == 0 {
		return ""
	}
	if !utf8.Valid(data) {
		return string(bytes.ToValidUTF8(data, []byte{0xef, 0xbf, 0xbd}))
	}
	return string(data)
}

func readBytesLimited(path string, maxBytes int) []byte {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil
	}
	m := st.Mode()
	// /proc、/sys 在部分麒麟内核上不是常规文件，不能用 IsRegular 直接跳过
	if st.IsDir() || m&os.ModeDevice != 0 || m&os.ModeSocket != 0 || m&os.ModeNamedPipe != 0 {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = maxFileRead
	}
	buf := make([]byte, maxBytes)
	n, err := io.ReadFull(f, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return buf[:n]
	}
	if err != nil && n == 0 {
		return nil
	}
	return buf[:n]
}

func runCmd(cmd string, timeoutSec int, maxOutput int) string {
	if cmd == "" {
		return ""
	}
	if timeoutSec <= 0 {
		timeoutSec = cmdTimeoutSec
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	var c *exec.Cmd
	if runtime.GOOS == "windows" {
		c = exec.CommandContext(ctx, "cmd", "/C", cmd)
	} else {
		c = exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	}
	out, _ := c.CombinedOutput()
	if maxOutput > 0 && len(out) > maxOutput {
		out = out[:maxOutput]
	}
	return strings.TrimSpace(string(out))
}

func runCmdArgv(argv []string, timeoutSec int, maxOutput int) string {
	if len(argv) == 0 {
		return ""
	}
	if timeoutSec <= 0 {
		timeoutSec = cmdTimeoutSec
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out, _ := c.CombinedOutput()
	if maxOutput > 0 && len(out) > maxOutput {
		out = out[:maxOutput]
	}
	return strings.TrimSpace(string(out))
}

func realPath(path string) string {
	if path == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

func cleanPkgVersion(raw string) string {
	text := strings.Trim(strings.TrimSpace(raw), `"'`)
	if text == "" {
		return ""
	}
	for i := 0; i < 3; i++ {
		nxt := strings.TrimSpace(noneEpochRe.ReplaceAllString(text, ""))
		nxt = strings.TrimLeft(nxt, ":：")
		nxt = strings.TrimSpace(nxt)
		if nxt == text {
			break
		}
		text = nxt
	}
	low := strings.ToLower(text)
	if low == "unknown" || low == "none" || low == "(none)" {
		return ""
	}
	if strings.HasPrefix(low, "epoch:") {
		text = text[len("epoch:"):]
	}
	if digitEpoch.MatchString(text) {
		if i := strings.Index(text, ":"); i >= 0 {
			text = text[i+1:]
		}
	}
	if len(text) > 80 {
		return text[:80]
	}
	return text
}

func matchVersion(pattern, text string) string {
	if pattern == "" || text == "" {
		return ""
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return ""
	}
	m := re.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	if len(m) > 1 {
		for _, g := range m[1:] {
			g = strings.TrimSpace(g)
			if g != "" && g != "." && g != ".." {
				return g
			}
		}
		return ""
	}
	return strings.TrimSpace(m[0])
}

var (
	inlineFlagRe = regexp.MustCompile(`\(\?[imsxauL-]+:?`)
	regexEscRe   = regexp.MustCompile(`\\[A-Za-z]`)
	alphaPairRe  = regexp.MustCompile(`[A-Za-z]{2,}`)
)

func patternIsSpecific(pattern string) bool {
	if pattern == "" {
		return false
	}
	stripped := inlineFlagRe.ReplaceAllString(pattern, "")
	stripped = regexEscRe.ReplaceAllString(stripped, "")
	return alphaPairRe.MatchString(stripped)
}

func csvSafeCell(value string) string {
	if value == "" {
		return ""
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}

func expandHint(raw string) string {
	text := strings.TrimSpace(raw)
	if text == "" || strings.Contains(text, "..") {
		return ""
	}
	if strings.HasPrefix(text, "~") {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		if text == "~" {
			return home
		}
		if strings.HasPrefix(text, "~/") || strings.HasPrefix(text, `~\`) {
			return filepath.Join(home, text[2:])
		}
	}
	return text
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

func dirExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// ---- host.go ----
var hostCache map[string]string

func normalizeArchitecture(value string) string {
	raw := strings.ToLower(strings.TrimSpace(value))
	aliases := map[string]string{"amd64": "x86_64", "x86_64": "x86_64", "x86-64": "x86_64", "x64": "x86_64", "intel 64": "x86_64", "intel64": "x86_64", "aarch64": "ARM64", "arm64": "ARM64", "arm64e": "ARM64", "arm64v8": "ARM64", "i386": "x86", "i486": "x86", "i586": "x86", "i686": "x86", "386": "x86", "x86": "x86", "arm": "arm", "arm32": "arm", "armv7l": "armv7", "armv6l": "armv6", "ppc64le": "ppc64le", "ppc64": "ppc64", "s390x": "s390x", "riscv64": "RISC-V", "risc-v": "RISC-V", "loong64": "LoongArch", "loongarch": "LoongArch", "loongarch64": "LoongArch"}
	if raw == "" || raw == "64-bit" || raw == "32-bit" || raw == "64 bit" || raw == "32 bit" {
		return "未知"
	}
	if value := aliases[raw]; value != "" {
		return value
	}
	return raw
}

func collectHostInventory() map[string]string {
	if hostCache != nil {
		return hostCache
	}
	hostname, _ := os.Hostname()
	arch := runtime.GOARCH
	hardwareArch := arch
	kernel := ""
	osName := getOSInfo()
	cpu, memory, uuid := "", "", ""
	netinfo := map[string]string{
		"IPv4地址": "", "IPv6地址": "", "MAC地址": "", "子网掩码": "", "默认网关": "", "DNS服务器": "",
	}

	switch runtime.GOOS {
	case "windows":
		cpuInfo := runCmd("wmic cpu get Name,Architecture /value", 4, maxCmdOutput)
		cpu = wmicValue(cpuInfo, "Name")
		hardwareArch = firstNonEmpty(map[string]string{"0": "x86", "5": "arm", "6": "ia64", "9": "amd64", "12": "arm64"}[wmicValue(cpuInfo, "Architecture")], firstNonEmpty(os.Getenv("PROCESSOR_ARCHITEW6432"), firstNonEmpty(os.Getenv("PROCESSOR_ARCHITECTURE"), hardwareArch)))
		if mem := wmicValue(runCmd("wmic computersystem get TotalPhysicalMemory /value", 4, maxCmdOutput), "TotalPhysicalMemory"); mem != "" {
			if n, err := strconv.ParseFloat(mem, 64); err == nil {
				memory = strconv.FormatFloat(n/(1024*1024*1024), 'f', 1, 64) + " GB"
			}
		}
		uuid = wmicValue(runCmd("wmic csproduct get UUID /value", 4, maxCmdOutput), "UUID")
		netinfo = collectNetworkWindows()
		if a := wmicValue(runCmd("wmic os get OSArchitecture /value", 4, maxCmdOutput), "OSArchitecture"); a != "" {
			arch = a
		}
		kernel = wmicValue(runCmd("wmic os get Version /value", 3, maxCmdOutput), "Version")
	case "linux":
		hardwareArch = firstNonEmpty(runCmd("uname -m", 2, 128), hardwareArch)
		cpu = linuxCPUModel()
		memory = linuxMemory()
		uuid = linuxUUID()
		netinfo = collectNetworkLinux()
		kernel = strings.TrimSpace(readTextLimited("/proc/sys/kernel/osrelease", 128))
		if kernel == "" {
			kernel = runCmd("uname -r", 2, 1024)
		}
	default:
		if runtime.GOOS == "darwin" && strings.TrimSpace(runCmd("sysctl -n hw.optional.arm64", 2, 128)) == "1" {
			hardwareArch = "arm64"
		}
		cpu = runCmd("sysctl -n machdep.cpu.brand_string", 2, 1024)
		if mem := strings.TrimSpace(runCmd("sysctl -n hw.memsize", 2, 1024)); mem != "" {
			if n, err := strconv.ParseFloat(mem, 64); err == nil {
				memory = strconv.FormatFloat(n/(1024*1024*1024), 'f', 1, 64) + " GB"
			}
		}
		uuid = runCmd("sysctl -n kern.uuid", 2, 1024)
		netinfo = collectNetworkIfaces()
		kernel = runCmd("uname -r", 2, 1024)
		if dns := linuxDNS(); dns != "" {
			netinfo["DNS服务器"] = dns
		}
	}

	primary := pickPrimaryIPv4(netinfo["IPv4地址"])
	hostCache = map[string]string{
		"本机IP":   clip(primary, maxCSVCell, false),
		"操作系统":   clip(osName, maxCSVCell, false),
		"主机名":    clip(hostname, maxCSVCell, false),
		"UUID":   clip(uuid, maxCSVCell, false),
		"系统架构":   normalizeArchitecture(firstNonEmpty(hardwareArch, arch)),
		"内核版本":   clip(kernel, maxCSVCell, false),
		"CPU型号":  clip(cpu, maxCSVCell, false),
		"内存容量":   clip(memory, maxCSVCell, false),
		"IPv4地址": clip(netinfo["IPv4地址"], maxCSVCell, true),
		"IPv6地址": clip(netinfo["IPv6地址"], maxCSVCell, true),
		"MAC地址":  clip(netinfo["MAC地址"], maxCSVCell, true),
		"子网掩码":   clip(netinfo["子网掩码"], maxCSVCell, true),
		"默认网关":   clip(netinfo["默认网关"], maxCSVCell, false),
		"DNS服务器": clip(netinfo["DNS服务器"], maxCSVCell, true),
	}
	return hostCache
}

func getOSInfo() string {
	if runtime.GOOS == "windows" {
		cap := wmicValue(runCmd("wmic os get Caption,Version /value", 3, maxCmdOutput), "Caption")
		ver := wmicValue(runCmd("wmic os get Caption,Version /value", 3, maxCmdOutput), "Version")
		s := strings.TrimSpace(cap + " " + ver)
		if s != "" {
			return clip(s, maxCSVCell, false)
		}
		return runtime.GOOS
	}
	text := readTextLimited("/etc/os-release", 8192)
	if text != "" {
		info := map[string]string{}
		for _, line := range strings.Split(text, "\n") {
			if i := strings.Index(line, "="); i > 0 {
				info[line[:i]] = strings.Trim(line[i+1:], `"`)
			}
		}
		name := info["PRETTY_NAME"]
		if name == "" {
			name = info["NAME"]
		}
		ver := info["VERSION_ID"]
		if name != "" && ver != "" && !strings.Contains(name, ver) {
			return clip(name+" "+ver, maxCSVCell, false)
		}
		if name != "" {
			return clip(name, maxCSVCell, false)
		}
		return clip(ver, maxCSVCell, false)
	}
	if s := runCmd("uname -sr", 3, 1024); s != "" {
		return clip(s, maxCSVCell, false)
	}
	return runtime.GOOS + " " + runtime.GOARCH
}

func linuxCPUModel() string {
	hardware, cpuModel, implementer, part := "", "", "", ""
	for _, line := range strings.Split(readTextLimited("/proc/cpuinfo", 64*1024), "\n") {
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:i]))
		val := strings.TrimSpace(line[i+1:])
		if val == "" {
			continue
		}
		switch key {
		case "model name":
			return val
		case "hardware":
			hardware = val
		case "cpu model":
			cpuModel = val
		case "cpu implementer":
			implementer = val
		case "cpu part":
			part = val
		}
	}
	if hardware != "" {
		return hardware
	}
	if cpuModel != "" {
		return cpuModel
	}
	return strings.TrimSpace(implementer + " " + part)
}

func linuxMemory() string {
	for _, line := range strings.Split(readTextLimited("/proc/meminfo", 4096), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			if kb, err := strconv.Atoi(parts[1]); err == nil {
				return strconv.FormatFloat(float64(kb)/1024.0/1024.0, 'f', 1, 64) + " GB"
			}
		}
	}
	return ""
}

func linuxUUID() string {
	for _, p := range []string{"/etc/machine-id", "/sys/class/dmi/id/product_uuid"} {
		if v := strings.TrimSpace(readTextLimited(p, 128)); v != "" {
			return strings.TrimSpace(strings.Split(v, "\n")[0])
		}
	}
	return ""
}

func linuxGateway() string {
	var gws []string
	lines := strings.Split(readTextLimited("/proc/net/route", 32*1024), "\n")
	for _, line := range lines[1:] {
		parts := strings.Fields(line)
		if len(parts) < 4 || parts[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseInt(parts[3], 16, 64)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		raw, err := strconv.ParseUint(parts[2], 16, 32)
		if err != nil {
			continue
		}
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(raw))
		gw := net.IP(b).String()
		if gw != "" {
			gws = append(gws, gw)
		}
	}
	return joinUnique(gws, "; ", 8)
}

func linuxDNS() string {
	var servers []string
	for _, line := range strings.Split(readTextLimited("/etc/resolv.conf", 4096), "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 2 && parts[0] == "nameserver" {
			servers = append(servers, parts[1])
		}
	}
	return joinIPs(servers, 8)
}

func collectNetworkLinux() map[string]string {
	info := collectNetworkIfaces()
	info["默认网关"] = linuxGateway()
	info["DNS服务器"] = linuxDNS()
	return info
}

func pickPrimaryIPv4(field string) string {
	var addrs []string
	for _, part := range strings.FieldsFunc(field, func(r rune) bool { return r == '\n' || r == ';' }) {
		ip := plainIP(part)
		if ip == "" || strings.HasPrefix(ip, "169.254.") {
			continue
		}
		addrs = append(addrs, ip)
	}
	for _, ip := range addrs {
		if strings.HasPrefix(ip, "192.168.") {
			return ip
		}
	}
	if len(addrs) > 0 {
		return addrs[0]
	}
	return ""
}

func collectNetworkIfaces() map[string]string {
	var ipv4s, ipv6s, macs, masks []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return map[string]string{"IPv4地址": "", "IPv6地址": "", "MAC地址": "", "子网掩码": "", "默认网关": "", "DNS服务器": ""}
	}
	for _, iface := range ifaces {
		name := iface.Name
		if name == "lo" || name == "lo0" ||
			strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "cali") ||
			strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "awdl") ||
			strings.HasPrefix(name, "llw") || strings.HasPrefix(name, "bridge") ||
			strings.HasPrefix(name, "gif") || strings.HasPrefix(name, "stf") {
			continue
		}
		if mac := iface.HardwareAddr.String(); mac != "" && mac != "00:00:00:00:00:00" {
			macs = append(macs, mac)
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLoopback() {
				continue
			}
			if v4 := ipn.IP.To4(); v4 != nil {
				ipv4s = append(ipv4s, v4.String())
				if m := net.IP(ipn.Mask).To4(); m != nil {
					masks = append(masks, m.String())
				}
			} else if ipn.IP.To16() != nil {
				ipv6s = append(ipv6s, ipn.IP.String())
			}
		}
	}
	return map[string]string{
		"IPv4地址": joinIPs(ipv4s, 12),
		"IPv6地址": joinIPs(ipv6s, 12),
		"MAC地址":  joinUnique(macs, "\n", 12),
		"子网掩码":   joinIPs(masks, 12),
		"默认网关":   "",
		"DNS服务器": "",
	}
}

func wmicValue(raw, key string) string {
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, key+"=") {
			return strings.TrimSpace(line[len(key)+1:])
		}
	}
	return ""
}

func collectNetworkWindows() map[string]string {
	raw := runCmd("wmic nicconfig where IPEnabled=true get MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder /value", 5, maxCmdOutput)
	var ipv4s, ipv6s, macs, masks, gws, dns []string
	cur := map[string]string{}
	flush := func() {
		if len(cur) == 0 {
			return
		}
		if mac := cur["MACAddress"]; mac != "" {
			macs = append(macs, mac)
		}
		splitWMIC := func(val string) []string {
			val = strings.Trim(val, "{}")
			var out []string
			for _, item := range strings.Split(val, ",") {
				item = strings.Trim(strings.TrimSpace(item), `"`)
				if item != "" {
					out = append(out, item)
				}
			}
			return out
		}
		for _, item := range splitWMIC(cur["IPAddress"]) {
			if strings.Contains(item, ":") {
				ipv6s = append(ipv6s, item)
			} else {
				ipv4s = append(ipv4s, item)
			}
		}
		masks = append(masks, splitWMIC(cur["IPSubnet"])...)
		gws = append(gws, splitWMIC(cur["DefaultIPGateway"])...)
		dns = append(dns, splitWMIC(cur["DNSServerSearchOrder"])...)
		cur = map[string]string{}
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			continue
		}
		if i := strings.Index(line, "="); i > 0 {
			cur[line[:i]] = line[i+1:]
		}
	}
	flush()
	return map[string]string{
		"IPv4地址": joinIPs(ipv4s, 12),
		"IPv6地址": joinIPs(ipv6s, 12),
		"MAC地址":  joinUnique(macs, "\n", 12),
		"子网掩码":   joinIPs(masks, 12),
		"默认网关":   joinIPs(gws, 8),
		"DNS服务器": joinIPs(dns, 8),
	}
}

// ---- process.go ----
var (
	exeCache     = map[string]string{}
	exeMu        sync.Mutex
	listenInodes map[string]int
	fdReadsUsed  int
)

func getProcessList() []Process {
	if runtime.GOOS == "windows" {
		return windowsProcessList()
	}
	if runtime.GOOS == "linux" {
		if procs := processListFromProc(); len(procs) > 0 {
			return procs
		}
	}
	return processListFromPS()
}

func processListFromProc() []Process {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var procs []Process
	scanned := 0
	for _, e := range entries {
		if scanned >= maxProcesses {
			break
		}
		// 麒麟 /proc 的 d_type 常为 DT_UNKNOWN，e.IsDir() 会把 PID 目录全跳过
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		scanned++
		raw, err := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
		if err != nil {
			continue
		}
		if len(raw) > 8192 {
			raw = raw[:8192]
		}
		cmdline := strings.TrimSpace(string(bytesReplaceNull(raw)))
		if cmdline == "" {
			cmdline = strings.TrimSpace(readTextLimited(filepath.Join("/proc", pid, "comm"), 256))
		}
		if cmdline != "" {
			procs = append(procs, Process{PID: pid, Cmdline: cmdline})
		}
	}
	return procs
}

func bytesReplaceNull(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c == 0 {
			out[i] = ' '
		} else {
			out[i] = c
		}
	}
	return out
}

func attachProcessExecutables(processes []Process, output string) []Process {
	paths := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			continue
		}
		pid, path := strings.TrimSpace(line[:i]), strings.TrimSpace(line[i:])
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		if filepath.IsAbs(path) && fileExists(path) {
			paths[pid] = realPath(path)
		}
	}
	for i := range processes {
		if path := paths[processes[i].PID]; path != "" {
			processes[i].Exe = path
			setExeCache(processes[i].PID, path)
		}
	}
	return processes
}

func attachDarwinLsofExecutables(processes []Process, output string) []Process {
	paths := map[string]string{}
	pid := ""
	wantName := false
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			candidate := strings.TrimSpace(line[1:])
			if _, err := strconv.Atoi(candidate); err == nil {
				pid = candidate
			} else {
				pid = ""
			}
			wantName = false
		case 'f':
			wantName = pid != "" && line[1:] == "txt" && paths[pid] == ""
		case 'n':
			if !wantName || pid == "" {
				continue
			}
			path := strings.TrimSpace(line[1:])
			if filepath.IsAbs(path) && fileExists(path) {
				paths[pid] = realPath(path)
			}
			wantName = false
		}
	}
	for i := range processes {
		if path := paths[processes[i].PID]; path != "" {
			processes[i].Exe = path
			setExeCache(processes[i].PID, path)
		}
	}
	return processes
}

func processListFromPS() []Process {
	out := runCmd("ps -ww -eo pid=,args=", 6, maxPSOutput)
	if out == "" {
		out = runCmd("ps aux", 6, maxPSOutput)
	}
	var procs []Process
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(strings.ToLower(line), "pid") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		pid := parts[0]
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		cmdline := ""
		if i := strings.IndexAny(line, " \t"); i > 0 {
			cmdline = strings.TrimSpace(line[i:])
		}
		procs = append(procs, Process{PID: pid, Cmdline: cmdline})
		if len(procs) >= maxProcesses {
			break
		}
	}
	if runtime.GOOS == "darwin" {
		procs = attachProcessExecutables(procs, runCmdArgv([]string{"ps", "-ww", "-axo", "pid=,comm="}, 3, maxPSOutput))
		// ps(1) may expose only an application display name (for example
		// "Raycast Backend"). lsof's first txt mapping is the real executable.
		procs = attachDarwinLsofExecutables(procs, runCmdArgv([]string{"lsof", "-n", "-Fpn", "-d", "txt"}, 5, maxPSOutput))
	}
	return procs
}

func windowsProcessList() []Process {
	// Windows Server 2003 WMIC creates TempWmicBatchFile.bat in the current
	// directory for /format:csv. /value is available there and avoids that
	// formatter side effect.
	out := runCmd("wmic process get ProcessId,CommandLine,ExecutablePath /value", 8, maxPSOutput)
	return parseWindowsProcessListValue(out)
}

func parseWindowsProcessListValue(out string) []Process {
	var procs []Process
	values := map[string]string{}
	appendCurrent := func() {
		pid := strings.TrimSpace(values["processid"])
		if _, err := strconv.Atoi(pid); err == nil {
			exe := strings.TrimSpace(values["executablepath"])
			cmdline := strings.TrimSpace(values["commandline"])
			if cmdline == "" {
				cmdline = exe
			}
			if exe != "" {
				setExeCache(pid, exe)
			}
			procs = append(procs, Process{PID: pid, Cmdline: cmdline, Exe: exe})
		}
		values = map[string]string{}
	}
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			appendCurrent()
			if len(procs) >= maxProcesses {
				break
			}
			continue
		}
		if i := strings.Index(line, "="); i > 0 {
			values[strings.ToLower(strings.TrimSpace(line[:i]))] = line[i+1:]
		}
	}
	if len(procs) < maxProcesses {
		appendCurrent()
	}
	return procs
}

func setExeCache(pid, path string) {
	exeMu.Lock()
	exeCache[pid] = path
	exeMu.Unlock()
}

func processExePath(pid string) string {
	if pid == "" {
		return ""
	}
	exeMu.Lock()
	if v, ok := exeCache[pid]; ok {
		exeMu.Unlock()
		return v
	}
	exeMu.Unlock()
	if runtime.GOOS != "linux" {
		setExeCache(pid, "")
		return ""
	}
	p, err := os.Readlink(filepath.Join("/proc", pid, "exe"))
	path := ""
	if err == nil {
		path = strings.TrimSuffix(p, " (deleted)")
	}
	setExeCache(pid, path)
	return path
}

func processExeBase(pid string) string {
	p := processExePath(pid)
	if p == "" {
		return ""
	}
	return strings.ToLower(filepath.Base(p))
}

func addPIDPort(dst map[string][]int, pid string, port int) {
	if pid == "" || port <= 0 {
		return
	}
	for _, p := range dst[pid] {
		if p == port {
			return
		}
	}
	dst[pid] = append(dst[pid], port)
}

func getListenInodes() map[string]int {
	out := map[string]int{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		lines := strings.Split(readTextLimited(f, 256*1024), "\n")
		for _, line := range lines[1:] {
			parts := strings.Fields(line)
			if len(parts) < 10 || parts[3] != "0A" {
				continue
			}
			local := parts[1]
			inode := parts[9]
			i := strings.LastIndex(local, ":")
			if i < 0 {
				continue
			}
			port, err := strconv.ParseInt(local[i+1:], 16, 64)
			if err == nil {
				out[inode] = int(port)
			}
		}
	}
	return out
}

func portsForPIDs(pids []string) map[string][]int {
	pidPorts := map[string][]int{}
	if runtime.GOOS == "windows" || len(pids) == 0 {
		return pidPorts
	}
	if listenInodes == nil {
		listenInodes = getListenInodes()
	}
	if len(listenInodes) == 0 {
		return pidPorts
	}
	for _, pid := range pids {
		if pid == "" || fdReadsUsed >= maxFDTotal {
			break
		}
		fdDir := filepath.Join("/proc", pid, "fd")
		entries, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for i, e := range entries {
			if i >= maxFDPerProc || fdReadsUsed >= maxFDTotal {
				break
			}
			fdReadsUsed++
			link, err := os.Readlink(filepath.Join(fdDir, e.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if port, ok := listenInodes[inode]; ok {
				addPIDPort(pidPorts, pid, port)
			}
		}
	}
	return pidPorts
}

func getListeningPorts() map[string][]int {
	pidPorts := map[string][]int{}
	switch runtime.GOOS {
	case "windows":
		re := regexp.MustCompile(`(?i)TCP\s+\S+:(\d+)\s+\S+\s+LISTENING\s+(\d+)`)
		for _, line := range strings.Split(runCmd("netstat -ano", 3, maxCmdOutput), "\n") {
			m := re.FindStringSubmatch(line)
			if m != nil {
				port, _ := strconv.Atoi(m[1])
				addPIDPort(pidPorts, m[2], port)
			}
		}
	case "darwin":
		for _, line := range strings.Split(runCmd("lsof -nP -iTCP -sTCP:LISTEN", 3, maxCmdOutput), "\n")[1:] {
			parts := strings.Fields(line)
			if len(parts) < 9 {
				continue
			}
			if m := regexp.MustCompile(`:(\d+)$`).FindStringSubmatch(parts[8]); m != nil {
				port, _ := strconv.Atoi(m[1])
				addPIDPort(pidPorts, parts[1], port)
			}
		}
	case "linux":
		// 端口只在规则命中 PID 上通过 fd 关联
	}
	return pidPorts
}

func resolveProcessExe(proc Process, rule Rule) string {
	if proc.Exe != "" {
		return realPath(proc.Exe)
	}
	if p := processExePath(proc.PID); p != "" {
		return realPath(p)
	}
	tokens := argumentTokens(proc.Cmdline)
	if len(tokens) > 0 {
		cand := strings.Trim(tokens[0], `"'`)
		if filepath.IsAbs(cand) || strings.Contains(cand, string(os.PathSeparator)) {
			if fileExists(cand) {
				return realPath(cand)
			}
			// Preserve unquoted spaces in ps output without inventing a PATH executable.
			for index, ch := range proc.Cmdline {
				if ch == ' ' && index > 0 && fileExists(proc.Cmdline[:index]) {
					return realPath(proc.Cmdline[:index])
				}
			}
			return ""
		}
		if p := safeWhich(filepath.Base(cand)); p != "" {
			return realPath(p)
		}
	}
	for _, b := range rule.BinaryNames {
		if p := resolveBinary(b, proc.PID); p != "" {
			return realPath(p)
		}
	}
	return ""
}

func resolveBinary(name, pid string) string {
	want := strings.ToLower(filepath.Base(name))
	wantBase := strings.TrimSuffix(want, ".sh")
	if pid != "" && runtime.GOOS != "windows" {
		exe := processExePath(pid)
		if exe != "" {
			exeName := strings.ToLower(filepath.Base(exe))
			if exeName == want || exeName == wantBase {
				return exe
			}
		}
	}
	return safeWhich(name)
}

func preferredBinDirs() []string {
	home, _ := os.UserHomeDir()
	cands := []string{"/opt/homebrew/bin", "/usr/local/bin", "/opt/homebrew/sbin", "/usr/local/sbin"}
	if home != "" && home != "/" {
		cands = append(cands, filepath.Join(home, ".local", "bin"), filepath.Join(home, ".npm-global", "bin"))
	}
	if runtime.GOOS == "windows" {
		cands = append(cands, `C:\Program Files\Git\cmd`, `C:\Program Files\nodejs`)
	}
	var out []string
	seen := map[string]bool{}
	for _, d := range cands {
		if d == "" || seen[d] || strings.Contains(d, ".app/") || !dirExists(d) {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

func safeWhich(name string) string {
	base := filepath.Base(name)
	if base == "" || !safeBinRe.MatchString(base) {
		return ""
	}
	if p, err := lookPath(base); err == nil && fileExists(p) {
		return p
	}
	for _, d := range preferredBinDirs() {
		cand := filepath.Join(d, base)
		if fileExists(cand) {
			return cand
		}
		if runtime.GOOS == "windows" {
			for _, ext := range []string{".exe", ".cmd", ".bat"} {
				if fileExists(cand + ext) {
					return cand + ext
				}
			}
		}
	}
	return ""
}

func lookPath(name string) (string, error) {
	return lookPathEnv(name, os.Getenv("PATH"))
}

func lookPathEnv(name, pathEnv string) (string, error) {
	if pathEnv == "" && runtime.GOOS != "windows" {
		pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		if fileExists(cand) {
			return cand, nil
		}
		if runtime.GOOS == "windows" {
			for _, ext := range []string{".exe", ".cmd", ".bat"} {
				if fileExists(cand + ext) {
					return cand + ext, nil
				}
			}
		}
	}
	return "", os.ErrNotExist
}

// ---- rules.go ----
func resolveRulesPath(explicit, exeDir string) string {
	if explicit != "" {
		return explicit
	}
	cands := []string{
		filepath.Join(exeDir, "rules", "services.yaml"),
		filepath.Join(exeDir, "services.yaml"),
		filepath.Join(exeDir, "..", "services.yaml"),
	}
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, filepath.Join(wd, "services.yaml"), filepath.Join(wd, "rules", "services.yaml"))
	}
	for _, c := range cands {
		if fileExists(c) {
			return c
		}
	}
	return cands[0]
}

func loadRules(path string) RulesFile {
	var data []byte
	if st, err := os.Stat(path); err == nil && st.Size() > 0 && st.Size() <= maxRulesBytes {
		data, _ = os.ReadFile(path)
	}
	if len(data) == 0 {
		data = embeddedRulesYAML
	}
	if len(data) == 0 || int64(len(data)) > maxRulesBytes {
		return RulesFile{Categories: map[string]Category{}}
	}
	var rf RulesFile
	if err := yaml.Unmarshal(data, &rf); err != nil || rf.Categories == nil {
		return RulesFile{Categories: map[string]Category{}}
	}
	return rf
}

func ruleIsEnterprise(categoryID string, cat Category, rule Rule) bool {
	if rule.Enterprise != nil {
		return *rule.Enterprise
	}
	if cat.Enterprise != nil {
		return *cat.Enterprise
	}
	if enterpriseServices[strings.ToLower(rule.Name)] {
		return true
	}
	return enterpriseCategories[categoryID]
}

func serviceNameVariants(name string) map[string]bool {
	name = strings.ToLower(name)
	out := map[string]bool{name: true}
	for _, r := range name {
		if unicode.IsDigit(r) {
			return out
		}
	}
	if strings.HasSuffix(name, "d") && len(name) > 1 {
		out[name[:len(name)-1]] = true
	} else {
		out[name+"d"] = true
	}
	return out
}

func excludeKeywords(rule Rule) map[string]bool {
	ex := map[string]bool{}
	for k := range defaultExcludeExe {
		ex[k] = true
	}
	for _, k := range rule.ProcessExcludeKeywords {
		ex[strings.ToLower(k)] = true
	}
	for _, item := range append(append([]string{}, rule.ProcessKeywords...), rule.BinaryNames...) {
		item = strings.ToLower(item)
		delete(ex, item)
		for v := range serviceNameVariants(item) {
			delete(ex, v)
		}
	}
	return ex
}

func executableMatches(exeName, firstName string, names map[string]bool) bool {
	for _, cand := range []string{exeName, firstName} {
		if cand == "" {
			continue
		}
		if names[cand] {
			return true
		}
		// sshd: user@pts/0
		if i := strings.IndexByte(cand, ':'); i > 0 && !strings.ContainsAny(cand[:i], `/\\`) {
			if names[cand[:i]] {
				return true
			}
		}
		for kw := range names {
			if strings.HasPrefix(cand, kw) && len(cand) > len(kw) {
				next := cand[len(kw)]
				if next == '.' || next == '2' || next == '3' || unicode.IsDigit(rune(next)) {
					return true
				}
			}
		}
	}
	return false
}

func cmdlineExecName(cmdline string) string {
	fields := strings.Fields(cmdline)
	if len(fields) == 0 {
		return ""
	}
	first := fields[0]
	if strings.HasPrefix(first, "/") || strings.Contains(first, `\`) {
		return strings.ToLower(filepath.Base(first))
	}
	return strings.ToLower(first)
}

func keywordAllowsCmdline(keyword string) bool {
	item := strings.ToLower(keyword)
	if item == "" {
		return false
	}
	if strings.HasPrefix(item, "-d") && strings.Contains(item, "=") {
		return true
	}
	if strings.Contains(item, ".") {
		return true
	}
	if strings.Contains(item, "-") && len(item) >= 6 {
		return true
	}
	if cmdlineFallbackNames[item] || cmdlineFallbackNames[strings.TrimRight(item, "d")] {
		return true
	}
	if i := strings.LastIndex(item, "."); i >= 0 {
		return cmdlineFallbackNames[item[i+1:]]
	}
	return false
}

func textHasAny(text string, kws []string) bool {
	if len(kws) == 0 {
		return false
	}
	low := strings.ToLower(text)
	for _, k := range kws {
		if k != "" && strings.Contains(low, strings.ToLower(k)) {
			return true
		}
	}
	return false
}

func procTextBlob(proc Process) string {
	return strings.ToLower(processExePath(proc.PID) + " " + proc.Cmdline)
}

func processMatchesRule(proc Process, rule Rule, names map[string]bool, raw []string, ex map[string]bool, matchKeywords bool) bool {
	if len(names) == 0 {
		return false
	}
	exeName := processExeBase(proc.PID)
	if ex[exeName] {
		return false
	}
	first := cmdlineExecName(proc.Cmdline)
	if ex[first] {
		return false
	}
	matched := executableMatches(exeName, first, names)
	if !matched && matchKeywords {
		need := false
		for _, item := range raw {
			if keywordAllowsCmdline(item) {
				need = true
				break
			}
		}
		if need && textHasAny(proc.Cmdline, raw) {
			matched = true
		}
	}
	if !matched {
		return false
	}
	blob := procTextBlob(proc)
	if textHasAny(blob, rule.PathExcludeKeywords) {
		return false
	}
	if len(rule.PathKeywords) > 0 && !textHasAny(blob, rule.PathKeywords) {
		return false
	}
	return true
}

func matchProcesses(rule Rule, processes []Process, byBinary bool) []Process {
	names := map[string]bool{}
	var raw []string
	if byBinary {
		if len(rule.BinaryNames) == 0 {
			return nil
		}
		for _, item := range rule.BinaryNames {
			for v := range serviceNameVariants(item) {
				names[v] = true
			}
		}
	} else {
		if len(rule.ProcessKeywords) == 0 {
			return nil
		}
		for _, item := range rule.ProcessKeywords {
			raw = append(raw, item)
			for v := range serviceNameVariants(item) {
				names[v] = true
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	ex := excludeKeywords(rule)
	var out []Process
	seen := map[string]bool{}
	for _, proc := range processes {
		if proc.PID != "" && seen[proc.PID] {
			continue
		}
		if isSelfCollector(proc) || isKernelOrEmpty(proc) {
			continue
		}
		if processMatchesRule(proc, rule, names, raw, ex, !byBinary) {
			out = append(out, proc)
			if proc.PID != "" {
				seen[proc.PID] = true
			}
		}
	}
	return out
}

func isKernelOrEmpty(proc Process) bool {
	c := strings.TrimSpace(proc.Cmdline)
	if c == "" {
		return true
	}
	if strings.HasPrefix(c, "[") && strings.HasSuffix(c, "]") {
		return true
	}
	// /proc/comm 回填的 kthreadd/kworker 没有方括号，也没有 exe
	if strings.ContainsAny(c, "/\\ \t") {
		return false
	}
	if proc.Exe != "" {
		return false
	}
	if runtime.GOOS != "linux" {
		return false
	}
	return processExePath(proc.PID) == ""
}

var collectorProcessPattern = regexp.MustCompile(`(?:^|[/\\\s])(?:collect_server_info(?:_v[0-9.]+_[0-9]{8})?\.py|collect(?:-(?:linux|darwin|windows)-(?:amd64|arm64))?(?:_v[0-9.]+_[0-9]{8})?(?:\.exe)?)(?:\s|$)`)

func isSelfCollector(proc Process) bool {
	low := strings.ToLower(proc.Cmdline)
	if proc.PID == strconv.Itoa(os.Getpid()) {
		return true
	}
	return collectorProcessPattern.MatchString(low)
}

func isAppBundle(text string) bool {
	low := strings.ToLower(strings.ReplaceAll(text, `\`, "/"))
	return strings.Contains(low, ".app/") || strings.HasSuffix(low, ".app")
}

func isJVMLauncher(name string) bool {
	n := strings.ToLower(filepath.Base(name))
	n = strings.TrimSuffix(n, ".exe")
	return n == "java" || n == "javaw" || strings.HasPrefix(n, "java")
}

func isJVMHomePath(path string) bool {
	low := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	return strings.Contains(low, "/jre/") || strings.Contains(low, "/jdk") ||
		strings.Contains(low, "java.home") || strings.Contains(low, "/jvm/")
}

func ruleAllowsJVMPath(rule Rule) bool {
	if rule.AllowJVMInstallPath {
		return true
	}
	n := strings.ToLower(rule.Name)
	return n == "java" || n == "jdk" || n == "jre"
}

func extractInstallFromCmd(rule Rule, cmdline string) string {
	if rule.InstallPathPattern == "" || cmdline == "" {
		return ""
	}
	re, err := regexp.Compile("(?i)" + rule.InstallPathPattern)
	if err != nil {
		return ""
	}
	m := re.FindStringSubmatch(cmdline)
	if m == nil {
		return ""
	}
	for _, g := range m[1:] {
		g = strings.Trim(strings.TrimSpace(g), `"'`)
		if g != "" {
			return g
		}
	}
	return ""
}

func extractJavaBinDir(proc Process) string {
	if exe := processExePath(proc.PID); exe != "" && isJVMLauncher(filepath.Base(exe)) {
		return filepath.Dir(exe)
	}
	re := regexp.MustCompile(`(^|\s)([^\s]*?/bin/java(?:\d+)?)(?:\s|$)`)
	if m := re.FindStringSubmatch(proc.Cmdline); m != nil {
		return filepath.Dir(m[2])
	}
	return ""
}

func extractTomcatHome(proc Process) string {
	re := regexp.MustCompile(`-Dcatalina\.(?:home|base)=([^\s]+)`)
	if m := re.FindStringSubmatch(proc.Cmdline); m != nil {
		return strings.Trim(m[1], `"'`)
	}
	re = regexp.MustCompile(`((?:/[^:\s]+)/apache-tomcat-[^/:\s]+)/(?:bin|lib|conf)`)
	if m := re.FindStringSubmatch(proc.Cmdline); m != nil {
		return m[1]
	}
	return ""
}

func extractESHome(proc Process) string {
	patterns := []string{
		`-Des\.path\.home=([^\s]+)`,
		`-Des\.distribution\.home=([^\s]+)`,
		`((?:/[^:\s]+)/elasticsearch(?:[_-][^/:\s]*)?)/(?:bin|lib|modules|config|logs)`,
	}
	for _, p := range patterns {
		re := regexp.MustCompile(p)
		if m := re.FindStringSubmatch(proc.Cmdline); m != nil {
			for _, g := range m[1:] {
				if g != "" {
					return strings.Trim(g, `"'`)
				}
			}
		}
	}
	return ""
}

func findInstallPath(rule Rule, proc *Process) string {
	allowJVM := ruleAllowsJVMPath(rule)
	accept := func(path string) bool {
		return path != "" && (allowJVM || !isJVMHomePath(path))
	}
	if proc != nil {
		if allowJVM {
			if d := extractJavaBinDir(*proc); d != "" {
				return d
			}
		}
		switch strings.ToLower(rule.Name) {
		case "tomcat":
			if h := extractTomcatHome(*proc); accept(h) {
				return h
			}
		case "elasticsearch":
			if h := extractESHome(*proc); accept(h) {
				return h
			}
		}
		if from := extractInstallFromCmd(rule, proc.Cmdline); accept(from) {
			return from
		}
		exe := processExePath(proc.PID)
		exeName := strings.ToLower(filepath.Base(exe))
		if exe != "" && isJVMLauncher(exeName) && allowJVM {
			return filepath.Dir(exe)
		}
		if exe != "" && !isJVMLauncher(exeName) && accept(exe) {
			return filepath.Dir(exe)
		}
		fields := strings.Fields(proc.Cmdline)
		if len(fields) > 0 {
			cand := strings.Trim(fields[0], `"'`)
			if strings.HasPrefix(cand, "/") && !isJVMLauncher(filepath.Base(cand)) && accept(filepath.Dir(cand)) {
				return filepath.Dir(cand)
			}
		}
		for _, b := range rule.BinaryNames {
			if p := resolveBinary(b, proc.PID); accept(p) {
				return filepath.Dir(p)
			}
		}
	}
	for _, b := range rule.BinaryNames {
		if p := resolveBinary(b, ""); accept(p) {
			return filepath.Dir(p)
		}
	}
	for _, hint := range rule.InstallPathHints {
		h := expandHint(hint)
		if h == "" || (!fileExists(h) && !dirExists(h)) {
			continue
		}
		if len(rule.BinaryNames) == 0 {
			if dirExists(h) || fileExists(h) {
				return h
			}
		}
		for _, b := range rule.BinaryNames {
			name := filepath.Base(b)
			for _, cand := range []string{filepath.Join(h, name), filepath.Join(h, "bin", name)} {
				if fileExists(cand) {
					return filepath.Dir(cand)
				}
			}
		}
	}
	if runtime.GOOS == "windows" {
		if reg := winRegistryRuleInfo(rule); reg.Path != "" {
			return reg.Path
		}
	}
	return ""
}

func instanceKey(rule Rule, proc Process) string {
	if ruleAllowsJVMPath(rule) || rule.InstanceByPID {
		if proc.PID != "" {
			return "pid:" + proc.PID
		}
	}
	install := findInstallPath(rule, &proc)
	if install != "" && !isJVMHomePath(install) {
		return install
	}
	if proc.PID != "" {
		return "pid:" + proc.PID
	}
	if install != "" {
		return install
	}
	return proc.Cmdline
}

// ---- version.go ----
var (
	nodeBinVerRe     = regexp.MustCompile(`node\.js/v?(\d+\.\d+\.\d+[0-9A-Za-z.+-]*)`)
	nodeInstallVerRe = regexp.MustCompile(`(?i)(?:Cellar/node|versions/node|node-versions)/v?(\d+\.\d+\.\d+)|(?:^|/)node-v(\d+\.\d+\.\d+)`)
	pyBinVerRe       = regexp.MustCompile(`(?i)(?:^|[/\\])python(\d+\.\d+(?:\.\d+)?)(?:\.exe)?$`)
	pyFrameworkRe    = regexp.MustCompile(`(?i)Python\d*\.framework/Versions/(\d+\.\d+(?:\.\d+)?)`)
	pyCellarRe       = regexp.MustCompile(`(?i)Cellar/python@?(\d+\.\d+(?:\.\d+)?)/`)
	osPkgCache       = map[string]pkgMeta{}
	binMetaCache     = map[string]string{}
)

func versionFromExePath(exePath string) string {
	if exePath == "" {
		return ""
	}
	text := strings.ReplaceAll(realPath(exePath), `\`, "/")
	if m := semverRe.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if m := regexp.MustCompile(`/Versions/(\d+\.\d+)(?:/|$)`).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if m := regexp.MustCompile(`Cellar/[^/]+/(\d+\.\d+(?:\.\d+)?)(?:/|$)`).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if m := regexp.MustCompile(`/v(\d+\.\d+\.\d+)/`).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

func formatNodeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(v), "v") {
		return "v" + v[1:]
	}
	if regexp.MustCompile(`^\d+\.\d+`).MatchString(v) {
		return "v" + v
	}
	return v
}

func nodeVersionFromExe(exePath string) string {
	exePath = realPath(exePath)
	if exePath == "" {
		return ""
	}
	text := strings.ReplaceAll(exePath, `\`, "/")
	if m := nodeInstallVerRe.FindStringSubmatch(text); m != nil {
		for _, g := range m[1:] {
			if g != "" {
				return g
			}
		}
	}
	if isAppBundle(exePath) {
		return ""
	}
	p := exePath
	for i := 0; i < 3; i++ {
		p = filepath.Dir(p)
		if v := parseNodeVersionH(readTextLimited(filepath.Join(p, "include", "node", "node_version.h"), 4096)); v != "" {
			return v
		}
	}
	data := readBytesLimited(exePath, 2*1024*1024)
	if m := nodeBinVerRe.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

func parseNodeVersionH(text string) string {
	var parts []string
	for _, key := range []string{"NODE_MAJOR_VERSION", "NODE_MINOR_VERSION", "NODE_PATCH_VERSION"} {
		re := regexp.MustCompile(`#define\s+` + key + `\s+(\d+)`)
		m := re.FindStringSubmatch(text)
		if m == nil {
			return ""
		}
		parts = append(parts, m[1])
	}
	return strings.Join(parts, ".")
}

func pythonVersionFromExe(exePath string) string {
	exePath = realPath(exePath)
	if exePath == "" {
		return ""
	}
	text := strings.ReplaceAll(exePath, `\`, "/")
	if m := regexp.MustCompile(`(?i)(?:Cellar/python(?:@[0-9.]+)?/|cpython-)([0-9]+\.[0-9]+\.[0-9]+)`).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if m := pyBinVerRe.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	cellar, framework := "", ""
	if m := pyCellarRe.FindStringSubmatch(text); m != nil {
		cellar = m[1]
	}
	if m := pyFrameworkRe.FindStringSubmatch(text); m != nil {
		framework = m[1]
	}
	p := exePath
	for i := 0; i < 8; i++ {
		p = filepath.Dir(p)
		include := filepath.Join(p, "include")
		entries, err := os.ReadDir(include)
		if err == nil {
			for _, e := range entries {
				if e.IsDir() && strings.HasPrefix(strings.ToLower(e.Name()), "python") {
					if v := parsePatchlevel(readTextLimited(filepath.Join(include, e.Name(), "patchlevel.h"), 4096)); v != "" {
						return v
					}
				}
			}
		}
		if v := parsePatchlevel(readTextLimited(filepath.Join(p, "patchlevel.h"), 4096)); v != "" {
			return v
		}
	}
	if framework != "" {
		return framework
	}
	return cellar
}

func parsePatchlevel(text string) string {
	m := regexp.MustCompile(`#define\s+PY_VERSION\s+"([^"]+)"`).FindStringSubmatch(text)
	if m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func javaVersionFromExe(exePath string) string {
	exePath = realPath(exePath)
	if exePath == "" {
		return ""
	}
	if v := readVersionSidecars(filepath.Dir(exePath), exePath, `JAVA_VERSION="([^"]+)"`, "java"); v != "" {
		return v
	}
	text := strings.ReplaceAll(exePath, `\`, "/")
	if m := regexp.MustCompile(`(?i)(?:jdk-?|jre-?|temurin-?)(\d+(?:\.\d+){1,3})`).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

func phpVersionFromExe(exePath string) string {
	text := strings.ReplaceAll(realPath(exePath), `\`, "/")
	if m := regexp.MustCompile(`(?i)(?:^|/)php(?:-|\.?@?)(\d+\.\d+(?:\.\d+)?)(?:/|$)`).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if m := regexp.MustCompile(`(?i)Cellar/php(?:@[\d.]+)?/(\d+\.\d+(?:\.\d+)?)`).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return scanExePattern(exePath, `PHP ([\d.]+)`, 512*1024)
}

func goVersionFromExe(exePath string) string {
	text := strings.ReplaceAll(realPath(exePath), `\`, "/")
	if m := regexp.MustCompile(`(?i)Cellar/go/(\d+\.\d+(?:\.\d+)?)`).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if v := readVersionSidecars(filepath.Dir(exePath), exePath, `go([\d.]+)`, "go"); v != "" {
		return v
	}
	return scanExePattern(exePath, `go(\d+\.\d+(?:\.\d+)?)`, 512*1024)
}

func looksUnpacked(path string) bool {
	low := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	for _, m := range []string{"/opt/", "/usr/local/", "tomcat", "weblogic", "middleware", "/var/www/", "jdk", "jre", "node_modules"} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func readVersionSidecars(installPath, exePath, pattern, ruleName string) string {
	ruleLow := strings.ToLower(strings.TrimSpace(ruleName))
	var roots []string
	for _, raw := range []string{installPath, exePath} {
		if raw == "" {
			continue
		}
		p := raw
		for i := 0; i < 5; i++ {
			roots = append(roots, p)
			next := filepath.Dir(p)
			if next == p {
				break
			}
			p = next
		}
	}
	names := []string{"release", "RELEASE", "VERSION", "version.txt", ".version", "version",
		"RELEASE-NOTES", "RELEASE-NOTES.txt", "version.json", "META-INF/MANIFEST.MF", "MANIFEST.MF"}
	seen := map[string]bool{}
	for _, root := range roots {
		if seen[root] {
			continue
		}
		seen[root] = true
		low := strings.ToLower(strings.ReplaceAll(root, `\`, "/"))
		if strings.HasSuffix(low, "/opt/homebrew") || strings.HasSuffix(low, "/usr/local") || strings.HasSuffix(low, "/usr") {
			continue
		}
		for _, name := range names {
			text := readTextLimited(filepath.Join(root, name), 4096)
			if text == "" {
				continue
			}
			if patternIsSpecific(pattern) {
				if v := matchVersion(pattern, text); v != "" {
					return v
				}
			}
			if ruleLow == "java" || ruleLow == "jdk" || ruleLow == "jre" || strings.Contains(strings.ToLower(pattern), "java_version") {
				if m := regexp.MustCompile(`JAVA_VERSION="([^"]+)"`).FindStringSubmatch(text); m != nil {
					return m[1]
				}
			}
			if ruleLow == "go" {
				if m := regexp.MustCompile(`(?im)^go(\d+\.\d+(?:\.\d+)?)\b`).FindStringSubmatch(text); m != nil {
					return m[1]
				}
			}
			if name == "META-INF/MANIFEST.MF" || name == "MANIFEST.MF" {
				for _, key := range []string{"Implementation-Version", "Specification-Version", "Bundle-Version"} {
					if m := regexp.MustCompile(`(?im)^` + key + `:\s*(\S+)`).FindStringSubmatch(text); m != nil {
						return strings.TrimSpace(m[1])
					}
				}
			}
			if name == "version.json" {
				if m := regexp.MustCompile(`"(?:version|Version)"\s*:\s*"([^"]+)"`).FindStringSubmatch(text); m != nil {
					return strings.TrimSpace(m[1])
				}
			}
			if ruleLow == "" || ruleLow == "tomcat" {
				if m := regexp.MustCompile(`(?i)Apache Tomcat Version\s+([\d.]+)`).FindStringSubmatch(text); m != nil {
					return m[1]
				}
			}
		}
		if len(seen) >= 10 {
			break
		}
	}
	return ""
}

func scanExePattern(path, pattern string, budget int) string {
	if path == "" || !patternIsSpecific(pattern) {
		return ""
	}
	if budget > 256*1024 {
		budget = 256 * 1024
	}
	data := readBytesLimited(path, budget)
	if len(data) == 0 {
		return ""
	}
	return matchVersion(pattern, string(data))
}

func versionFromBinaryMetadata(path, name string) string {
	path = realPath(path)
	if path == "" {
		return ""
	}
	if v, ok := binMetaCache[path]; ok {
		return v
	}
	head := readBytesLimited(path, 8)
	ver := ""
	if len(head) >= 2 && head[0] == 'M' && head[1] == 'Z' {
		ver = peProductVersion(path)
	} else if len(head) >= 4 && bytes.Equal(head[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		ver = elfNamedVersion(path, []string{name, strings.TrimSuffix(filepath.Base(path), ".exe")})
	}
	binMetaCache[path] = ver
	return ver
}

var binVersionAliases = map[string][]string{
	"nginx":           {"nginx"},
	"httpd":           {"Apache", "httpd"},
	"apache2":         {"Apache", "apache2"},
	"sshd":            {"OpenSSH"},
	"ssh":             {"OpenSSH"},
	"redis-server":    {"Redis"},
	"redis":           {"Redis"},
	"mysqld":          {"MySQL", "MariaDB"},
	"mariadbd":        {"MariaDB"},
	"postgres":        {"PostgreSQL"},
	"mongod":          {"db version v", "mongod"},
	"memcached":       {"memcached"},
	"haproxy":         {"HAProxy"},
	"etcd":            {"etcd"},
	"dockerd":         {"Docker", "docker"},
	"containerd":      {"containerd"},
	"kubelet":         {"Kubernetes", "kubelet"},
	"java":            {"Java"},
	"php-fpm":         {"PHP"},
	"php":             {"PHP"},
	"node":            {"node.js/", "Node.js"},
	"python":          {"Python"},
	"python3":         {"Python"},
	"python2":         {"Python"},
	"tomcat":          {"Apache Tomcat"},
	"clickhouse":      {"ClickHouse"},
	"vault":           {"Vault"},
	"consul":          {"Consul"},
	"nats-server":     {"nats-server"},
	"rabbitmq-server": {"RabbitMQ"},
	"named":           {"BIND"},
	"vsftpd":          {"vsFTPd", "vsftpd: version"},
	"dovecot":         {"Dovecot"},
	"dmdbms":          {"DM Database Server", "DMDBMS"},
	"dmserver":        {"DM Database Server", "DMDBMS"},
	"kingbase":        {"KingbaseES", "Kingbase"},
}

func elfNamedVersion(path string, names []string) string {
	var blobs [][]byte
	if ef, err := elf.Open(path); err == nil {
		defer ef.Close()
		for _, sec := range ef.Sections {
			if sec == nil {
				continue
			}
			if sec.Name != ".comment" && sec.Name != ".rodata" && sec.Name != ".data" {
				continue
			}
			limit := int64(256 * 1024)
			if sec.Name == ".comment" {
				limit = 4096
			}
			if sec.Size > 0 {
				n := int64(sec.Size)
				if n > limit {
					n = limit
				}
				buf := make([]byte, n)
				if got, rerr := sec.ReadAt(buf, 0); got > 0 && (rerr == nil || rerr == io.EOF) {
					blobs = append(blobs, buf[:got])
				}
			}
		}
	}
	if len(blobs) == 0 {
		data := readBytesLimited(path, 256*1024)
		if len(data) < 16 {
			return ""
		}
		blobs = append(blobs, data)
	}
	return matchNamedVersions(string(bytes.Join(blobs, []byte{0})), names)
}

func matchNamedVersions(text string, names []string) string {
	if text == "" {
		return ""
	}
	var needles []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		if len(name) < 2 {
			continue
		}
		needles = append(needles, binVersionAliases[strings.ToLower(name)]...)
	}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if len(name) < 2 {
			continue
		}
		needles = append(needles, name)
	}
	seen := map[string]bool{}
	for _, needle := range needles {
		key := strings.ToLower(needle)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		esc := regexp.QuoteMeta(needle)
		for _, p := range []string{
			esc + `[/ ]v?(\d+\.\d+(?:\.\d+)?(?:[-+.][\w]+)*)`,
			esc + `[_ ](\d+\.\d+(?:\.\d+)?[p\d]*)`,
			esc + ` version[: ]+v?(\d+\.\d+(?:\.\d+)*)`,
		} {
			if v := matchVersion(p, text); v != "" && digitRe.MatchString(v) && !strings.Contains(strings.ToLower(v), "gcc") {
				return v
			}
		}
	}
	return ""
}

func peProductVersion(path string) string {
	data := readBytesLimited(path, 2*1024*1024)
	needle := utf16le("ProductVersion")
	idx := bytes.Index(data, needle)
	if idx < 0 {
		needle = utf16le("FileVersion")
		idx = bytes.Index(data, needle)
	}
	if idx < 0 {
		return ""
	}
	pos := idx + len(needle)
	for pos+1 < len(data) && data[pos] == 0 && data[pos+1] == 0 {
		pos += 2
	}
	var parts []byte
	for pos+1 < len(data) && pos < idx+len(needle)+128 {
		if data[pos] == 0 && data[pos+1] == 0 {
			break
		}
		parts = append(parts, data[pos], data[pos+1])
		pos += 2
	}
	if len(parts) == 0 {
		return ""
	}
	// decode utf16le roughly
	var b strings.Builder
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i+1] == 0 {
			b.WriteByte(parts[i])
		}
	}
	return cleanPkgVersion(strings.ReplaceAll(b.String(), ",", "."))
}

func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2+2)
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0)
	}
	out = append(out, 0, 0)
	return out
}

func osPackageForPath(path, name string) pkgMeta {
	path = realPath(path)
	if path == "" {
		return pkgMeta{}
	}
	if v, ok := osPkgCache[path]; ok {
		return v
	}
	var meta pkgMeta
	if runtime.GOOS == "windows" {
		meta = winUninstallLookup(path, name)
	} else if runtime.GOOS == "linux" {
		meta = dpkgLookupPath(path)
		if meta.Version == "" {
			meta = rpmLookupPath(path)
		}
	}
	osPkgCache[path] = meta
	return meta
}

func versionFromOSInventory(path, name string) string {
	return osPackageForPath(path, name).Version
}

func formatInstallTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if seconds, err := strconv.ParseInt(raw, 10, 64); err == nil && seconds > 0 {
		return time.Unix(seconds, 0).Format("2006-01-02 15:04:05")
	}
	return raw
}

func formatWindowsInstallDate(raw string) string {
	raw = strings.TrimSpace(raw)
	if matched, _ := regexp.MatchString(`^\d{8}$`, raw); matched {
		return raw[:4] + "-" + raw[4:6] + "-" + raw[6:8]
	}
	if matched, _ := regexp.MatchString(`^\d{4}-\d{2}-\d{2}$`, raw); matched {
		return raw
	}
	return ""
}

func getPackageMeta(path string) (string, string) {
	if path == "" {
		return "", ""
	}
	pkg := osPackageForPath(path, filepath.Base(path))
	return clip(pkg.Publisher, 160, false), clip(pkg.InstallTime, 40, false)
}

var (
	scriptLaunchers = map[string]bool{
		"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "csh": true, "env": true,
		"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	}
	scriptRuntimeRules = map[string]bool{
		"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
		"bash": true, "sh": true, "zsh": true, "dash": true, "node": true, "php": true, "php-fpm": true,
	}
	pythonBinNameRe = regexp.MustCompile(`^python[23](?:\.\d+)?$`)
)

func isForeignLauncher(exePath string, rule Rule) bool {
	if exePath == "" {
		return false
	}
	exeName := strings.ToLower(filepath.Base(exePath))
	ruleName := strings.ToLower(rule.Name)
	if !ruleAllowsJVMPath(rule) {
		if isJVMLauncher(exeName) || isJVMHomePath(exePath) {
			return true
		}
	}
	if !scriptRuntimeRules[ruleName] {
		if scriptLaunchers[exeName] || pythonBinNameRe.MatchString(exeName) {
			return true
		}
	}
	return false
}

func isSystemInstallPath(path string) bool {
	if path == "" {
		return true
	}
	norm := strings.TrimRight(strings.ReplaceAll(realPath(path), `\`, "/"), "/")
	if norm == "" {
		return true
	}
	for _, prefix := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/lib", "/usr/libexec", "/lib", "/proc/fs/nfsd"} {
		if norm == prefix || strings.HasPrefix(norm, prefix+"/") {
			return true
		}
	}
	return false
}

func versionFromRulePackages(rule Rule, install, ownExe string) string {
	if runtime.GOOS != "linux" || len(rule.InstallPackagePatterns) == 0 {
		return ""
	}
	if !isSystemInstallPath(ownExe) || !isSystemInstallPath(install) {
		return ""
	}
	var patterns []*regexp.Regexp
	for _, raw := range rule.InstallPackagePatterns {
		if re, err := regexp.Compile("^(?:" + raw + ")$"); err == nil {
			patterns = append(patterns, re)
		}
	}
	if len(patterns) == 0 {
		return ""
	}
	for i, meta := range installedRuntimePackages() {
		if i >= 20000 {
			break
		}
		if meta.Name == "" || meta.Version == "" {
			continue
		}
		for _, re := range patterns {
			if re.MatchString(meta.Name) {
				return meta.Version
			}
		}
	}
	return ""
}

func versionFromTomcatJar(jarPath string) string {
	f, err := os.Open(jarPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() || info.Size() <= 0 {
		return ""
	}
	zr := boundedZip(f, info.Size())
	if zr == nil {
		return ""
	}
	budget := 32 * 1024
	for i, entry := range zr.File {
		if i >= 512 {
			break
		}
		if !strings.HasSuffix(entry.Name, "ServerInfo.properties") {
			continue
		}
		raw := zipReadEntry(entry, 8192, &budget)
		if len(raw) == 0 {
			continue
		}
		text := string(raw)
		if m := regexp.MustCompile(`(?i)server\.info\s*=\s*Apache Tomcat/([\d.]+)`).FindStringSubmatch(text); m != nil {
			return m[1]
		}
		if m := regexp.MustCompile(`(?i)server\.number\s*=\s*([\d.]+)`).FindStringSubmatch(text); m != nil {
			return m[1]
		}
	}
	return ""
}

func versionFromInstallArtifacts(rule Rule, installPath string) string {
	if installPath == "" {
		return ""
	}
	root := installPath
	if fileExists(root) {
		root = filepath.Dir(root)
	}
	if !dirExists(root) {
		return ""
	}
	lowRoot := strings.ToLower(strings.TrimRight(strings.ReplaceAll(root, `\`, "/"), "/"))
	switch lowRoot {
	case "", "/", "/usr", "/usr/bin", "/usr/sbin", "/opt", "/data", "/var", "/etc":
		return ""
	}
	ruleName := strings.ToLower(rule.Name)
	var relPatterns []string
	relPatterns = append(relPatterns, rule.InstallRelativeArtifacts...)
	for _, artName := range rule.InstallArtifactNames {
		relPatterns = append(relPatterns, artName, filepath.Join("lib", artName), filepath.Join("libs", artName))
	}
	checked := 0
	seen := map[string]bool{}
	for _, rel := range relPatterns {
		if checked >= 12 {
			break
		}
		matches, err := filepath.Glob(filepath.Join(root, rel))
		if err != nil {
			continue
		}
		sort.Strings(matches)
		for _, cand := range matches {
			if checked >= 12 {
				break
			}
			if seen[cand] || !fileExists(cand) {
				continue
			}
			seen[cand] = true
			checked++
			if patternIsSpecific(rule.VersionPattern) {
				if v := matchVersion(rule.VersionPattern, cand); v != "" && digitRe.MatchString(v) {
					return v
				}
			}
			if ruleName == "tomcat" && strings.EqualFold(filepath.Base(cand), "catalina.jar") {
				if v := versionFromTomcatJar(cand); v != "" {
					return v
				}
			}
			if v, ok := archiveProductVersion(cand); ok && v != "" && digitRe.MatchString(v) {
				return v
			}
		}
	}
	return ""
}

func extractVersionFromProcess(rule Rule, proc Process) string {
	pattern := rule.VersionPattern
	install := findInstallPath(rule, &proc)
	exePath := resolveProcessExe(proc, rule)
	ruleName := strings.ToLower(rule.Name)
	foreignLauncher := isForeignLauncher(exePath, rule)
	ownExe := exePath
	if foreignLauncher {
		ownExe = ""
	}
	safeInstall := install
	if safeInstall != "" && !ruleAllowsJVMPath(rule) && isJVMHomePath(safeInstall) {
		safeInstall = ""
	}

	if runtime.GOOS == "windows" {
		if reg := winRegistryRuleInfo(rule); reg.Version != "" {
			return reg.Version
		}
	}
	for _, cand := range []string{ownExe, safeInstall} {
		if cand == "" {
			continue
		}
		if v := versionFromOSInventory(cand, ruleName); v != "" {
			return v
		}
	}
	if ownExe != "" {
		if v := versionFromBinaryMetadata(ownExe, ruleName); v != "" {
			return v
		}
	}
	switch ruleName {
	case "node":
		for _, cand := range []string{exePath, install} {
			if v := nodeVersionFromExe(cand); v != "" {
				return formatNodeVersion(v)
			}
		}
		return ""
	case "python", "python3", "python2":
		for _, cand := range []string{exePath, install} {
			if v := pythonVersionFromExe(cand); v != "" {
				return v
			}
		}
	case "java", "jdk", "jre":
		for _, cand := range []string{exePath, install} {
			if v := javaVersionFromExe(cand); v != "" {
				return v
			}
		}
	case "php", "php-fpm":
		for _, cand := range []string{exePath, install} {
			if v := phpVersionFromExe(cand); v != "" {
				return v
			}
		}
	case "go":
		for _, cand := range []string{exePath, install} {
			if v := goVersionFromExe(cand); v != "" {
				return v
			}
		}
	}
	if patternIsSpecific(pattern) {
		for _, text := range []string{ownExe, safeInstall, proc.Cmdline} {
			if v := matchVersion(pattern, text); v != "" && digitRe.MatchString(v) {
				return v
			}
		}
	}
	if patternIsSpecific(pattern) || looksUnpacked(safeInstall+ownExe) || foreignLauncher {
		if v := readVersionSidecars(safeInstall, ownExe, pattern, ruleName); v != "" {
			return v
		}
	}
	if safeInstall != "" && (foreignLauncher || len(rule.InstallArtifactNames) > 0 || len(rule.InstallRelativeArtifacts) > 0) {
		if v := versionFromInstallArtifacts(rule, safeInstall); v != "" {
			return v
		}
	}
	if patternIsSpecific(pattern) && ownExe != "" {
		if v := scanExePattern(ownExe, pattern, maxExePatternScan); v != "" {
			return v
		}
		if v := matchVersion(pattern, string(readBytesLimited(ownExe, maxExeHead))); v != "" {
			return v
		}
	}
	if ownExe != "" {
		if v := versionFromExePath(ownExe); v != "" {
			return v
		}
	}
	if safeInstall != "" {
		if v := versionFromExePath(safeInstall); v != "" {
			return v
		}
	}
	if v := versionFromRulePackages(rule, safeInstall, ownExe); v != "" {
		return v
	}
	if patternIsSpecific(pattern) {
		return matchVersion(pattern, proc.Cmdline)
	}
	return ""
}

func extractConfigPath(rule Rule, proc *Process, installPath string) string {
	cmdline := ""
	if proc != nil {
		cmdline = proc.Cmdline
	}
	re := regexp.MustCompile(`(?:^|\s)(?:-c|--config|--conf|-f)\s+(?:"([^"]+)"|'([^']+)'|(\S+))`)
	if m := re.FindStringSubmatch(cmdline); m != nil {
		for _, g := range m[1:] {
			if g != "" {
				return g
			}
		}
	}
	defaults := map[string]string{
		"nginx": "/etc/nginx/nginx.conf", "openresty": "/usr/local/openresty/nginx/conf/nginx.conf",
		"httpd": "/etc/httpd/conf/httpd.conf", "mysqld": "/etc/my.cnf",
		"postgres": "/var/lib/pgsql/data/postgresql.conf", "redis-server": "/etc/redis/redis.conf",
		"sshd": "/etc/ssh/sshd_config", "php-fpm": "/etc/php-fpm.conf", "php": "/etc/php.ini",
	}
	if hint := defaults[strings.ToLower(rule.Name)]; hint != "" && fileExists(hint) {
		return hint
	}
	if installPath != "" {
		for _, rel := range []string{"conf/server.xml", "config/nginx.conf", "conf/nginx.conf", "my.cnf", "conf"} {
			cand := filepath.Join(installPath, rel)
			if fileExists(cand) || dirExists(cand) {
				return cand
			}
		}
	}
	return ""
}

func findPortsForPIDs(pids []string, pidPorts map[string][]int) string {
	var all []int
	seen := map[int]bool{}
	for _, pid := range pids {
		for _, p := range pidPorts[pid] {
			if !seen[p] {
				seen[p] = true
				all = append(all, p)
			}
		}
	}
	if len(all) == 0 {
		return ""
	}
	parts := make([]string, 0, len(all))
	for _, p := range all {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ",")
}

// ---- package.go ----
var (
	dpkgPackages  map[string]pkgMeta
	dpkgFileIndex map[string]string
	rpmNameCache  map[string]pkgMeta
	rpmFileCache  = map[string]pkgMeta{}
	rpmAvail      *bool
	rpmMu         sync.Mutex
	rpmQueryN     int
)

var dpkgPathAliases = map[string][]string{
	"sshd":         {"openssh-server", "openssh"},
	"nginx":        {"nginx", "nginx-core", "nginx-full", "nginx-light"},
	"httpd":        {"httpd", "apache2", "httpd24"},
	"apache2":      {"apache2"},
	"mysqld":       {"mysql-server", "mysql-server-core", "mariadb-server"},
	"postgres":     {"postgresql", "postgresql-common"},
	"redis-server": {"redis-server", "redis"},
	"dockerd":      {"docker-ce", "docker.io", "moby-engine"},
	"containerd":   {"containerd", "containerd.io"},
	"php-fpm":      {"php-fpm", "php8.0-fpm", "php7.4-fpm"},
	"java":         {"openjdk-11-jre-headless", "openjdk-8-jre-headless", "openjdk-17-jre-headless"},
	"named":        {"bind9", "bind"},
	"vsftpd":       {"vsftpd"},
	"dovecot":      {"dovecot-core", "dovecot"},
	"rpc.mountd":   {"nfs-kernel-server", "nfs-common", "nfs-utils"},
	"rpc.nfsd":     {"nfs-kernel-server", "nfs-common", "nfs-utils"},
}

func dpkgLoadPackages() map[string]pkgMeta {
	if dpkgPackages != nil {
		return dpkgPackages
	}
	dpkgPackages = dpkgParseStatus(readTextLimited("/var/lib/dpkg/status", maxDpkgStatusBytes))
	return dpkgPackages
}

func dpkgParseStatus(text string) map[string]pkgMeta {
	out := map[string]pkgMeta{}
	cur := map[string]string{}
	commit := func() {
		name := cur["package"]
		status := cur["status"]
		ver := cleanPkgVersion(cur["version"])
		if name != "" && ver != "" && strings.Contains(status, "ok installed") {
			out[name] = pkgMeta{Name: name, Version: ver, Publisher: clip(cur["maintainer"], 160, false)}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			commit()
			cur = map[string]string{}
			continue
		}
		if !strings.Contains(line, ":") || strings.HasPrefix(line, " ") {
			continue
		}
		i := strings.Index(line, ":")
		cur[strings.ToLower(strings.TrimSpace(line[:i]))] = strings.TrimSpace(line[i+1:])
	}
	commit()
	return out
}

func dpkgListContains(pkgName, path string) bool {
	if pkgName == "" || path == "" {
		return false
	}
	infoDir := "/var/lib/dpkg/info"
	cands := []string{filepath.Join(infoDir, pkgName+".list")}
	if matches, err := filepath.Glob(filepath.Join(infoDir, pkgName+":*.list")); err == nil && len(matches) > 0 {
		cands = append(cands, matches[0])
	}
	target := strings.TrimRight(path, "/")
	for _, listPath := range cands {
		text := readTextLimited(listPath, 256*1024)
		if text == "" {
			continue
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimRight(line, "/") == target {
				return true
			}
		}
	}
	return false
}

func dpkgBuildFileIndex() map[string]string {
	if dpkgFileIndex != nil {
		return dpkgFileIndex
	}
	index := map[string]string{}
	infoDir := "/var/lib/dpkg/info"
	entries, err := os.ReadDir(infoDir)
	if err != nil {
		dpkgFileIndex = index
		return index
	}
	n := 0
	for _, e := range entries {
		if n >= maxDpkgListFiles || !strings.HasSuffix(e.Name(), ".list") {
			continue
		}
		n++
		pkg := strings.TrimSuffix(e.Name(), ".list")
		if i := strings.Index(pkg, ":"); i >= 0 {
			pkg = pkg[:i]
		}
		text := readTextLimited(filepath.Join(infoDir, e.Name()), 128*1024)
		for _, line := range strings.Split(text, "\n") {
			if !strings.HasPrefix(line, "/") || strings.Count(line, "/") > 8 {
				continue
			}
			index[strings.TrimRight(line, "/")] = pkg
		}
	}
	dpkgFileIndex = index
	return index
}

func dpkgLookupPath(path string) pkgMeta {
	path = realPath(path)
	if path == "" || !strings.HasPrefix(path, "/") {
		return pkgMeta{}
	}
	pkgs := dpkgLoadPackages()
	if len(pkgs) == 0 {
		return pkgMeta{}
	}
	base := strings.ToLower(filepath.Base(path))
	guesses := []string{base}
	if strings.HasSuffix(base, "d") && len(base) > 2 {
		guesses = append(guesses, base[:len(base)-1])
	}
	guesses = append(guesses, dpkgPathAliases[base]...)
	for p := filepath.Dir(path); p != "/" && p != "." && p != ""; p = filepath.Dir(p) {
		name := strings.ToLower(filepath.Base(p))
		if _, ok := pkgs[name]; ok {
			guesses = append(guesses, name)
		}
		if strings.HasPrefix(name, "java-") || strings.HasPrefix(name, "jdk") || strings.HasPrefix(name, "jre") {
			for pkg := range pkgs {
				if strings.HasPrefix(pkg, "openjdk") || strings.HasPrefix(pkg, "java-") {
					guesses = append(guesses, pkg)
				}
			}
			break
		}
		if p == "/usr" || p == "/opt" || p == "/usr/local" {
			break
		}
	}
	seen := map[string]bool{}
	for _, name := range guesses {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		meta, ok := pkgs[name]
		if !ok {
			continue
		}
		if dpkgListContains(name, path) {
			return meta
		}
		if name == base && (strings.HasPrefix(path, "/usr/bin/") || strings.HasPrefix(path, "/usr/sbin/") ||
			strings.HasPrefix(path, "/bin/") || strings.HasPrefix(path, "/sbin/") ||
			strings.HasPrefix(path, "/usr/lib/") || strings.HasPrefix(path, "/lib/")) {
			return meta
		}
	}
	if pkg := dpkgBuildFileIndex()[strings.TrimRight(path, "/")]; pkg != "" {
		if meta, ok := pkgs[pkg]; ok {
			return meta
		}
	}
	return pkgMeta{}
}

func rpmAvailable() bool {
	if rpmAvail != nil {
		return *rpmAvail
	}
	ok := safeWhich("rpm") != ""
	rpmAvail = &ok
	return ok
}

func rpmLookupPath(path string) pkgMeta {
	path = realPath(path)
	if path == "" || !strings.HasPrefix(path, "/") {
		return pkgMeta{}
	}
	rpmMu.Lock()
	if v, ok := rpmFileCache[path]; ok {
		rpmMu.Unlock()
		return v
	}
	if rpmQueryN >= maxRPMFileQueries || !rpmAvailable() {
		rpmMu.Unlock()
		return pkgMeta{}
	}
	rpmQueryN++
	rpmMu.Unlock()
	out := runCmdArgv([]string{
		"rpm", "-qf", "--nosignature", "--nodigest",
		"--queryformat", "%{NAME}\t%{VERSION}\t%{VENDOR}\t%{INSTALLTIME}\n", path,
	}, 2, 4096)
	low := strings.ToLower(out)
	if out == "" || strings.Contains(low, "not owned") || strings.Contains(low, "not installed") {
		rpmMu.Lock()
		rpmFileCache[path] = pkgMeta{}
		rpmMu.Unlock()
		return pkgMeta{}
	}
	line := strings.Split(out, "\n")[0]
	parts := strings.Split(line, "\t")
	name, ver, pub, installTime := "", "", "", ""
	if len(parts) > 0 {
		name = strings.TrimSpace(parts[0])
	}
	if len(parts) > 1 {
		ver = cleanPkgVersion(parts[1])
	}
	if len(parts) > 2 {
		pub = strings.TrimSpace(parts[2])
	}
	if len(parts) > 3 {
		installTime = formatInstallTime(parts[3])
	}
	meta := pkgMeta{}
	if name != "" && ver != "" {
		meta = pkgMeta{Name: name, Version: ver, Publisher: clip(pub, 160, false), InstallTime: installTime}
	}
	rpmMu.Lock()
	rpmFileCache[path] = meta
	rpmMu.Unlock()
	return meta
}

func rpmQueryNames(names []string) map[string]pkgMeta {
	wanted := []string{}
	for _, n := range names {
		if n != "" {
			wanted = append(wanted, n)
		}
	}
	if len(wanted) == 0 || !rpmAvailable() {
		return map[string]pkgMeta{}
	}
	if rpmNameCache == nil {
		rpmNameCache = map[string]pkgMeta{}
		argv := []string{"rpm", "-q", "--nosignature", "--nodigest",
			"--queryformat", "%{NAME}\t%{VERSION}\t%{VENDOR}\t%{INSTALLTIME}\n"}
		seen := map[string]bool{}
		for _, n := range wanted {
			if !seen[n] {
				seen[n] = true
				argv = append(argv, n)
			}
		}
		out := runCmdArgv(argv, 4, 64*1024)
		for _, line := range strings.Split(out, "\n") {
			low := strings.ToLower(line)
			if strings.Contains(low, "not installed") || strings.Contains(low, "not owned") || !strings.Contains(line, "\t") {
				continue
			}
			parts := strings.Split(line, "\t")
			pkg := strings.TrimSpace(parts[0])
			ver := ""
			if len(parts) > 1 {
				ver = cleanPkgVersion(parts[1])
			}
			pub := ""
			if len(parts) > 2 {
				pub = strings.TrimSpace(parts[2])
			}
			installTime := ""
			if len(parts) > 3 {
				installTime = formatInstallTime(parts[3])
			}
			if pkg != "" && ver != "" {
				rpmNameCache[pkg] = pkgMeta{Name: pkg, Version: ver, Publisher: clip(pub, 160, false), InstallTime: installTime}
			}
		}
	}
	found := map[string]pkgMeta{}
	for _, n := range wanted {
		if m, ok := rpmNameCache[n]; ok {
			found[n] = m
		}
	}
	return found
}

func libssh2InstallVersion(path string) string {
	// SONAME versions describe ABI compatibility, not the product release.
	if m := regexp.MustCompile(`/Cellar/libssh2/(\d+\.\d+(?:\.\d+)?)/`).FindStringSubmatch(strings.ReplaceAll(path, `\`, "/")); m != nil {
		return m[1]
	}
	parent := filepath.Dir(path)
	for _, pc := range []string{filepath.Join(parent, "pkgconfig", "libssh2.pc"), filepath.Join(filepath.Dir(parent), "pkgconfig", "libssh2.pc")} {
		if m := regexp.MustCompile(`(?m)^Version:\s*(\d+\.\d+(?:\.\d+)?)\s*$`).FindStringSubmatch(readTextLimited(pc, 8192)); m != nil {
			return m[1]
		}
	}
	return ""
}

func versionFromSOHints(rule Rule) (string, string) {
	for _, hint := range rule.SOHints {
		if hint == "" {
			continue
		}
		if _, err := os.Stat(hint); err != nil {
			continue
		}
		real := realPath(hint)
		ver := ""
		if !strings.EqualFold(rule.Name, "libssh2") {
			ver = versionFromExePath(real)
		} else {
			ver = libssh2InstallVersion(real)
		}
		if ver == "" {
			ver = matchVersion(rule.VersionPattern, real)
		}
		if ver == "" {
			ver = versionFromBinaryMetadata(real, rule.Name)
		}
		if ver != "" || (rule.Name == "libssh2" && fileExists(real)) {
			return ver, real
		}
	}
	return "", ""
}

func collectPackageDetected(rules RulesFile) []ServiceInfo {
	if len(rules.Categories) == 0 {
		return nil
	}
	type job struct {
		id, name string
		rule     Rule
	}
	var jobs []job
	var pkgNames []string
	for id, cat := range rules.Categories {
		for _, rule := range cat.Services {
			if !rule.PackageDetect || !ruleIsEnterprise(id, cat, rule) {
				continue
			}
			jobs = append(jobs, job{id, cat.Name, rule})
			pkgNames = append(pkgNames, rule.PackageNames...)
		}
	}
	dpkg := map[string]pkgMeta{}
	rpmMap := map[string]pkgMeta{}
	if runtime.GOOS == "linux" {
		dpkg = dpkgLoadPackages()
		rpmMap = rpmQueryNames(pkgNames)
	}
	var out []ServiceInfo
	seen := map[string]bool{}
	for _, j := range jobs {
		name := j.rule.Name
		if name == "" || seen[strings.ToLower(name)] {
			continue
		}
		ver, pub, install, installTime := "", "", "", ""
		for _, pkg := range j.rule.PackageNames {
			meta := dpkg[pkg]
			if meta.Version == "" {
				meta = rpmMap[pkg]
			}
			if meta.Version != "" {
				ver = meta.Version
				pub = meta.Publisher
				if _, ok := dpkg[pkg]; ok {
					install = "/var/lib/dpkg"
					installTime = ""
				} else {
					install = "/var/lib/rpm"
					installTime = meta.InstallTime
				}
				break
			}
		}
		if ver == "" {
			ver, install = versionFromSOHints(j.rule)
		}
		if ver == "" && !(name == "libssh2" && install != "") {
			continue
		}
		seen[strings.ToLower(name)] = true
		catName := j.name
		if catName == "" {
			catName = j.id
		}
		out = append(out, ServiceInfo{
			Name: name, CategoryID: j.id, CategoryName: catName,
			Version: clip(ver, 80, false), InstallPath: clip(install, 240, false),
			PID: "null", Publisher: clip(pub, 160, false), InstallTime: clip(installTime, 40, false), RuntimePath: clip(install, 240, false),
		})
	}
	return out
}

// ---- install.go ----
func homebrewCellarBinary(formula, binary string) string {
	if !safeBinRe.MatchString(formula) || !safeBinRe.MatchString(binary) {
		return ""
	}
	best := ""
	var bestVer []int
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		cellar := filepath.Join(prefix, "Cellar", formula)
		entries, err := os.ReadDir(cellar)
		if err != nil {
			continue
		}
		for i, e := range entries {
			if i >= 20 || !e.IsDir() {
				continue
			}
			cand := filepath.Join(cellar, e.Name(), "bin", binary)
			if !fileExists(cand) {
				continue
			}
			ver := parseVerParts(e.Name())
			if cmpVer(ver, bestVer) >= 0 {
				bestVer = ver
				best = cand
			}
		}
	}
	return realPath(best)
}

func parseVerParts(s string) []int {
	var out []int
	for _, p := range regexp.MustCompile(`\d+`).FindAllString(s, -1) {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

func cmpVer(a, b []int) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av > bv {
			return 1
		}
		if av < bv {
			return -1
		}
	}
	return 0
}

func findInstalledBinary(name string) string {
	base := filepath.Base(name)
	if base == "" || !safeBinRe.MatchString(base) {
		return ""
	}
	if cellar := homebrewCellarBinary(base, base); cellar != "" {
		return cellar
	}
	if p := safeWhich(base); p != "" {
		return realPath(p)
	}
	return ""
}

func npmGlobalRoots() []string {
	home, _ := os.UserHomeDir()
	cands := []string{
		"/opt/homebrew/lib/node_modules",
		"/usr/local/lib/node_modules",
		"/usr/lib/node_modules",
	}
	if home != "" && home != "/" {
		cands = append(cands, filepath.Join(home, ".npm-global", "lib", "node_modules"))
	}
	var out []string
	for _, r := range cands {
		if dirExists(r) {
			out = append(out, r)
		}
	}
	return out
}

func npmPackageMeta(pkg string) pkgMeta {
	if pkg == "" || !safeNPMRe.MatchString(pkg) {
		return pkgMeta{}
	}
	for _, root := range npmGlobalRoots() {
		dir := filepath.Join(root, pkg)
		text := readTextLimited(filepath.Join(dir, "package.json"), 8192)
		if text == "" {
			continue
		}
		var data map[string]interface{}
		if json.Unmarshal([]byte(text), &data) != nil {
			continue
		}
		ver, _ := data["version"].(string)
		ver = strings.TrimSpace(ver)
		if ver == "" {
			continue
		}
		binPath := ""
		switch b := data["bin"].(type) {
		case string:
			binPath = filepath.Join(dir, b)
		case map[string]interface{}:
			if rel, ok := b[filepath.Base(pkg)].(string); ok {
				binPath = filepath.Join(dir, rel)
			}
		}
		if binPath != "" && !fileExists(binPath) {
			binPath = ""
		}
		pub := ""
		switch a := data["author"].(type) {
		case string:
			pub = strings.TrimSpace(strings.Split(a, "<")[0])
		case map[string]interface{}:
			pub, _ = a["name"].(string)
		}
		p := realPath(binPath)
		if p == "" {
			p = dir
		}
		return pkgMeta{Version: ver, Path: p, Publisher: clip(pub, 160, false)}
	}
	return pkgMeta{}
}

func pathHasExcludes(path string, rule Rule) bool {
	low := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	for _, kw := range rule.PathExcludeKeywords {
		if kw != "" && strings.Contains(low, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func publisherFromPath(path string, rule Rule) string {
	if rule.Publisher != "" {
		return rule.Publisher
	}
	low := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	switch {
	case strings.Contains(low, "/cellar/") || strings.Contains(low, "/opt/homebrew/"):
		return "Homebrew"
	case strings.Contains(low, "node_modules/@anthropic-ai"):
		return "Anthropic"
	case strings.Contains(low, "chatgpt.app") || strings.Contains(low, "com.openai") || strings.Contains(low, "/.codex/"):
		return "OpenAI"
	}
	return ""
}

func versionFromInstalledBinary(rule Rule, exePath string) string {
	if exePath == "" {
		return ""
	}
	name := strings.ToLower(rule.Name)
	if v := versionFromOSInventory(exePath, name); v != "" {
		return v
	}
	ver := versionFromExePath(exePath)
	switch name {
	case "node":
		if v := nodeVersionFromExe(exePath); v != "" {
			ver = v
		}
		return formatNodeVersion(ver)
	case "go":
		if v := goVersionFromExe(exePath); v != "" {
			return v
		}
	case "python", "python3", "python2":
		if v := pythonVersionFromExe(exePath); v != "" {
			return v
		}
	case "java", "jdk", "jre":
		if v := javaVersionFromExe(exePath); v != "" {
			return v
		}
	case "perl":
		if m := regexp.MustCompile(`(?i)(?:^|[/\\])perl([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.exe)?$`).FindStringSubmatch(exePath); m != nil {
			return m[1]
		}
		return versionFromBinaryMetadata(exePath, name)
	case "php", "php-fpm":
		if v := phpVersionFromExe(exePath); v != "" {
			return v
		}
	}
	if ver != "" {
		return ver
	}
	if patternIsSpecific(rule.VersionPattern) {
		if v := matchVersion(rule.VersionPattern, exePath); v != "" {
			return v
		}
		if v := scanExePattern(exePath, rule.VersionPattern, 512*1024); v != "" {
			return v
		}
	}
	return versionFromBinaryMetadata(exePath, name)
}

func fsMarkerInfo(rule Rule) pkgMeta {
	for _, raw := range rule.FSMarkers {
		path := expandHint(raw)
		if path == "" || strings.Contains(path, "..") {
			continue
		}
		if fileExists(path) {
			text := strings.TrimSpace(readTextLimited(path, 256))
			ver := "enabled"
			if text != "" {
				ver = strings.TrimSpace(strings.Split(text, "\n")[0])
				if len(ver) > 80 {
					ver = ver[:80]
				}
			}
			return pkgMeta{Path: path, Version: ver}
		}
		if dirExists(path) {
			return pkgMeta{Path: path, Version: "enabled"}
		}
	}
	return pkgMeta{}
}

// Bounded installation discovery; never executes discovered programs.
const maxInstallCandidates = 128
const maxInstallEntries = 4096

func boundedInstallGlob(raw string) []string {
	missing := false
	expanded := os.Expand(raw, func(key string) string {
		value := os.Getenv(key)
		if value == "" {
			missing = true
		}
		return value
	})
	if missing {
		return nil
	}
	path := filepath.Clean(expandHint(expanded))
	if path == "" || !filepath.IsAbs(path) {
		return nil
	}
	volume := filepath.VolumeName(path)
	tail := strings.TrimLeft(path[len(volume):], string(filepath.Separator))
	roots := []string{volume + string(filepath.Separator)}
	budget := maxInstallEntries
	for _, part := range strings.Split(tail, string(filepath.Separator)) {
		var next []string
		for _, root := range roots {
			if strings.ContainsAny(part, "*?[") {
				f, err := os.Open(root)
				if err != nil {
					continue
				}
				for budget > 0 {
					batchSize := 128
					if budget < batchSize {
						batchSize = budget
					}
					entries, readErr := f.ReadDir(batchSize)
					budget -= len(entries)
					for _, entry := range entries {
						pattern, name := part, entry.Name()
						if runtime.GOOS == "windows" {
							pattern, name = strings.ToLower(pattern), strings.ToLower(name)
						}
						if match, _ := filepath.Match(pattern, name); match {
							next = append(next, filepath.Join(root, entry.Name()))
						}
					}
					if readErr != nil || len(entries) == 0 {
						break
					}
				}
				f.Close()
			} else {
				next = append(next, filepath.Join(root, part))
			}
		}
		sort.Strings(next)
		if len(next) > maxInstallCandidates {
			next = next[:maxInstallCandidates]
		}
		roots = next
		if len(roots) == 0 {
			break
		}
	}
	var out []string
	for _, p := range roots {
		if fileExists(p) {
			out = append(out, p)
		}
	}
	return out
}

const maxInstallRoots = 16

type InstallationScan struct {
	AutomaticRoots        *[]string `yaml:"automatic_roots"`
	EnvironmentHints      *bool     `yaml:"environment_hints"`
	Automatic             *bool     `yaml:"automatic"`
	MaxDepth              int       `yaml:"max_depth"`
	MaxDirectories        int       `yaml:"max_directories"`
	MaxEntries            int       `yaml:"max_entries"`
	MaxSeconds            float64   `yaml:"max_seconds"`
	ServiceDefinitionDirs []string  `yaml:"service_definition_dirs"`
	Roots                 []string  `yaml:"roots"`
}

type repeatedInstallRoots []string

func (roots *repeatedInstallRoots) String() string { return strings.Join(*roots, ",") }
func (roots *repeatedInstallRoots) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("install-root cannot be empty")
	}
	*roots = append(*roots, value)
	return nil
}

func withInstallRoots(rules RulesFile) RulesFile {
	var roots []string
	seen := map[string]bool{}
	for _, raw := range rules.InstallationScan.Roots {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		missing := false
		expanded := os.Expand(raw, func(key string) string {
			value := os.Getenv(key)
			if value == "" {
				missing = true
			}
			return value
		})
		if missing {
			continue
		}
		expanded = expandHint(expanded)
		if expanded == "" {
			continue
		}
		root, err := filepath.Abs(expanded)
		if err != nil || filepath.Dir(root) == root {
			continue
		}
		key := root
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		roots = append(roots, root)
		if len(roots) >= maxInstallRoots {
			break
		}
	}
	result := rules
	result.Categories = map[string]Category{}
	for id, cat := range rules.Categories {
		category := cat
		category.Services = nil
		for _, original := range cat.Services {
			rule := original
			rule.InstallBinaryPatterns = append([]string{}, original.InstallBinaryPatterns...)
			rule.InstallArtifactPatterns = append([]string{}, original.InstallArtifactPatterns...)
			if rule.InstallDetect {
				for _, pair := range []struct {
					relatives []string
					target    *[]string
				}{{rule.InstallRelativePatterns, &rule.InstallBinaryPatterns}, {rule.InstallRelativeArtifacts, &rule.InstallArtifactPatterns}} {
					unique := map[string]bool{}
					for _, pattern := range *pair.target {
						unique[pattern] = true
					}
					for _, root := range roots {
						for _, relative := range pair.relatives {
							relative = filepath.FromSlash(relative)
							bad := filepath.IsAbs(relative) || strings.Contains(relative, "**")
							for _, part := range strings.Split(relative, string(filepath.Separator)) {
								if part == ".." {
									bad = true
								}
							}
							if bad {
								continue
							}
							for _, prefix := range []string{"", "*", filepath.Join("*", "*")} {
								path := filepath.Join(root, prefix, relative)
								if !unique[path] {
									*pair.target = append(*pair.target, path)
									unique[path] = true
								}
							}
						}
					}
				}
			}
			category.Services = append(category.Services, rule)
		}
		result.Categories[id] = category
	}
	return result
}

type discoveryStats struct {
	Automatic   bool `json:"automatic"`
	Directories int  `json:"directories"`
	Entries     int  `json:"entries"`
	Limited     bool `json:"limited"`
	Roots       int  `json:"roots"`
}

var argumentTokensRE = regexp.MustCompile(`"([^"]+)"|'([^']+)'|(\S+)`)

func argumentTokens(command string) []string {
	var out []string
	for _, m := range argumentTokensRE.FindAllStringSubmatch(command, 128) {
		out = append(out, firstNonEmpty(m[1], firstNonEmpty(m[2], m[3])))
	}
	return out
}
func argumentFilePaths(command string) []string {
	var out []string
	seen := map[string]bool{}
	for _, token := range argumentTokens(command) {
		if strings.HasPrefix(token, "-") && strings.Contains(token, "=") {
			_, token, _ = strings.Cut(token, "=")
		}
		for _, path := range filepath.SplitList(token) {
			if filepath.IsAbs(path) && fileExists(path) {
				path = realPath(path)
				if !seen[path] {
					out = append(out, path)
					seen[path] = true
				}
			}
		}
	}
	return out
}
func plistServicePaths(text string) []string {
	re := regexp.MustCompile(`(?s)<key>(Program|WorkingDirectory|ProgramArguments)</key>\s*(?:<string>(.*?)</string>|<array>(.*?)</array>)`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if m[2] != "" {
			out = append(out, html.UnescapeString(m[2]))
		}
		for _, entry := range regexp.MustCompile(`(?s)<string>(.*?)</string>`).FindAllStringSubmatch(m[3], 64) {
			out = append(out, html.UnescapeString(entry[1]))
		}
	}
	return out
}
func serviceInstallHints(config InstallationScan) ([]string, []string) {
	var roots, files []string
	budget, entriesBudget := 256, 2048
	for _, raw := range config.ServiceDefinitionDirs {
		directory := expandHint(os.ExpandEnv(raw))
		f, err := os.Open(directory)
		if err != nil {
			continue
		}
		var paths []string
		for budget > 0 && entriesBudget > 0 {
			entries, readErr := f.ReadDir(64)
			for _, entry := range entries {
				entriesBudget--
				if entriesBudget < 0 {
					break
				}
				if strings.HasSuffix(entry.Name(), ".service") || strings.HasSuffix(entry.Name(), ".plist") {
					paths = append(paths, filepath.Join(directory, entry.Name()))
					budget--
					if budget <= 0 {
						break
					}
				}
			}
			if readErr != nil {
				break
			}
		}
		f.Close()
		sort.Strings(paths)
		for _, path := range paths {
			text := strings.ReplaceAll(readTextLimited(path, 16384), "\\\n", " ")
			var values []string
			if strings.HasSuffix(path, ".plist") {
				values = plistServicePaths(text)
			} else {
				for _, line := range strings.Split(text, "\n") {
					if strings.HasPrefix(line, "ExecStart=") || strings.HasPrefix(line, "WorkingDirectory=") {
						_, value, _ := strings.Cut(line, "=")
						values = append(values, argumentTokens(strings.TrimLeft(strings.TrimSpace(value), "-+!:@"))...)
					}
				}
			}
			for i, value := range values {
				if i >= 64 {
					break
				}
				if !filepath.IsAbs(value) {
					continue
				}
				if fileExists(value) {
					files = append(files, realPath(value))
					parent := filepath.Dir(value)
					if filepath.Base(parent) == "bin" || filepath.Base(parent) == "sbin" {
						parent = filepath.Dir(parent)
					}
					roots = append(roots, parent)
				} else if dirExists(value) {
					roots = append(roots, value)
				}
			}
		}
	}
	if len(roots) > 64 {
		roots = roots[:64]
	}
	if len(files) > 256 {
		files = files[:256]
	}
	return roots, files
}
func boundedConfig(value, def, low, high int) int {
	if value == 0 {
		return def
	}
	if value < low {
		return low
	}
	if value > high {
		return high
	}
	return value
}
func automaticInstallIndex(rules RulesFile) ([]string, discoveryStats) {
	config := rules.InstallationScan
	if config.Automatic != nil && !*config.Automatic {
		return nil, discoveryStats{Automatic: false}
	}
	hintedRoots, hintedFiles := serviceInstallHints(config)
	roots := append(append([]string{}, config.Roots...), hintedRoots...)
	env := os.Environ()
	sort.Strings(env)
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		if (config.EnvironmentHints == nil || *config.EnvironmentHints) && (strings.HasSuffix(key, "_HOME") || strings.HasSuffix(key, "_ROOT") || key == "GOROOT" || key == "CONDA_PREFIX" || key == "VIRTUAL_ENV") {
			roots = append(roots, value)
		}
	}
	if config.AutomaticRoots != nil {
		roots = append(roots, (*config.AutomaticRoots)...)
	} else {
		roots = append(roots, "/opt", "/opt/homebrew/Cellar", "/usr/local", "/data", "/apps", "/software", "/srv", "/app", "/www/server", "/usr/lib/jvm", "/usr/java", "~/.local", "~/.jdks", "~/Applications", "${ProgramFiles}", "${ProgramW6432}", "${LOCALAPPDATA}/Programs")
	}
	if runtime.GOOS == "windows" {
		for _, item := range windowsInstalledEntries() {
			roots = append(roots, item.Location)
		}
	}
	type pending struct {
		path  string
		depth int
	}
	var queue []pending
	seenRoots := map[string]bool{}
	for _, raw := range roots {
		if raw == "" {
			continue
		}
		missing := false
		expanded := os.Expand(raw, func(key string) string {
			value := os.Getenv(key)
			if value == "" {
				missing = true
			}
			return value
		})
		if missing {
			continue
		}
		expanded = expandHint(expanded)
		if expanded == "" {
			continue
		}
		path, err := filepath.Abs(expanded)
		if err != nil || filepath.Dir(path) == path || !dirExists(path) || seenRoots[path] {
			continue
		}
		seenRoots[path] = true
		queue = append(queue, pending{path, 0})
		if len(queue) >= 64 {
			break
		}
	}
	exact := map[string]bool{}
	var wildcards []string
	for id, cat := range rules.Categories {
		for _, rule := range cat.Services {
			if !rule.InstallDetect || !ruleIsEnterprise(id, cat, rule) {
				continue
			}
			names := rule.InstallBinaryNames
			if len(names) == 0 {
				names = rule.BinaryNames
			}
			for _, name := range names {
				name = strings.ToLower(name)
				if strings.ContainsAny(name, "*?[") {
					wildcards = append(wildcards, name)
				} else {
					exact[name] = true
					exact[strings.TrimSuffix(name, ".exe")] = true
					exact[name+".exe"] = true
				}
			}
			for _, group := range rule.InstallFileGroups {
				if len(group) > 0 {
					exact[strings.ToLower(filepath.Base(group[0]))] = true
				}
			}
		}
	}
	skip := map[string]bool{"proc": true, "sys": true, "dev": true, ".git": true, ".svn": true, "node_modules": true, "__pycache__": true, "logs": true, "log": true, "cache": true, ".cache": true, "tmp": true, "data": true}
	maxDepth := boundedConfig(config.MaxDepth, 4, 0, 6)
	maxDirs := boundedConfig(config.MaxDirectories, 512, 1, 2048)
	maxEntries := boundedConfig(config.MaxEntries, 20000, 1, 100000)
	seconds := config.MaxSeconds
	if seconds <= 0 {
		seconds = 4
	}
	if seconds > 10 {
		seconds = 10
	}
	deadline := time.Now().Add(time.Duration(seconds * float64(time.Second)))
	result := append([]string{}, hintedFiles...)
	stats := discoveryStats{Automatic: true, Roots: len(seenRoots)}
	seenDirs := map[string]bool{}
	offset := 0
	for offset < len(queue) && stats.Directories < maxDirs && stats.Entries < maxEntries && time.Now().Before(deadline) {
		current := queue[offset]
		offset++
		real := realPath(current.path)
		if seenDirs[real] {
			continue
		}
		seenDirs[real] = true
		stats.Directories++
		f, err := os.Open(current.path)
		if err != nil {
			continue
		}
		var children []pending
		for stats.Entries < maxEntries && time.Now().Before(deadline) {
			entries, readErr := f.ReadDir(128)
			for _, entry := range entries {
				stats.Entries++
				if stats.Entries > maxEntries || !time.Now().Before(deadline) {
					break
				}
				path := filepath.Join(current.path, entry.Name())
				name := strings.ToLower(entry.Name())
				if entry.IsDir() {
					if current.depth < maxDepth && !skip[name] && len(queue)+len(children) < maxDirs*2 {
						children = append(children, pending{path, current.depth + 1})
					}
				} else {
					wanted := exact[name] || strings.HasSuffix(name, ".jar") || strings.HasSuffix(name, ".war")
					if !wanted {
						for _, pattern := range wildcards {
							if match, _ := filepath.Match(pattern, name); match {
								wanted = true
								break
							}
						}
					}
					if wanted && fileExists(path) {
						result = append(result, realPath(path))
					}
				}
			}
			if readErr != nil {
				break
			}
		}
		f.Close()
		sort.Slice(children, func(i, j int) bool { return children[i].path < children[j].path })
		queue = append(queue, children...)
	}
	stats.Limited = offset < len(queue) || stats.Entries >= maxEntries || !time.Now().Before(deadline)
	seen := map[string]bool{}
	var unique []string
	for _, path := range result {
		if !seen[path] {
			unique = append(unique, path)
			seen[path] = true
			if len(unique) >= 4096 {
				break
			}
		}
	}
	return unique, stats
}
func installationScopeOK(path string, rule Rule, artifact bool) bool {
	names := rule.InstallScopedBinaries
	if artifact {
		names = rule.InstallScopedArtifacts
	}
	scoped := false
	for _, name := range names {
		if strings.EqualFold(filepath.Base(path), name) {
			scoped = true
			break
		}
	}
	if !scoped {
		return true
	}
	for _, keyword := range rule.InstallIdentityKeywords {
		if strings.Contains(strings.ToLower(path), strings.ToLower(keyword)) {
			return true
		}
	}
	owner := osPackageForPath(path, rule.Name).Name
	for _, pattern := range rule.InstallPackagePatterns {
		if matched, _ := regexp.MatchString("^(?:"+pattern+")$", owner); owner != "" && matched {
			return true
		}
	}
	return false
}
func prepareInstallationRules(rules RulesFile) RulesFile {
	prepared := withInstallRoots(rules)
	files, stats := automaticInstallIndex(prepared)
	prepared.DiscoveryStats = stats
	bootArchives := map[string]string{}
	examined := 0
	for _, path := range files {
		if !strings.HasSuffix(strings.ToLower(path), ".jar") && !strings.HasSuffix(strings.ToLower(path), ".war") {
			continue
		}
		if examined >= maxJavaArchives {
			break
		}
		examined++
		manifest := archiveManifestFields(path)
		if manifest["spring-boot-version"] != "" && strings.HasPrefix(manifest["main-class"], "org.springframework.boot.loader.") {
			bootArchives[path] = manifest["spring-boot-version"]
		}
	}
	for id, cat := range prepared.Categories {
		for i, rule := range cat.Services {
			if !rule.InstallDetect || !ruleIsEnterprise(id, cat, rule) {
				continue
			}
			names := rule.InstallBinaryNames
			if len(names) == 0 {
				names = rule.BinaryNames
			}
			seenBinary, seenArtifact := map[string]bool{}, map[string]bool{}
			for _, p := range rule.InstallBinaryPatterns {
				seenBinary[p] = true
			}
			for _, p := range rule.InstallArtifactPatterns {
				seenArtifact[p] = true
			}
			for _, path := range files {
				base := strings.ToLower(filepath.Base(path))
				if !rule.InstallBinaryDisabled {
					for _, name := range names {
						match, _ := filepath.Match(strings.ToLower(name), base)
						exeMatch, _ := filepath.Match(strings.ToLower(name)+".exe", base)
						if (match || exeMatch) && !seenBinary[path] && installationScopeOK(path, rule, false) {
							rule.InstallBinaryPatterns = append(rule.InstallBinaryPatterns, path)
							seenBinary[path] = true
						}
					}
				}
				for _, pattern := range rule.InstallArtifactNames {
					if match, _ := filepath.Match(strings.ToLower(pattern), base); match && !seenArtifact[path] && installationScopeOK(path, rule, true) {
						rule.InstallArtifactPatterns = append(rule.InstallArtifactPatterns, path)
						seenArtifact[path] = true
					}
				}
			}
			if len(rule.InstallFileGroups) > 0 {
				rule.DiscoveredFiles = files
			}
			if rule.Name == "spring-boot" {
				var paths []string
				for path := range bootArchives {
					paths = append(paths, path)
				}
				sort.Strings(paths)
				rule.InstallArtifactPatterns = append(rule.InstallArtifactPatterns, paths...)
				rule.ArtifactVersions = bootArchives
			}
			cat.Services[i] = rule
		}
		prepared.Categories[id] = cat
	}
	return prepared
}
func fileGroupInstallations(rule Rule, id, category string) []ServiceInfo {
	var out []ServiceInfo
	for _, group := range rule.InstallFileGroups {
		if len(group) == 0 {
			continue
		}
		valid := true
		for _, part := range group {
			if filepath.IsAbs(part) {
				valid = false
			}
			for _, segment := range strings.Split(filepath.ToSlash(part), "/") {
				if segment == ".." {
					valid = false
				}
			}
		}
		if !valid {
			continue
		}
		suffix := filepath.FromSlash(group[0])
		for _, path := range rule.DiscoveredFiles {
			if !strings.HasSuffix(strings.ToLower(path), strings.ToLower(string(filepath.Separator)+suffix)) {
				continue
			}
			root := strings.TrimRight(path[:len(path)-len(suffix)], `/\`)
			present := true
			for _, part := range group {
				if !fileExists(filepath.Join(root, filepath.FromSlash(part))) {
					present = false
					break
				}
			}
			if !present {
				continue
			}
			version := matchVersion(rule.InstallFileVersionPattern, readTextLimited(path, 32768))
			if version == "" && filepath.Base(group[len(group)-1]) == "VERSION" {
				version = matchVersion(`([0-9]+\.[0-9]+(?:\.[0-9]+)?)`, readTextLimited(filepath.Join(root, group[len(group)-1]), 256))
			}
			out = append(out, ServiceInfo{Name: rule.Name, CategoryID: id, CategoryName: category, Version: version, InstallPath: root, RuntimePath: path, PID: "null"})
			if len(out) >= maxInstallCandidates {
				return out
			}
		}
	}
	return out
}

type windowsInstallation struct {
	Name        string `json:"DisplayName"`
	Version     string `json:"DisplayVersion"`
	Publisher   string `json:"Publisher"`
	Location    string `json:"InstallLocation"`
	Icon        string `json:"DisplayIcon"`
	InstallDate string `json:"InstallDate"`
}

var windowsInstallCache []windowsInstallation
var windowsInstallLoaded bool

func windowsInstalledEntries() []windowsInstallation {
	if windowsInstallLoaded {
		return windowsInstallCache
	}
	windowsInstallLoaded = true
	if runtime.GOOS != "windows" {
		return nil
	}
	query := `$p=@('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*');Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation,DisplayIcon,InstallDate | ConvertTo-Json -Compress`
	text := strings.TrimPrefix(runCmdArgv([]string{"powershell", "-NoProfile", "-NonInteractive", "-Command", query}, 3, 8*1024*1024), "\ufeff")
	if json.Unmarshal([]byte(text), &windowsInstallCache) != nil {
		var one windowsInstallation
		if json.Unmarshal([]byte(text), &one) == nil && one.Name != "" {
			windowsInstallCache = []windowsInstallation{one}
		}
	}
	if len(windowsInstallCache) > 2000 {
		windowsInstallCache = windowsInstallCache[:2000]
	}
	return windowsInstallCache
}
func registryInstallations(rule Rule, id, category string, existing []ServiceInfo) []ServiceInfo {
	if runtime.GOOS != "windows" {
		return nil
	}
	var out []ServiceInfo
	for _, entry := range windowsInstalledEntries() {
		matched := false
		for _, pattern := range rule.InstallRegistryPatterns {
			if ok, _ := regexp.MatchString(pattern, entry.Name); ok {
				matched = true
				break
			}
		}
		if !matched || entry.Version == "" {
			continue
		}
		location := entry.Location
		if location == "" {
			location = "registry:" + entry.Name
		}
		present := false
		for _, row := range existing {
			if row.Version == entry.Version && strings.HasPrefix(strings.ToLower(row.RuntimePath), strings.ToLower(strings.TrimRight(location, `/\`)+string(filepath.Separator))) {
				present = true
				break
			}
		}
		if !present {
			out = append(out, ServiceInfo{Name: rule.Name, CategoryID: id, CategoryName: category, Version: entry.Version, InstallPath: location, RuntimePath: location, Publisher: entry.Publisher, InstallTime: formatWindowsInstallDate(entry.InstallDate), PID: "null"})
		}
		if len(out) >= maxInstallCandidates {
			break
		}
	}
	return out
}

func installedBinaryCandidates(rule Rule) []string {
	if rule.InstallBinaryDisabled {
		return nil
	}
	var binaryRE *regexp.Regexp
	if rule.InstallBinaryRegex != "" {
		var err error
		binaryRE, err = regexp.Compile("(?i)^(?:" + rule.InstallBinaryRegex + ")$")
		if err != nil {
			return nil
		}
	}
	patterns := append([]string{}, rule.InstallBinaryPatterns...)
	names := rule.InstallBinaryNames
	if len(names) == 0 {
		names = rule.BinaryNames
	}
	dirs := append(filepath.SplitList(os.Getenv("PATH")), preferredBinDirs()...)
	seenDirs := map[string]bool{}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) || seenDirs[dir] {
			continue
		}
		seenDirs[dir] = true
		for _, name := range names {
			patterns = append(patterns, filepath.Join(dir, name))
			if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
				patterns = append(patterns, filepath.Join(dir, name+".exe"))
			}
		}
	}
	patterns = append(patterns, rule.InstallPathHints...)
	var out []string
	seen := map[string]bool{}
	for _, pattern := range patterns {
		for _, path := range boundedInstallGlob(pattern) {
			if binaryRE != nil && !binaryRE.MatchString(filepath.Base(path)) {
				continue
			}
			path = realPath(path)
			if runtime.GOOS == "darwin" && rule.Name == "java" && path == "/usr/bin/java" {
				continue
			}
			key := path
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if path != "" && !seen[key] && !pathHasExcludes(path, rule) && installationScopeOK(path, rule, false) {
				seen[key] = true
				out = append(out, path)
				if len(out) >= maxInstallCandidates {
					return out
				}
			}
		}
	}
	return out
}

var installPackages []pkgMeta
var installPackagesLoaded bool

func installedRuntimePackages() []pkgMeta {
	if installPackagesLoaded {
		return installPackages
	}
	installPackagesLoaded = true
	if runtime.GOOS != "linux" {
		return nil
	}
	for name, meta := range dpkgLoadPackages() {
		meta.Path = "package:dpkg:" + name
		installPackages = append(installPackages, meta)
	}
	if rpmAvailable() {
		output := runCmdArgv([]string{"rpm", "-qa", "--nosignature", "--nodigest", "--queryformat", "%{NAME}\t%{VERSION}\t%{VENDOR}\t%{INSTALLTIME}\n"}, 3, maxDpkgStatusBytes)
		for i, line := range strings.Split(output, "\n") {
			if i >= 20000 {
				break
			}
			parts := strings.Split(line, "\t")
			if len(parts) >= 3 && safeBinRe.MatchString(parts[0]) {
				installTime := ""
				if len(parts) > 3 {
					installTime = formatInstallTime(parts[3])
				}
				installPackages = append(installPackages, pkgMeta{Name: parts[0], Version: cleanPkgVersion(parts[1]), Publisher: parts[2], InstallTime: installTime, Path: "package:rpm:" + parts[0]})
			}
		}
	}
	sort.Slice(installPackages, func(i, j int) bool { return installPackages[i].Path < installPackages[j].Path })
	return installPackages
}

var (
	pkgSubSuffixes = []string{
		"-headless", "-minimal", "-jdk", "-jre", "-devel", "-dev",
		"-core", "-common", "-base", "-bin", "-libs", "-cli", "-server", "-utils",
	}
	verSplitRe     = regexp.MustCompile(`[-+~]`)
	verFourPartRe  = regexp.MustCompile(`^(\d+\.\d+\.\d+)\.\d+$`)
	pythonFamilyRe = regexp.MustCompile(`^python(?:[23](?:\.\d+)*)?$`)
)

func versionBaseKeys(version string) map[string]bool {
	cleaned := strings.ToLower(cleanPkgVersion(version))
	if cleaned == "" {
		return nil
	}
	keys := map[string]bool{cleaned: true}
	upstream := verSplitRe.Split(cleaned, 2)[0]
	if upstream != "" {
		keys[upstream] = true
		if m := verFourPartRe.FindStringSubmatch(upstream); m != nil {
			keys[m[1]] = true
		}
	}
	return keys
}

func versionKeysOverlap(a, b map[string]bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

func packageFamilyName(pkgName string) string {
	name := strings.ToLower(strings.TrimSpace(pkgName))
	if name == "" {
		return ""
	}
	changed := true
	for changed {
		changed = false
		for _, suffix := range pkgSubSuffixes {
			if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
				name = strings.TrimSuffix(name, suffix)
				changed = true
				break
			}
		}
	}
	if pythonFamilyRe.MatchString(name) {
		return "python"
	}
	return name
}

func packageManagerOf(path string) string {
	if !strings.HasPrefix(path, "package:") {
		return ""
	}
	parts := strings.SplitN(path, ":", 3)
	if len(parts) >= 2 {
		return strings.ToLower(parts[1])
	}
	return ""
}

func collectRuntimeInstallations(rule Rule, id, category string, packages []pkgMeta) []ServiceInfo {
	var out []ServiceInfo
	owned := map[string]bool{}
	ownedFamilies := map[string]bool{}
	coveredVersions := map[string]bool{}
	for _, exe := range installedBinaryCandidates(rule) {
		meta := osPackageForPath(exe, rule.Name)
		if meta.Name != "" {
			owned[meta.Name] = true
			if fam := packageFamilyName(meta.Name); fam != "" {
				ownedFamilies[fam] = true
			}
		}
		pub := meta.Publisher
		if pub == "" {
			pub = publisherFromPath(exe, rule)
		}
		ver := cleanPkgVersion(versionFromInstalledBinary(rule, exe))
		for k := range versionBaseKeys(ver) {
			coveredVersions[k] = true
		}
		for k := range versionBaseKeys(meta.Version) {
			coveredVersions[k] = true
		}
		out = append(out, ServiceInfo{Name: rule.Name, CategoryID: id, CategoryName: category,
			Version:     ver,
			InstallPath: filepath.Dir(exe), RuntimePath: exe, Publisher: pub,
			InstallTime: meta.InstallTime, ConfigPath: extractConfigPath(rule, nil, filepath.Dir(exe)), PID: "null"})
	}
	for _, artifact := range dependencyPaths(rule.InstallArtifactPatterns, maxInstallCandidates) {
		version, valid := archiveProductVersion(artifact)
		if !valid {
			continue
		}
		meta := osPackageForPath(artifact, rule.Name)
		for _, name := range rule.InstallArtifactVersionlessNames {
			if strings.EqualFold(filepath.Base(artifact), name) {
				version = ""
				ownedProduct := false
				for _, pattern := range rule.InstallPackagePatterns {
					if matched, _ := regexp.MatchString("^(?:"+pattern+")$", meta.Name); matched {
						ownedProduct = true
						break
					}
				}
				if !ownedProduct {
					meta = pkgMeta{}
				}
			}
		}
		version = firstNonEmpty(meta.Version, version)
		if override := rule.ArtifactVersions[artifact]; override != "" {
			version = override
		}
		if meta.Name != "" {
			owned[meta.Name] = true
			if fam := packageFamilyName(meta.Name); fam != "" {
				ownedFamilies[fam] = true
			}
		}
		for k := range versionBaseKeys(version) {
			coveredVersions[k] = true
		}
		out = append(out, ServiceInfo{Name: rule.Name, CategoryID: id, CategoryName: category, Version: clip(version, 80, false), InstallPath: filepath.Dir(artifact), RuntimePath: artifact, Publisher: firstNonEmpty(meta.Publisher, rule.Publisher), InstallTime: meta.InstallTime, ConfigPath: extractConfigPath(rule, nil, filepath.Dir(artifact)), PID: "null"})
		if len(out) >= maxInstallCandidates {
			break
		}
	}
	var patterns []*regexp.Regexp
	for _, pattern := range rule.InstallPackagePatterns {
		if re, err := regexp.Compile("^(?:" + pattern + ")$"); err == nil {
			patterns = append(patterns, re)
		}
	}
	seenPkgKeys := map[string]bool{}
	for i, meta := range packages {
		if i >= 20000 || len(out) >= maxInstallCandidates {
			break
		}
		if owned[meta.Name] {
			continue
		}
		matched := false
		for _, re := range patterns {
			if re.MatchString(meta.Name) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		pkgKeys := versionBaseKeys(meta.Version)
		pkgFamily := packageFamilyName(meta.Name)
		pkgMgr := packageManagerOf(meta.Path)
		if versionKeysOverlap(pkgKeys, coveredVersions) {
			continue
		}
		if len(pkgKeys) == 0 && pkgFamily != "" && ownedFamilies[pkgFamily] {
			continue
		}
		dedupFam := pkgFamily
		if dedupFam == "" {
			dedupFam = strings.ToLower(meta.Name)
		}
		dup := false
		var toMark []string
		if len(pkgKeys) > 0 {
			for k := range pkgKeys {
				dk := pkgMgr + "|" + dedupFam + "|" + k
				if seenPkgKeys[dk] {
					dup = true
					break
				}
				toMark = append(toMark, dk)
			}
		} else {
			dk := pkgMgr + "|" + dedupFam + "|"
			if seenPkgKeys[dk] {
				dup = true
			}
			toMark = append(toMark, dk)
		}
		if dup {
			continue
		}
		for _, dk := range toMark {
			seenPkgKeys[dk] = true
		}
		pub := firstNonEmpty(meta.Publisher, rule.Publisher)
		out = append(out, ServiceInfo{Name: rule.Name, CategoryID: id, CategoryName: category,
			Version: meta.Version, InstallPath: meta.Path, RuntimePath: meta.Path, Publisher: pub, InstallTime: meta.InstallTime, ConfigPath: extractConfigPath(rule, nil, ""), PID: "null"})
	}
	out = append(out, fileGroupInstallations(rule, id, category)...)
	out = append(out, registryInstallations(rule, id, category, out)...)
	if len(out) > maxInstallCandidates {
		out = out[:maxInstallCandidates]
	}
	return out
}

func installationRoot(path string) string {
	if path == "" || strings.HasPrefix(path, "package:") || strings.HasPrefix(path, "registry:") || strings.HasPrefix(path, "[") {
		return ""
	}
	normalized := strings.TrimRight(strings.ReplaceAll(realPath(path), `\`, "/"), "/")
	stripped := false
	for _, marker := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/", "/libs/", "/target/", "/modules/", "/wp-includes/"} {
		if i := strings.Index(normalized, marker); i >= 0 {
			normalized = normalized[:i]
			stripped = true
			break
		}
	}
	if !stripped {
		trimmed := false
		for _, suffix := range []string{"/bin", "/sbin", "/lib", "/libs", "/target"} {
			if strings.HasSuffix(normalized, suffix) {
				normalized = strings.TrimSuffix(normalized, suffix)
				trimmed = true
				break
			}
		}
		if !trimmed && (fileExists(path) || strings.HasSuffix(normalized, ".jar") || strings.HasSuffix(normalized, ".war") || strings.HasSuffix(normalized, ".php") || strings.HasSuffix(normalized, ".exe")) {
			if i := strings.LastIndex(normalized, "/"); i >= 0 {
				normalized = normalized[:i]
			}
		}
	}
	switch strings.ToLower(normalized) {
	case "", "/", "/usr", "/usr/local", "/opt", "/data", "/srv", "/app", "/www/server", "/etc", "c:/program files", "c:/windows/system32":
		return ""
	}
	if runtime.GOOS == "windows" {
		return strings.ToLower(normalized)
	}
	return normalized
}
func sameInstallation(a, b ServiceInfo) bool {
	if !strings.EqualFold(a.Name, b.Name) {
		return false
	}
	left, right := a.RuntimePath, b.RuntimePath
	if strings.HasPrefix(left, "[") != strings.HasPrefix(right, "[") {
		return false
	}
	equalPath := func(a, b string) bool {
		a, b = realPath(a), realPath(b)
		if runtime.GOOS == "windows" {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	if left != "" && right != "" {
		if equalPath(left, right) {
			return true
		}
		if strings.HasPrefix(left, "package:") || strings.HasPrefix(right, "package:") {
			pkg, other := left, right
			if !strings.HasPrefix(pkg, "package:") {
				pkg, other = right, left
			}
			if strings.HasPrefix(other, "[") || strings.HasPrefix(other, "package:") || strings.HasPrefix(other, "registry:") {
				return false
			}
			parts := strings.SplitN(pkg, ":", 3)
			pkgName := ""
			if len(parts) == 3 {
				pkgName = parts[2]
			}
			otherPkg := osPackageForPath(other, a.Name).Name
			if pkgName != "" && pkgName == otherPkg {
				return true
			}
			aKeys, bKeys := versionBaseKeys(a.Version), versionBaseKeys(b.Version)
			if versionKeysOverlap(aKeys, bKeys) {
				return true
			}
			if pkgName != "" && otherPkg != "" && packageFamilyName(pkgName) == packageFamilyName(otherPkg) && !(len(aKeys) > 0 && len(bKeys) > 0) {
				return true
			}
			return false
		}
	}
	for _, pair := range [][2]ServiceInfo{{a, b}, {b, a}} {
		installed, running := pair[0], pair[1]
		if !hasLivePID(running) {
			continue
		}
		for _, path := range running.EvidencePaths {
			if installed.RuntimePath != "" && equalPath(installed.RuntimePath, path) {
				return true
			}
		}
		root := installationRoot(firstNonEmpty(installed.InstallPath, installed.RuntimePath))
		targets := append([]string{running.InstallPath}, running.EvidencePaths...)
		for _, path := range targets {
			if path != "" && root != "" && root == installationRoot(path) {
				return true
			}
		}
	}
	return a.InstallPath != "" && b.InstallPath != "" && equalPath(a.InstallPath, b.InstallPath) && !(left != "" && right != "")
}
func mergeInstalledComponents(existing, installed []ServiceInfo) []ServiceInfo {
	out := append([]ServiceInfo{}, existing...)
	for _, item := range installed {
		matched := false
		for i := range out {
			if sameInstallation(item, out[i]) {
				matched = true
				if out[i].Version == "" {
					out[i].Version = item.Version
				}
				if out[i].Publisher == "" {
					out[i].Publisher = item.Publisher
				}
				if out[i].InstallTime == "" {
					out[i].InstallTime = item.InstallTime
				}
			}
		}
		if !matched {
			out = append(out, item)
		}
	}
	return out
}
func bindMetadataRuntime(metadata, running []ServiceInfo) []ServiceInfo {
	for i, item := range metadata {
		pids, ports := map[string]bool{}, map[string]bool{}
		for _, row := range running {
			if hasLivePID(row) && sameInstallation(item, row) {
				for _, pid := range strings.Split(row.PID, ",") {
					if pid != "" {
						pids[pid] = true
					}
				}
				for _, port := range strings.Split(row.Port, ",") {
					if port != "" {
						ports[port] = true
					}
				}
			}
		}
		if len(pids) > 0 {
			var ps, ns []string
			for p := range pids {
				ps = append(ps, p)
			}
			for p := range ports {
				ns = append(ns, p)
			}
			sort.Strings(ps)
			sort.Strings(ns)
			metadata[i].PID = strings.Join(ps, ",")
			metadata[i].Port = strings.Join(ns, ",")
		}
	}
	return metadata
}

func attachInstalledProcesses(installed []ServiceInfo, processes []Process, pidPorts map[string][]int) []ServiceInfo {
	byPath := map[string]map[string]bool{}
	self := strconv.Itoa(os.Getpid())
	pathKey := func(path string) string {
		path = realPath(path)
		if runtime.GOOS == "windows" {
			return strings.ToLower(path)
		}
		return path
	}
	for _, process := range processes {
		if process.PID == "" || process.PID == self {
			continue
		}
		paths := argumentFilePaths(process.Cmdline)
		if exe := resolveProcessExe(process, Rule{}); fileExists(exe) {
			paths = append(paths, exe)
		}
		for _, path := range paths {
			if !fileExists(path) {
				continue
			}
			key := pathKey(path)
			if byPath[key] == nil {
				byPath[key] = map[string]bool{}
			}
			byPath[key][process.PID] = true
		}
	}
	for i := range installed {
		item := &installed[i]
		if hasLivePID(*item) || item.RuntimePath == "" || strings.HasPrefix(item.RuntimePath, "package:") || strings.HasPrefix(item.RuntimePath, "registry:") || strings.HasPrefix(item.RuntimePath, "[") {
			continue
		}
		var pids []string
		for pid := range byPath[pathKey(item.RuntimePath)] {
			pids = append(pids, pid)
		}
		if len(pids) == 0 {
			continue
		}
		sort.Slice(pids, func(a, b int) bool {
			ai, ae := strconv.Atoi(pids[a])
			bi, be := strconv.Atoi(pids[b])
			if ae == nil && be == nil {
				return ai < bi
			}
			return pids[a] < pids[b]
		})
		item.PID = clip(strings.Join(pids, ","), 120, false)
		item.Port = findPortsForPIDs(pids, pidPorts)
		if item.Port == "" {
			item.Port = findPortsForPIDs(pids, portsForPIDs(pids))
		}
		item.EvidencePaths = []string{item.RuntimePath}
	}
	return installed
}

// Dependency readers inspect metadata only: never load code or extract archives.
const (
	maxDependencyFiles   = 200
	maxJavaArchives      = 32
	maxJavaArchiveBytes  = 128 * 1024 * 1024
	maxJavaEntries       = 4096
	maxJavaCentralBytes  = 2 * 1024 * 1024
	maxJavaNestedBytes   = 8 * 1024 * 1024
	maxJavaExpandedBytes = 32 * 1024 * 1024
	maxDepMetadataBytes  = 64 * 1024
)

type DependencyScan struct {
	PythonMetadataPatterns []string `yaml:"python_metadata_patterns"`
	JavaArchivePatterns    []string `yaml:"java_archive_patterns"`
}

type javaArchiveComponent struct{ name, version, path string }

func dependencyPaths(patterns []string, limit int) []string {
	var out []string
	seen := map[string]bool{}
	for _, pattern := range patterns {
		for _, path := range boundedInstallGlob(pattern) {
			path = realPath(path)
			key := path
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, path)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func metadataFields(text, separator string) map[string]string {
	fields := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if separator == ":" && strings.TrimSpace(line) == "" {
			break
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		key, value, ok := strings.Cut(line, separator)
		if ok {
			fields[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	return fields
}

func collectPythonMetadata(rules RulesFile, installed []ServiceInfo) []ServiceInfo {
	normalize := func(s string) string { return regexp.MustCompile(`[-_.]+`).ReplaceAllString(strings.ToLower(s), "-") }
	wanted := map[string]string{}
	for id, cat := range rules.Categories {
		for _, rule := range cat.Services {
			if !ruleIsEnterprise(id, cat, rule) {
				continue
			}
			for _, pkg := range rule.PythonPackageNames {
				wanted[normalize(pkg)] = rule.Name
			}
		}
	}
	patterns := append([]string{}, rules.DependencyScan.PythonMetadataPatterns...)
	for _, comp := range installed {
		if comp.Name == "python" && !strings.HasPrefix(comp.RuntimePath, "package:") {
			prefix := filepath.Dir(filepath.Dir(comp.RuntimePath))
			patterns = append(patterns, filepath.Join(prefix, "lib", "python*", "site-packages", "*.dist-info", "METADATA"), filepath.Join(prefix, "Lib", "site-packages", "*.dist-info", "METADATA"))
		}
	}
	var selectedPatterns []string
	packages := make([]string, 0, len(wanted))
	for pkg := range wanted {
		packages = append(packages, pkg)
	}
	sort.Strings(packages)
	for _, pattern := range patterns {
		if strings.Contains(pattern, "*.dist-info") {
			for _, pkg := range packages {
				var glob strings.Builder
				for _, ch := range pkg {
					if ch >= 'a' && ch <= 'z' {
						glob.WriteString("[" + string(ch) + strings.ToUpper(string(ch)) + "]")
					} else if ch == '-' {
						glob.WriteString("[-_.]")
					} else {
						glob.WriteRune(ch)
					}
				}
				selectedPatterns = append(selectedPatterns, strings.ReplaceAll(pattern, "*.dist-info", glob.String()+"-*.dist-info"))
			}
		} else {
			selectedPatterns = append(selectedPatterns, pattern)
		}
	}
	var out []ServiceInfo
	for _, path := range dependencyPaths(selectedPatterns, maxDependencyFiles) {
		fields := metadataFields(readTextLimited(path, maxDepMetadataBytes), ":")
		name, version := wanted[normalize(fields["name"])], fields["version"]
		if name != "" && version != "" {
			out = append(out, ServiceInfo{Name: name, Version: clip(version, 80, false), CategoryID: "app_component", CategoryName: "应用组件", InstallPath: filepath.Dir(path), RuntimePath: path, PID: "null"})
		}
	}
	return out
}

func boundedZip(source io.ReaderAt, size int64) *zip.Reader {
	if size < 22 || size > maxJavaArchiveBytes {
		return nil
	}
	tailSize := int64(65557)
	if size < tailSize {
		tailSize = size
	}
	tail := make([]byte, int(tailSize))
	if _, err := source.ReadAt(tail, size-tailSize); err != nil {
		return nil
	}
	pos := bytes.LastIndex(tail, []byte{'P', 'K', 5, 6})
	if pos < 0 || len(tail)-pos < 22 {
		return nil
	}
	e := tail[pos:]
	disk, centralDisk := binary.LittleEndian.Uint16(e[4:]), binary.LittleEndian.Uint16(e[6:])
	diskEntries, entries := binary.LittleEndian.Uint16(e[8:]), binary.LittleEndian.Uint16(e[10:])
	centralSize := binary.LittleEndian.Uint32(e[12:])
	comment := int(binary.LittleEndian.Uint16(e[20:]))
	if disk != 0 || centralDisk != 0 || diskEntries != entries || entries == 65535 || int(entries) > maxJavaEntries || centralSize > maxJavaCentralBytes || pos+22+comment != len(tail) {
		return nil
	}
	archive, err := zip.NewReader(source, size)
	if err != nil || len(archive.File) > maxJavaEntries {
		return nil
	}
	return archive
}

func zipReadEntry(entry *zip.File, limit int, budget *int) []byte {
	if entry.UncompressedSize64 > uint64(limit) || entry.UncompressedSize64 > uint64(*budget) || entry.Flags&1 != 0 {
		return nil
	}
	handle, err := entry.Open()
	if err != nil {
		return nil
	}
	defer handle.Close()
	maximum := limit
	if *budget < maximum {
		maximum = *budget
	}
	data, err := io.ReadAll(io.LimitReader(handle, int64(maximum)+1))
	if err != nil || len(data) > maximum {
		return nil
	}
	*budget -= len(data)
	return data
}

func javaArchiveComponents(source io.ReaderAt, size int64, label string, budget *int, depth int) []javaArchiveComponent {
	archive := boundedZip(source, size)
	if archive == nil {
		return nil
	}
	base := label
	if i := strings.LastIndex(base, "!/"); i >= 0 {
		base = base[i+2:]
	}
	own, ownVersion := jarSCAMatch(base)
	type identity struct{ name, version string }
	unique := map[identity]bool{}
	manifest := map[string]string{}
	for _, entry := range archive.File {
		path := strings.ReplaceAll(entry.Name, `\`, "/")
		if path == "META-INF/MANIFEST.MF" {
			manifest = metadataFields(string(zipReadEntry(entry, maxDepMetadataBytes, budget)), ":")
		} else if strings.HasPrefix(path, "META-INF/maven/") && strings.HasSuffix(path, "/pom.properties") {
			props := metadataFields(string(zipReadEntry(entry, maxDepMetadataBytes, budget)), "=")
			name, ver := jarSCAMatch(props["artifactid"] + "-" + props["version"] + ".jar")
			if name != "" && ver != "" {
				unique[identity{name, ver}] = true
			}
		}
	}
	manifestVersion := firstNonEmpty(manifest["implementation-version"], manifest["bundle-version"])
	for _, title := range []string{manifest["implementation-title"], manifest["bundle-name"]} {
		if name, ver := jarSCAMatch(title + "-" + manifestVersion + ".jar"); name != "" && ver != "" {
			unique[identity{name, ver}] = true
		}
	}
	hasOwn := false
	for id := range unique {
		if id.name == own {
			hasOwn = true
		}
	}
	if own != "" && !hasOwn {
		version := firstNonEmpty(manifest["implementation-version"], firstNonEmpty(manifest["bundle-version"], ownVersion))
		unique[identity{own, version}] = true
	}
	var out []javaArchiveComponent
	for id := range unique {
		out = append(out, javaArchiveComponent{id.name, id.version, label})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].name == out[j].name {
			return out[i].version < out[j].version
		}
		return out[i].name < out[j].name
	})
	if depth < 2 {
		for _, entry := range archive.File {
			path := strings.ReplaceAll(entry.Name, `\`, "/")
			if (strings.HasPrefix(path, "BOOT-INF/lib/") || strings.HasPrefix(path, "WEB-INF/lib/")) && strings.HasSuffix(strings.ToLower(path), ".jar") && len(out) < maxSCAComponents {
				data := zipReadEntry(entry, maxJavaNestedBytes, budget)
				if len(data) > 0 {
					out = append(out, javaArchiveComponents(bytes.NewReader(data), int64(len(data)), label+"!/"+path, budget, depth+1)...)
				}
			}
		}
	}
	if len(out) > maxSCAComponents {
		out = out[:maxSCAComponents]
	}
	return out
}

func scanJavaArchive(path string, budget *int) []javaArchiveComponent {
	info, statErr := os.Stat(path)
	if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxJavaArchiveBytes {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxJavaArchiveBytes {
		return nil
	}
	return javaArchiveComponents(f, st.Size(), path, budget, 0)
}

func archiveManifestFields(path string) map[string]string {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxJavaArchiveBytes {
		return nil
	}
	source, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer source.Close()
	archive := boundedZip(source, info.Size())
	if archive == nil {
		return nil
	}
	for _, entry := range archive.File {
		if entry.Name == "META-INF/MANIFEST.MF" {
			budget := maxDepMetadataBytes
			return metadataFields(string(zipReadEntry(entry, maxDepMetadataBytes, &budget)), ":")
		}
	}
	return nil
}

func archiveProductVersion(path string) (string, bool) {
	info, statErr := os.Stat(path)
	if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxJavaArchiveBytes {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	archive := boundedZip(f, st.Size())
	if archive == nil {
		return "", false
	}
	for _, entry := range archive.File {
		if entry.Name == "META-INF/MANIFEST.MF" {
			budget := maxDepMetadataBytes
			fields := metadataFields(string(zipReadEntry(entry, maxDepMetadataBytes, &budget)), ":")
			return firstNonEmpty(fields["implementation-version"], fields["bundle-version"]), true
		}
	}
	return "", true
}

func javaArchiveCandidates(processes []Process, rules RulesFile) map[string][]string {
	candidates := map[string][]string{}
	argsRE := regexp.MustCompile(`(?:^|\s)(?:-(jar|cp|classpath|-class-path)\s+|-Djava\.class\.path=)(?:"([^"]+)"|'([^']+)'|(\S+))`)
	for _, proc := range processes {
		if !isJVMProcess(proc) {
			continue
		}
		paths := iterMappedJars(proc.PID)
		for _, m := range argsRE.FindAllStringSubmatch(proc.Cmdline, -1) {
			argument := firstNonEmpty(m[2], firstNonEmpty(m[3], m[4]))
			if m[1] == "jar" {
				paths = append(paths, argument)
			} else {
				paths = append(paths, filepath.SplitList(argument)...)
			}
		}
		for _, raw := range paths {
			if !filepath.IsAbs(raw) {
				if runtime.GOOS != "linux" {
					continue
				}
				cwd, err := os.Readlink(filepath.Join("/proc", proc.PID, "cwd"))
				if err != nil {
					continue
				}
				raw = filepath.Join(cwd, raw)
			}
			resolved := []string{raw}
			if strings.ContainsAny(raw, "*?[") {
				if strings.HasSuffix(raw, "*") {
					raw += ".jar"
				}
				resolved = boundedInstallGlob(raw)
			}
			for _, item := range resolved {
				lower := strings.ToLower(item)
				if !strings.HasSuffix(lower, ".jar") && !strings.HasSuffix(lower, ".war") {
					continue
				}
				path := realPath(item)
				if _, ok := candidates[path]; !ok {
					candidates[path] = nil
				}
				if proc.PID != "" {
					candidates[path] = append(candidates[path], proc.PID)
				}
				if len(candidates) >= maxJavaArchives {
					return candidates
				}
			}
		}
	}
	patterns := append([]string{}, rules.DependencyScan.JavaArchivePatterns...)
	ids := make([]string, 0, len(rules.Categories))
	for id := range rules.Categories {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		cat := rules.Categories[id]
		for _, rule := range cat.Services {
			if ruleIsEnterprise(id, cat, rule) {
				patterns = append(patterns, rule.InstallArtifactPatterns...)
			}
		}
	}
	for _, path := range dependencyPaths(patterns, maxJavaArchives) {
		if len(candidates) >= maxJavaArchives {
			break
		}
		if _, ok := candidates[path]; !ok {
			candidates[path] = nil
		}
	}
	return candidates
}

func collectInstallDetected(rules RulesFile) []ServiceInfo {
	if len(rules.Categories) == 0 {
		return nil
	}
	var out []ServiceInfo
	seen := map[string]bool{}
	count := 0
	for id, cat := range rules.Categories {
		catName := cat.Name
		if catName == "" {
			catName = id
		}
		for _, rule := range cat.Services {
			if !rule.InstallDetect || !ruleIsEnterprise(id, cat, rule) {
				continue
			}
			if len(rule.InstallPackagePatterns) > 0 || len(rule.InstallBinaryPatterns) > 0 || len(rule.InstallArtifactPatterns) > 0 || len(rule.InstallFileGroups) > 0 || len(rule.InstallRegistryPatterns) > 0 {
				out = append(out, collectRuntimeInstallations(rule, id, catName, installedRuntimePackages())...)
				if rule.RegistryPreset == "" && len(rule.RegistryLookups) == 0 && len(rule.NPMPackages) == 0 && len(rule.AppNames) == 0 && len(rule.AppBundleIDs) == 0 && len(rule.FSMarkers) == 0 {
					continue
				}
			}
			name := rule.Name
			if name == "" || seen[strings.ToLower(name)] || count >= maxInstallDetect {
				continue
			}
			ver, install, pub, exe := "", "", "", ""
			if runtime.GOOS == "darwin" {
				if app := macosAppInfo(rule); app.Path != "" {
					ver = app.Version
					install = app.Path
					pub = app.Publisher
				}
			}
			if ver == "" {
				for _, pkg := range rule.NPMPackages {
					if meta := npmPackageMeta(pkg); meta.Version != "" {
						ver = meta.Version
						install = meta.Path
						pub = meta.Publisher
						break
					}
				}
			}
			if ver == "" {
				if reg := winRegistryRuleInfo(rule); reg.Version != "" {
					ver = reg.Version
					if install == "" {
						install = reg.Path
					}
					if pub == "" {
						pub = reg.Publisher
					}
				}
			}
			for _, b := range rule.BinaryNames {
				if cand := findInstalledBinary(b); cand != "" && !pathHasExcludes(cand, rule) {
					exe = cand
					break
				}
			}
			if exe != "" && install == "" {
				install = filepath.Dir(exe)
			}
			if exe != "" && ver == "" {
				ver = versionFromInstalledBinary(rule, exe)
			}
			if install == "" {
				for _, hint := range rule.InstallPathHints {
					exp := expandHint(hint)
					if exp == "" || pathHasExcludes(exp, rule) {
						continue
					}
					if fileExists(exp) {
						install = exp
						if exe == "" {
							exe = exp
						}
						if ver == "" {
							ver = versionFromInstalledBinary(rule, exp)
						}
						break
					}
					if dirExists(exp) {
						install = exp
						break
					}
				}
			}
			if ver == "" || install == "" {
				if m := fsMarkerInfo(rule); m.Path != "" {
					if install == "" {
						install = m.Path
					}
					if ver == "" {
						ver = m.Version
					}
				}
			}
			if install == "" || (ver == "" && exe == "") {
				continue
			}
			if pub == "" {
				pub = publisherFromPath(exe+install, rule)
			}
			seen[strings.ToLower(name)] = true
			count++
			out = append(out, ServiceInfo{
				Name: name, CategoryID: id, CategoryName: catName,
				Version: clip(ver, 80, false), InstallPath: clip(install, 240, false),
				PID: "null", Publisher: clip(pub, 160, false),
				RuntimePath: clip(firstNonEmpty(exe, install), 240, false),
			})
		}
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func macosAppInfo(rule Rule) pkgMeta {
	if runtime.GOOS != "darwin" {
		return pkgMeta{}
	}
	ids := map[string]bool{}
	for _, id := range rule.AppBundleIDs {
		ids[strings.ToLower(id)] = true
	}
	if len(rule.AppNames) == 0 && len(ids) == 0 {
		return pkgMeta{}
	}
	dirs := []string{"/Applications"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, "Applications"))
	}
	for _, dir := range dirs {
		for _, raw := range rule.AppNames {
			name := strings.TrimSpace(raw)
			if name == "" || !safeAppRe.MatchString(name) {
				continue
			}
			if !strings.HasSuffix(name, ".app") {
				name += ".app"
			}
			app := filepath.Join(dir, name)
			if !dirExists(app) {
				continue
			}
			info := readPlistStrings(filepath.Join(app, "Contents", "Info.plist"))
			ident := strings.ToLower(info["CFBundleIdentifier"])
			if len(ids) > 0 && !ids[ident] {
				continue
			}
			ver := info["CFBundleShortVersionString"]
			if ver == "" {
				ver = info["CFBundleVersion"]
			}
			pub := ""
			if strings.HasPrefix(ident, "com.openai.") {
				pub = "OpenAI"
			} else if strings.HasPrefix(ident, "com.anthropic.") {
				pub = "Anthropic"
			}
			return pkgMeta{Version: strings.TrimSpace(ver), Path: app, Publisher: pub}
		}
	}
	return pkgMeta{}
}

func readPlistStrings(path string) map[string]string {
	// 只解析文本 plist 的常见键；二进制 plist 用 plutil 太重，改为扫描可见 UTF-8/ASCII。
	data := readBytesLimited(path, 128*1024)
	text := string(data)
	out := map[string]string{}
	re := regexp.MustCompile(`<key>(CFBundleIdentifier|CFBundleShortVersionString|CFBundleVersion)</key>\s*<string>([^<]+)</string>`)
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		out[m[1]] = m[2]
	}
	if len(out) == 0 {
		// 二进制 plist：找 ASCII 标识
		if i := strings.Index(text, "com.openai.codex"); i >= 0 {
			out["CFBundleIdentifier"] = "com.openai.codex"
		}
		reVer := regexp.MustCompile(`(\d+\.\d+\.\d+)`)
		if m := reVer.FindStringSubmatch(text); m != nil && out["CFBundleIdentifier"] != "" {
			out["CFBundleShortVersionString"] = m[1]
		}
	}
	return out
}

// ---- collect.go ----
var javaSCA = []struct {
	name string
	re   *regexp.Regexp
}{
	{"fastjson", regexp.MustCompile(`(?i)(?:^|/)fastjson2?-([0-9][\w.+-]*)\.jar$`)},
	{"fastjson", regexp.MustCompile(`(?i)(?:^|/)fastjson2?\.jar$`)},
	{"log4j-core", regexp.MustCompile(`(?i)(?:^|/)log4j-core-([0-9][\w.+-]*)\.jar$`)},
	{"log4j-api", regexp.MustCompile(`(?i)(?:^|/)log4j-api-([0-9][\w.+-]*)\.jar$`)},
	{"log4j", regexp.MustCompile(`(?i)(?:^|/)log4j-([0-9][\w.+-]*)\.jar$`)},
	{"spring-core", regexp.MustCompile(`(?i)(?:^|/)spring-core-([0-9][\w.+-]*)\.jar$`)},
	{"spring-web", regexp.MustCompile(`(?i)(?:^|/)spring-web-([0-9][\w.+-]*)\.jar$`)},
	{"jackson-databind", regexp.MustCompile(`(?i)(?:^|/)jackson-databind-([0-9][\w.+-]*)\.jar$`)},
	{"shiro-core", regexp.MustCompile(`(?i)(?:^|/)shiro-core-([0-9][\w.+-]*)\.jar$`)},
	{"xstream", regexp.MustCompile(`(?i)(?:^|/)xstream-([0-9][\w.+-]*)\.jar$`)},
	{"commons-collections", regexp.MustCompile(`(?i)(?:^|/)commons-collections(?:4)?-([0-9][\w.+-]*)\.jar$`)},
	{"hutool", regexp.MustCompile(`(?i)(?:^|/)hutool-all-([0-9][\w.+-]*)\.jar$`)},
	{"dubbo", regexp.MustCompile(`(?i)(?:^|/)dubbo-([0-9][\w.+-]*)\.jar$`)},
	{"snakeyaml", regexp.MustCompile(`(?i)(?:^|/)snakeyaml-([0-9][\w.+-]*)\.jar$`)},
	{"struts2-core", regexp.MustCompile(`(?i)(?:^|/)struts2-core-([0-9][\w.+-]*)\.jar$`)},
	{"netty", regexp.MustCompile(`(?i)(?:^|/)netty-all-([0-9][\w.+-]*)\.jar$`)},
	{"logback-core", regexp.MustCompile(`(?i)(?:^|/)logback-core-([0-9][\w.+-]*)\.jar$`)},
	{"gson", regexp.MustCompile(`(?i)(?:^|/)gson-([0-9][\w.+-]*)\.jar$`)},
	{"hessian", regexp.MustCompile(`(?i)(?:^|/)hessian-([0-9][\w.+-]*)\.jar$`)},
	{"tomcat-embed-core", regexp.MustCompile(`(?i)(?:^|/)tomcat-embed-core-([0-9][\w.+-]*)\.jar$`)},
	{"commons-beanutils", regexp.MustCompile(`(?i)(?:^|/)commons-beanutils-([0-9][\w.+-]*)\.jar$`)},
	{"mysql-connector-java", regexp.MustCompile(`(?i)(?:^|/)mysql-connector-(?:java|j)-([0-9][\w.+-]*)\.jar$`)},
	{"spring-cloud-gateway", regexp.MustCompile(`(?i)(?:^|/)spring-cloud-gateway-server-([0-9][\w.+-]*)\.jar$`)},
}

func buildServiceInfo(rule Rule, categoryID, categoryName string, procs []Process, pidPorts map[string][]int) ServiceInfo {
	var pids []string
	for _, p := range procs {
		if p.PID != "" {
			pids = append(pids, p.PID)
		}
	}
	primary := procs[0]
	port := findPortsForPIDs(pids, pidPorts)
	if port == "" && categoryID != "runtime_process" {
		port = findPortsForPIDs(pids, portsForPIDs(pids))
	}
	ver := extractVersionFromProcess(rule, primary)
	install := findInstallPath(rule, &primary)
	runtimePath := resolveProcessExe(primary, rule)
	if runtimePath == "" {
		runtimePath = install
	}
	pub, instTime := getPackageMeta(firstNonEmpty(runtimePath, install))
	if rule.Publisher != "" && pub == "" {
		pub = rule.Publisher
	}
	pid := "null"
	if len(pids) > 0 {
		pid = clip(strings.Join(pids, ","), 120, false)
	}
	return ServiceInfo{
		Name: rule.Name, CategoryID: categoryID, CategoryName: categoryName,
		Version: clip(ver, 80, false), InstallPath: clip(install, 240, false),
		Port: clip(port, 80, false), PID: pid, Publisher: pub, InstallTime: instTime,
		ConfigPath:    clip(extractConfigPath(rule, &primary, install), 240, false),
		RuntimePath:   clip(runtimePath, 240, false),
		EvidencePaths: argumentFilePaths(primary.Cmdline),
	}
}

func nodeRuntimeProcesses(matched []Process) []Process {
	var out []Process
	for _, p := range matched {
		if p.PID == "" {
			continue
		}
		exe := resolveProcessExe(p, Rule{})
		if isAppBundle(exe) || isAppBundle(p.Cmdline) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func detectServices(rule Rule, categoryID, categoryName string, processes []Process, pidPorts map[string][]int) []ServiceInfo {
	matched := matchProcesses(rule, processes, false)
	if len(matched) == 0 {
		matched = matchProcesses(rule, processes, true)
	}
	if strings.ToLower(rule.Name) == "node" {
		matched = nodeRuntimeProcesses(matched)
	}
	if len(matched) == 0 {
		return nil
	}
	groups := map[string][]Process{}
	var order []string
	for _, p := range matched {
		key := instanceKey(rule, p)
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], p)
	}
	var out []ServiceInfo
	for _, key := range order {
		out = append(out, buildServiceInfo(rule, categoryID, categoryName, groups[key], pidPorts))
	}
	return out
}

func isJVMProcess(proc Process) bool {
	if isJVMLauncher(processExeBase(proc.PID)) {
		return true
	}
	return isJVMLauncher(cmdlineExecName(proc.Cmdline))
}

func iterMappedJars(pid string) []string {
	if pid == "" || runtime.GOOS != "linux" {
		return nil
	}
	var jars []string
	seen := map[string]bool{}
	for _, line := range strings.Split(readTextLimited("/proc/"+pid+"/maps", maxMapsBytes), "\n") {
		idx := strings.Index(line, "/")
		if idx < 0 {
			continue
		}
		path := strings.TrimSpace(line[idx:])
		path = strings.TrimSuffix(path, " (deleted)")
		if !strings.HasSuffix(strings.ToLower(path), ".jar") || seen[path] {
			continue
		}
		seen[path] = true
		jars = append(jars, path)
		if len(jars) >= maxSCAJarsPerProc {
			break
		}
	}
	return jars
}

func jarSCAMatch(path string) (string, string) {
	low := strings.ReplaceAll(path, `\`, "/")
	for _, p := range javaSCA {
		if m := p.re.FindStringSubmatch(low); m != nil {
			ver := ""
			if len(m) > 1 {
				ver = strings.Trim(m[1], "._-")
			}
			return p.name, ver
		}
	}
	return "", ""
}

func collectJavaSCA(processes []Process, configs ...RulesFile) []ServiceInfo {
	rules := RulesFile{}
	if len(configs) > 0 {
		rules = configs[0]
	}
	candidates := javaArchiveCandidates(processes, rules)
	paths := make([]string, 0, len(candidates))
	for path := range candidates {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	budget := maxJavaExpandedBytes
	var out []ServiceInfo
	seen := map[string]bool{}
	for _, path := range paths {
		pids := candidates[path]
		entries := scanJavaArchive(path, &budget)
		if len(entries) == 0 && len(pids) > 0 {
			if name, version := jarSCAMatch(path); name != "" {
				entries = []javaArchiveComponent{{name, version, path}}
			}
		}
		for _, entry := range entries {
			key := entry.name + "\x00" + entry.version + "\x00" + entry.path
			if seen[key] {
				continue
			}
			seen[key] = true
			pid := "null"
			if len(pids) > 0 {
				sort.Strings(pids)
				uniquePIDs := make([]string, 0, len(pids))
				for _, candidate := range pids {
					if len(uniquePIDs) == 0 || uniquePIDs[len(uniquePIDs)-1] != candidate {
						uniquePIDs = append(uniquePIDs, candidate)
					}
				}
				pid = strings.Join(uniquePIDs, ",")
			}
			out = append(out, ServiceInfo{Name: entry.name, Version: clip(entry.version, 80, false), CategoryID: "app_component", CategoryName: "应用组件", InstallPath: filepath.Dir(path), RuntimePath: entry.path, PID: pid})
			if len(out) >= maxSCAComponents {
				return out
			}
		}
	}
	return out
}

func hasLivePID(info ServiceInfo) bool {
	pid := strings.TrimSpace(info.PID)
	return pid != "" && pid != "null"
}

func collectServices(stop context.Context, rules RulesFile, includeAll bool, host map[string]string) ServerContext {
	rules = prepareInstallationRules(rules)
	if len(host) == 0 {
		host = collectHostInventory()
	}
	ctx := ServerContext{LocalIP: host["本机IP"], OSName: host["操作系统"], Host: host, Discovery: rules.DiscoveryStats}

	// 已安装包不依赖进程，必须先跑：超时或 /proc 为空时也不能只剩主机行
	libs := collectPackageDetected(rules)
	installed := collectInstallDetected(rules)
	metadata := collectPythonMetadata(rules, installed)

	processes := getProcessList()
	fmt.Fprintf(os.Stderr, "进程 %d 个\n", len(processes))
	pidPorts := getListeningPorts()
	installed = attachInstalledProcesses(installed, processes, pidPorts)
	var named []ServiceInfo
	claimed := map[string]bool{}
	if stop == nil || stop.Err() == nil {
		for id, cat := range rules.Categories {
			if stop != nil && stop.Err() != nil {
				break
			}
			catName := cat.Name
			if catName == "" {
				catName = id
			}
			for _, rule := range cat.Services {
				if !ruleIsEnterprise(id, cat, rule) {
					continue
				}
				if rule.PackageDetect && len(rule.ProcessKeywords) == 0 && len(rule.BinaryNames) == 0 {
					continue
				}
				if rule.InstallDetect && len(rule.ProcessKeywords) == 0 && len(rule.PathKeywords) == 0 {
					continue
				}
				items := detectServices(rule, id, catName, processes, pidPorts)
				for _, item := range items {
					if !hasLivePID(item) {
						continue
					}
					named = append(named, item)
					for _, pid := range strings.Split(item.PID, ",") {
						pid = strings.TrimSpace(pid)
						if pid != "" && pid != "null" {
							claimed[pid] = true
						}
					}
				}
			}
		}
	}
	var sca []ServiceInfo
	if stop == nil || stop.Err() == nil {
		sca = collectJavaSCA(processes, rules)
	}
	ctx.Components = mergeInstalledComponents(named, append(libs, installed...))
	ctx.Components = append(ctx.Components, bindMetadataRuntime(metadata, named)...)
	ctx.Components = append(ctx.Components, sca...)
	if includeAll && (stop == nil || stop.Err() == nil) {
		for _, item := range collectRunningComponents(processes, pidPorts) {
			skip := true
			for _, pid := range strings.Split(item.PID, ",") {
				pid = strings.TrimSpace(pid)
				if pid != "" && pid != "null" && !claimed[pid] {
					skip = false
					break
				}
			}
			if !skip {
				ctx.Components = append(ctx.Components, item)
			}
		}
	}
	return ctx
}

func runtimeDisplayName(proc Process) string {
	if exe := processExePath(proc.PID); exe != "" {
		name := filepath.Base(exe)
		name = strings.TrimSuffix(name, ".exe")
		if name != "" {
			return name
		}
	}
	first := cmdlineExecName(proc.Cmdline)
	if first != "" {
		return filepath.Base(first)
	}
	return "unknown"
}

func collectRunningComponents(processes []Process, pidPorts map[string][]int) []ServiceInfo {
	groups := map[string][]Process{}
	var order []string
	for _, proc := range processes {
		if isKernelOrEmpty(proc) || isSelfCollector(proc) {
			continue
		}
		name := strings.ToLower(runtimeDisplayName(proc))
		if skipProcessNames[name] {
			continue
		}
		key := proc.Exe
		if key == "" {
			key = processExePath(proc.PID)
		}
		if key == "" {
			key = "name:" + name + ":pid:" + proc.PID
		}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], proc)
	}
	var out []ServiceInfo
	for _, key := range order {
		out = append(out, buildRuntimeProcessInfo(groups[key], pidPorts))
	}
	return out
}

func buildRuntimeProcessInfo(procs []Process, pidPorts map[string][]int) ServiceInfo {
	var pids []string
	for _, p := range procs {
		if p.PID != "" {
			pids = append(pids, p.PID)
		}
	}
	primary := procs[0]
	runtimePath := primary.Exe
	if runtimePath == "" {
		runtimePath = processExePath(primary.PID)
	}
	if runtimePath == "" {
		runtimePath = resolveProcessExe(primary, Rule{})
	}
	install := ""
	if runtimePath != "" {
		install = filepath.Dir(runtimePath)
	}
	pid := "null"
	if len(pids) > 0 {
		pid = clip(strings.Join(pids, ","), 120, false)
	}
	return ServiceInfo{
		Name: runtimeDisplayName(primary), CategoryID: "runtime_process", CategoryName: "运行进程",
		Version:     clip(versionFromExePath(firstNonEmpty(runtimePath, install)), 80, false),
		InstallPath: clip(install, 240, false),
		Port:        clip(findPortsForPIDs(pids, pidPorts), 80, false),
		PID:         pid,
		RuntimePath: clip(runtimePath, 240, false),
	}
}

// ---- output.go ----
func componentRow(ctx ServerContext, comp *ServiceInfo) map[string]string {
	host := ctx.Host
	if host == nil {
		host = map[string]string{}
	}
	row := map[string]string{}
	for _, f := range outputFields {
		row[f] = host[f]
	}
	row["采集器版本"] = collectorVersionFull()
	if ctx.LocalIP != "" {
		row["本机IP"] = ctx.LocalIP
	}
	if ctx.OSName != "" {
		row["操作系统"] = ctx.OSName
	}
	if comp == nil {
		row["组件类型"] = "主机"
		row["组件名称"] = "host"
		row["PID"] = "null"
		return row
	}
	row["组件类型"] = comp.CategoryName
	row["组件名称"] = comp.Name
	row["组件版本"] = cleanPkgVersion(comp.Version)
	row["安装路径"] = comp.InstallPath
	row["端口号"] = comp.Port
	row["PID"] = comp.PID
	row["发布商"] = comp.Publisher
	row["安装时间"] = comp.InstallTime
	row["配置路径"] = comp.ConfigPath
	row["运行时路径"] = comp.RuntimePath
	return row
}

func buildOutputRows(ctx ServerContext) []map[string]string {
	rows := []map[string]string{componentRow(ctx, nil)}
	for i := range ctx.Components {
		c := ctx.Components[i]
		rows = append(rows, componentRow(ctx, &c))
	}
	return rows
}

func writeCSVTo(wtr *os.File, rows []map[string]string, bom bool) error {
	if bom {
		if _, err := wtr.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
			return err
		}
	}
	w := csv.NewWriter(wtr)
	if err := w.Write(outputFields); err != nil {
		return err
	}
	for _, row := range rows {
		rec := make([]string, len(outputFields))
		for i, field := range outputFields {
			rec[i] = csvSafeCell(row[field])
		}
		if err := w.Write(rec); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func writeCSV(rows []map[string]string, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeCSVTo(f, rows, true)
}

func displayWidth(text string) int {
	w := 0
	for _, r := range text {
		if r >= 0x1100 && (utf8.RuneLen(r) > 1) {
			// 粗略：CJK 宽字符
			if r >= 0x2E80 {
				w += 2
				continue
			}
		}
		w++
	}
	return w
}

func padDisplay(text string, width int) string {
	pad := width - displayWidth(text)
	if pad > 0 {
		return text + strings.Repeat(" ", pad)
	}
	return text
}

func printTable(rows []map[string]string) {
	if len(rows) == 0 {
		fmt.Println("未检测到清单中的组件。")
		return
	}
	widths := map[string]int{}
	for _, f := range outputFields {
		widths[f] = displayWidth(f)
	}
	for _, row := range rows {
		for _, f := range outputFields {
			cell := strings.ReplaceAll(row[f], "\n", "; ")
			if w := displayWidth(cell); w > widths[f] {
				widths[f] = w
			}
		}
	}
	var header []string
	for _, f := range outputFields {
		header = append(header, padDisplay(f, widths[f]))
	}
	fmt.Println(strings.Join(header, " | "))
	for _, row := range rows {
		var cells []string
		for _, f := range outputFields {
			cells = append(cells, padDisplay(strings.ReplaceAll(row[f], "\n", "; "), widths[f]))
		}
		fmt.Println(strings.Join(cells, " | "))
	}
}

func printGrouped(ctx ServerContext) {
	rows := buildOutputRows(ctx)
	grouped := map[string][]map[string]string{}
	var order []string
	for _, row := range rows {
		cat := row["组件类型"]
		if cat == "" {
			cat = "主机"
		}
		if _, ok := grouped[cat]; !ok {
			order = append(order, cat)
		}
		grouped[cat] = append(grouped[cat], row)
	}
	for _, cat := range order {
		fmt.Printf("\n=== %s ===\n", cat)
		printTable(grouped[cat])
	}
}

func printJSON(ctx ServerContext) {
	rows := buildOutputRows(ctx)
	grouped := []map[string]interface{}{}
	byCat := map[string][]map[string]string{}
	var order []string
	for _, row := range rows {
		cat := row["组件类型"]
		if _, ok := byCat[cat]; !ok {
			order = append(order, cat)
		}
		byCat[cat] = append(byCat[cat], row)
	}
	for _, cat := range order {
		grouped = append(grouped, map[string]interface{}{
			"category_name": cat,
			"components":    byCat[cat],
		})
	}
	host := ctx.Host
	out := map[string]interface{}{
		"本机IP": ctx.LocalIP, "操作系统": ctx.OSName,
		"主机名": host["主机名"], "UUID": host["UUID"],
		"categories": grouped,
		"discovery":  ctx.Discovery,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(out)
}

// ---- main.go ----
func main() {
	os.Exit(run())
}

func run() int {
	showVersion := flag.Bool("version", false, "显示采集器版本并退出")
	rulesPath := flag.String("r", "", "规则文件路径 (默认: 可执行文件旁或上级 services.yaml)")
	flag.StringVar(rulesPath, "rules", "", "规则文件路径")
	output := flag.String("o", "", "输出 CSV 路径 (默认: 可执行文件目录 server_info.csv)")
	flag.StringVar(output, "output", "", "输出 CSV 路径")
	format := flag.String("f", "table", "终端输出格式: table / grouped / csv / json")
	flag.StringVar(format, "format", "table", "终端输出格式")
	category := flag.String("category", "", "仅输出指定组件类型")
	allProc := flag.Bool("all-processes", false, "额外输出未匹配规则的运行进程")
	flag.BoolVar(allProc, "all", false, "同 -all-processes")
	var installRoots repeatedInstallRoots
	flag.Var(&installRoots, "install-root", "补充自动发现目录，可重复；按产品规则、深度和扫描预算检查")
	flag.Parse()
	if *showVersion {
		fmt.Println("collect " + collectorVersionFull())
		return 0
	}

	applyResourceLimits()

	exe, err := os.Executable()
	exeDir := "."
	if err == nil {
		exeDir = filepath.Dir(exe)
		if resolved, err := filepath.EvalSymlinks(exeDir); err == nil {
			exeDir = resolved
		}
	}

	rulesFile := resolveRulesPath(*rulesPath, exeDir)
	if !fileExists(rulesFile) && len(embeddedRulesYAML) == 0 {
		fmt.Fprintf(os.Stderr, "未找到规则文件: %s\n请将 services.yaml 与可执行文件放在同一目录，或使用 -r 指定。\n", rulesFile)
	}
	rf := loadRules(rulesFile)
	rf.InstallationScan.Roots = append([]string(installRoots), rf.InstallationScan.Roots...)
	nRules := 0
	for _, cat := range rf.Categories {
		nRules += len(cat.Services)
	}
	src := "内嵌"
	if fileExists(rulesFile) {
		src = rulesFile
	}
	if len(rf.Categories) == 0 {
		fmt.Fprintf(os.Stderr, "规则为空或解析失败: %s（仅输出主机行）\n", rulesFile)
	} else {
		fmt.Fprintf(os.Stderr, "规则来源: %s（%d 类 / %d 条）\n", src, len(rf.Categories), nRules)
	}

	host := collectHostInventory()
	server := ServerContext{LocalIP: host["本机IP"], OSName: host["操作系统"], Host: host}
	hostOnly := server

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(maxRuntimeSec)*time.Second)
	defer cancel()

	done := make(chan ServerContext, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				fmt.Fprintf(os.Stderr, "采集过程出错: %v\n", rec)
				select {
				case done <- hostOnly:
				default:
				}
			}
		}()
		done <- collectServices(ctx, rf, *allProc, host)
	}()
	select {
	case s := <-done:
		server = s
	case <-ctx.Done():
		fmt.Fprintln(os.Stderr, "采集超时，写入已采集到的结果。")
		select {
		case s := <-done:
			server = s
		case <-time.After(2 * time.Second):
		}
	}

	if *category != "" {
		key := strings.ToLower(*category)
		var filtered []ServiceInfo
		for _, c := range server.Components {
			if strings.ToLower(c.CategoryID) == key || c.CategoryName == *category {
				filtered = append(filtered, c)
			}
		}
		server.Components = filtered
	}

	rows := buildOutputRows(server)
	outPath := *output
	if outPath == "" {
		outPath = filepath.Join(exeDir, "server_info.csv")
		// 可执行文件在 go/ 下编译时，写到仓库根目录更直观
		if filepath.Base(exeDir) == "go" {
			parent := filepath.Dir(exeDir)
			if fileExists(filepath.Join(parent, "services.yaml")) {
				outPath = filepath.Join(parent, "server_info.csv")
			}
		}
	}
	if err := writeCSV(rows, outPath); err != nil {
		fmt.Fprintf(os.Stderr, "写入 CSV 失败: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "组件 %d 条（含主机共 %d 行）\n", len(server.Components), len(rows))
	if len(server.Components) == 0 {
		fmt.Fprintln(os.Stderr, "未匹配到企业组件，所以只有主机一行。这是默认行为：不加 -all-processes 不会列出全部进程。")
		fmt.Fprintln(os.Stderr, "Linux 上正常应至少有 openssl/glibc；若没有，说明包检测未成功。可用 -all-processes 看全部用户态进程。")
	}

	switch *format {
	case "json":
		printJSON(server)
	case "csv":
		_ = writeCSVTo(os.Stdout, rows, false)
	case "grouped":
		printGrouped(server)
	default:
		printTable(rows)
	}
	fmt.Fprintf(os.Stderr, "\n已写入: %s\n", outPath)
	return 0
}

// ---- windows / limits (portable) ----

func applyResourceLimits() {
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(maxGoMemoryBytes)
	if runtime.GOOS != "linux" {
		return
	}
	pid := strconv.Itoa(os.Getpid())
	_ = exec.Command("renice", "-n", strconv.Itoa(niceLevel), "-p", pid).Run()
	// 不要限制虚拟地址空间：Go 运行时预留的 VSZ 远大于 RSS，
	// --as=1G 会在麒麟上直接 fatal error: cannot allocate memory。
	_ = exec.Command("prlimit", "--pid", pid, "--cpu=120", "--fsize=33554432", "--nofile=1024").Run()
}

func winRegQuery(keyPath, valueName string) string {
	if runtime.GOOS != "windows" || keyPath == "" || valueName == "" {
		return ""
	}
	if !safeRegKey.MatchString(keyPath) || !safeRegVal.MatchString(valueName) {
		return ""
	}
	out := runCmdArgv([]string{"reg", "query", `HKLM\` + keyPath, "/v", valueName}, 3, maxCmdOutput)
	if out == "" {
		out = runCmdArgv([]string{"reg", "query", `HKLM\` + keyPath, "/reg:32", "/v", valueName}, 3, maxCmdOutput)
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(strings.ToLower(line), strings.ToLower(valueName)) {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 3 {
			return strings.TrimSpace(strings.Join(parts[2:], " "))
		}
	}
	return ""
}

func winRegEnumValues(keyPath string, limit int) map[string]string {
	out := map[string]string{}
	if runtime.GOOS != "windows" || keyPath == "" || !safeRegKey.MatchString(keyPath) {
		return out
	}
	raw := runCmdArgv([]string{"reg", "query", `HKLM\` + keyPath}, 3, maxCmdOutput)
	n := 0
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "HKEY_") || strings.HasPrefix(strings.ToLower(line), "end of") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 3 {
			out[parts[0]] = strings.TrimSpace(strings.Join(parts[2:], " "))
			n++
			if n >= limit {
				break
			}
		}
	}
	return out
}

func normalizeWinVersion(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	m := regexp.MustCompile(`(\d+\.\d+(?:\.\d+){0,3})`).FindStringSubmatch(text)
	if m != nil {
		return m[1]
	}
	return ""
}

func winIISInfo() pkgMeta {
	key := `SOFTWARE\Microsoft\InetStp`
	raw := winRegQuery(key, "VersionString")
	if raw == "" {
		if major := winRegQuery(key, "MajorVersion"); major != "" {
			raw = major + "." + winRegQuery(key, "MinorVersion")
		}
	}
	ver := normalizeWinVersion(raw)
	if ver == "" {
		return pkgMeta{}
	}
	path := winRegQuery(key, "InstallPath")
	if path == "" {
		path = `C:\Windows\System32\inetsrv`
	}
	return pkgMeta{Version: ver, Path: path, Publisher: "Microsoft"}
}

func winDotnetFrameworkInfo() pkgMeta {
	for _, key := range []string{
		`SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`,
		`SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client`,
		`SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5`,
	} {
		ver := normalizeWinVersion(winRegQuery(key, "Version"))
		if ver == "" {
			continue
		}
		path := winRegQuery(key, "InstallPath")
		if path == "" {
			path = `C:\Windows\Microsoft.NET\Framework`
		}
		return pkgMeta{Version: ver, Path: path, Publisher: "Microsoft"}
	}
	return pkgMeta{}
}

func winSQLServerInfo() pkgMeta {
	insts := winRegEnumValues(`SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL`, 32)
	for _, instID := range insts {
		if instID == "" || !safeSQLInst.MatchString(instID) {
			continue
		}
		verKey := `SOFTWARE\Microsoft\Microsoft SQL Server\` + instID + `\MSSQLServer\CurrentVersion`
		setup := `SOFTWARE\Microsoft\Microsoft SQL Server\` + instID + `\Setup`
		ver := normalizeWinVersion(winRegQuery(verKey, "CurrentVersion"))
		if ver == "" {
			continue
		}
		path := winRegQuery(setup, "SQLPath")
		if path == "" {
			path = winRegQuery(setup, "SQLBinRoot")
		}
		if path == "" {
			path = winRegQuery(setup, "InstallDir")
		}
		return pkgMeta{Version: ver, Path: path, Publisher: "Microsoft"}
	}
	return pkgMeta{}
}

func winRegistryLookups(rule Rule) pkgMeta {
	for _, item := range rule.RegistryLookups {
		key := strings.TrimSpace(item["key"])
		verVal := item["version_value"]
		if verVal == "" {
			verVal = "DisplayVersion"
		}
		ver := normalizeWinVersion(winRegQuery(key, verVal))
		if ver == "" {
			continue
		}
		path := ""
		if pv := strings.TrimSpace(item["path_value"]); pv != "" {
			path = winRegQuery(key, pv)
		}
		pub := item["publisher"]
		if pub == "" {
			pub = rule.Publisher
		}
		return pkgMeta{Version: ver, Path: path, Publisher: pub}
	}
	return pkgMeta{}
}

func winRegistryRuleInfo(rule Rule) pkgMeta {
	if runtime.GOOS != "windows" {
		return pkgMeta{}
	}
	switch strings.ToLower(strings.TrimSpace(rule.RegistryPreset)) {
	case "iis":
		return winIISInfo()
	case "dotnet-framework", "dotnet_framework":
		return winDotnetFrameworkInfo()
	case "sqlserver", "sql-server", "sql server":
		return winSQLServerInfo()
	}
	return winRegistryLookups(rule)
}

func winUninstallLookup(path, name string) pkgMeta {
	normalized := strings.ToLower(realPath(path))
	for _, entry := range windowsInstalledEntries() {
		location := strings.TrimRight(strings.ToLower(entry.Location), `/\`)
		if location != "" && (normalized == location || strings.HasPrefix(normalized, location+string(filepath.Separator))) {
			return pkgMeta{Name: entry.Name, Version: entry.Version, Publisher: entry.Publisher, Path: entry.Location, InstallTime: formatWindowsInstallDate(entry.InstallDate)}
		}
	}
	return pkgMeta{}
}
