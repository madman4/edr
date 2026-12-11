# -*- coding: utf-8 -*-
"""主机快照上的漏洞检测、优先级与修复建议。

对标云安全中心的漏洞类型（Linux 软件 / Windows 系统 / Web-CMS / 应用 / 应急），
检测来自已采集的组件版本，不是云厂商漏扫 API，也不是全网 Nmap。
优先级只使用快照里能核实的信号：公网 IP、监听端口、是否在跑、资产角色、规则库里的在野利用标记。
"""

from __future__ import print_function

import re

LINUX_FAMILIES = (
    "Linux", "Ubuntu", "Debian", "CentOS", "RHEL", "Kylin", "UOS", "openEuler",
)
WINDOWS_FAMILIES = ("Windows",)

VULN_TYPES = (
    ("linux", "Linux软件漏洞"),
    ("windows", "Windows系统漏洞"),
    ("webcms", "Web-CMS漏洞"),
    ("app", "应用漏洞"),
    ("emergency", "应急漏洞"),
)
SCAN_TYPES = (
    ("host", "基于主机"),
    ("web", "Web 应用"),
    ("database", "数据库"),
    ("network", "暴露面"),
    ("baseline", "基线"),
)
FIXABLE_TYPES = ("linux", "windows", "webcms")
SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:-]{0,80}$")
SAFE_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~+:-]{0,120}$")

_NAME_ALIASES = {
    "openssl-libs": "openssl",
    "libssl": "openssl",
    "libssl1.0.0": "openssl",
    "libssl1.1": "openssl",
    "libssl3": "openssl",
    "libcrypto": "openssl",
    "libc6": "glibc",
    "glibc-common": "glibc",
    "openssh-server": "openssh",
    "openssh-client": "openssh",
    "openssh-clients": "openssh",
    "sudo-ldap": "sudo",
    "mysql-server": "mysql",
    "mysql-community-server": "mysql",
    "mysqld": "mysql",
    "mariadb-server": "mariadb",
    "postgresql": "postgres",
    "postgresql-server": "postgres",
    "log4j-core": "log4j",
    "log4j-api": "log4j",
    "httpd": "apache",
    "apache2": "apache",
    "nginx-core": "nginx",
    "liblzma": "xz",
    "xz-utils": "xz",
    "xz-libs": "xz",
    "python2.7": "python2",
    "python27": "python2",
    "openjdk": "java",
    "java-1.8.0-openjdk": "java",
    "nodejs": "node",
}

_DB_NAMES = (
    "mysql", "mariadb", "postgres", "mongodb", "redis", "oracle", "sqlserver",
    "tidb", "clickhouse", "cassandra", "hive", "hbase", "elasticsearch",
)
_WEB_NAMES = (
    "nginx", "apache", "httpd", "tomcat", "iis", "weblogic", "wildfly", "jetty",
    "wordpress", "discuz", "thinkphp", "drupal", "joomla", "caddy", "openresty",
    "tengine", "jboss", "websphere",
)
_K8S_NAMES = (
    "kubelet", "kube-apiserver", "kube-proxy", "kube-scheduler", "kube-controller",
    "kubectl",
)
_LB_NAMES = ("haproxy", "keepalived", "lvs", "nginx", "traefik", "envoy")
_BUCKET_NAMES = ("minio", "ceph-radosgw", "radosgw", "s3fs")
_SENSITIVE_NAMES = _DB_NAMES + _K8S_NAMES + (
    "sshd", "vault", "keycloak", "nacos", "etcd",
)

RESOURCE_CATALOG = (
    ("vm", "虚拟机 / 云服务器", "主机类型=云服务器。没有云账号清单，不覆盖其他区域/账户。"),
    ("physical", "硬件物理机", "主机类型=硬件物理机。"),
    ("container", "容器", "采集点在容器内（Docker 主机类型），不是集群里的全部 Pod。"),
    ("k8s", "Kubernetes 集群", "仅当快照里出现 kubelet / apiserver 等组件。"),
    ("serverless", "无服务器函数", "主机采集没有 Lambda / 函数计算对象。"),
    ("database", "数据库", "快照里的数据库进程或安装包。"),
    ("bucket", "存储桶", "没有对象存储 API；仅当出现 MinIO / RGW 等自建组件。"),
    ("lb", "负载均衡器", "快照里的 nginx / HAProxy / Keepalived 等，不是云 SLB。"),
    ("paas", "PaaS 服务", "没有云厂商 PaaS 连接器。"),
    ("web", "Web 服务", "Web 容器、反向代理、CMS。"),
)


def canonical_name(name):
    low = (name or "").strip().lower()
    return _NAME_ALIASES.get(low, low)


def parse_version(text):
    text = (text or "").strip().lower().lstrip("v")
    if not text or text in ("null", "-", "unknown", "none"):
        return []
    parts = []
    for token in re.split(r"[._\-+~]", text):
        if not token:
            continue
        match = re.match(r"^(\d+)([a-z]*)$", token)
        if match:
            parts.append((0, int(match.group(1)), match.group(2) or ""))
        else:
            parts.append((1, token, ""))
    return parts


def cmp_ver(left, right):
    a, b = parse_version(left), parse_version(right)
    size = max(len(a), len(b))
    for i in range(size):
        xa = a[i] if i < len(a) else (0, 0, "")
        xb = b[i] if i < len(b) else (0, 0, "")
        if xa[0] != xb[0]:
            return -1 if xa[0] < xb[0] else 1
        if xa[0] == 0:
            if xa[1] != xb[1]:
                return -1 if xa[1] < xb[1] else 1
            if xa[2] != xb[2]:
                if not xa[2]:
                    return -1
                if not xb[2]:
                    return 1
                return -1 if xa[2] < xb[2] else 1
        elif xa[1] != xb[1]:
            return -1 if xa[1] < xb[1] else 1
    return 0


def _in_range(version, spec):
    if not spec:
        return True
    if spec.get("eq") is not None and cmp_ver(version, spec["eq"]) != 0:
        return False
    if spec.get("gte") is not None and cmp_ver(version, spec["gte"]) < 0:
        return False
    if spec.get("gt") is not None and cmp_ver(version, spec["gt"]) <= 0:
        return False
    if spec.get("lte") is not None and cmp_ver(version, spec["lte"]) > 0:
        return False
    if spec.get("lt") is not None and cmp_ver(version, spec["lt"]) >= 0:
        return False
    prefix = spec.get("prefix")
    if prefix:
        text = (version or "").lower()
        if not any(text.startswith(p) for p in prefix):
            return False
    regex = spec.get("regex")
    if regex and not re.search(regex, version or "", re.I):
        return False
    return True


def version_affected(version, rule):
    ranges = rule.get("ranges")
    if ranges:
        return any(_in_range(version, item) for item in ranges)
    spec = rule.get("version") or {}
    if not spec:
        return True
    return _in_range(version, spec)


def os_ok(family, rule):
    want = rule.get("os") or "any"
    fam = family or ""
    if want == "any":
        return True
    if want == "linux":
        return fam in LINUX_FAMILIES
    if want == "windows":
        return fam in WINDOWS_FAMILIES
    if want == "not-windows":
        return fam not in WINDOWS_FAMILIES
    return fam == want


def _name_hit(name, rule):
    can = canonical_name(name)
    raw = (name or "").strip().lower()
    names = [canonical_name(n) for n in (rule.get("names") or ())]
    if names and (can in names or raw in names):
        return True
    for key in rule.get("name_contains") or ():
        if key in can or key in raw:
            return True
    pattern = rule.get("name_regex")
    if pattern and (re.search(pattern, can, re.I) or re.search(pattern, raw, re.I)):
        return True
    return False


def match_rule(rule, host, component):
    if not os_ok(host.get("os_family"), rule):
        return False
    kind = rule.get("match") or "component"
    if kind == "os":
        blob = "{} {}".format(host.get("os_name") or "", host.get("os_family") or "")
        return bool(re.search(rule.get("os_regex") or r"$^", blob, re.I))
    if kind == "kernel":
        return version_affected(host.get("kernel") or "", rule)
    name = (component or {}).get("name") or ""
    if not _name_hit(name, rule):
        return False
    version = (component or {}).get("version") or ""
    if not version and rule.get("require_version"):
        return False
    if version and not version_affected(version, rule):
        return False
    if not version and (rule.get("version") or rule.get("ranges")):
        return True
    return True


def safe_packages(values):
    out = []
    for item in values or []:
        name = (item or "").strip()
        if SAFE_PKG_RE.match(name) and name not in out:
            out.append(name)
    return out


def safe_version(text):
    text = (text or "").strip()
    if SAFE_VER_RE.match(text):
        return text
    return ""


def pin_specs(pkg_mgr, packages):
    """Build yum/dnf NVR or apt pkg=ver pins from a name→version map."""
    mgr = (pkg_mgr or "yum").strip().lower()
    specs = []
    for name, ver in (packages or {}).items():
        pkg = (name or "").strip()
        version = safe_version(ver)
        if not SAFE_PKG_RE.match(pkg) or not version:
            continue
        if mgr == "apt":
            spec = "{}={}".format(pkg, version)
        else:
            if version.startswith(pkg + "-"):
                spec = version
            else:
                spec = "{}-{}".format(pkg, version)
        if SAFE_VER_RE.match(spec.replace("=", "-")) or (mgr == "apt" and "=" in spec):
            if spec not in specs:
                specs.append(spec)
    return specs


def is_kernel_pkg(name):
    low = (name or "").lower()
    return low in ("kernel", "kernel-core", "kernel-modules") or low.startswith("linux-image")


def packages_for(rule):
    pkgs = rule.get("packages") or {}
    return {
        "rpm": safe_packages(pkgs.get("rpm") or pkgs.get("all") or ()),
        "deb": safe_packages(pkgs.get("deb") or pkgs.get("all") or ()),
    }


def is_fixable(rule):
    if rule.get("fixable") is False:
        return False
    if (rule.get("vuln_type") or "") not in FIXABLE_TYPES:
        return False
    pkgs = packages_for(rule)
    return bool(pkgs["rpm"] or pkgs["deb"] or rule.get("windows_fix"))


def _has_listen(component):
    text = ((component or {}).get("port") or "").strip().lower()
    return bool(text) and text not in ("null", "-", "none", "0")


def _is_running(component):
    text = str((component or {}).get("pid") or (component or {}).get("running") or "").strip()
    if text in ("1", "true", "True"):
        return True
    return bool(text) and text.lower() not in ("null", "0", "false", "none")


def is_sensitive_name(name):
    can = canonical_name(name)
    return any(key in can for key in _SENSITIVE_NAMES)


def likely_false_positive(rule, host_public, component, version_unknown):
    running = _is_running(component) if component else False
    listen = _has_listen(component) if component else False
    if version_unknown and (rule.get("version") or rule.get("ranges")):
        return True
    if rule.get("match") in ("os", "kernel"):
        return False
    exploit = rule.get("exploitability") or ""
    if exploit == "network-rce" and not listen and not host_public and not running:
        return True
    if not running and not listen and not host_public:
        return True
    return False


def priority_score(rule, host_public, listen, running, sensitive, false_positive):
    base = {"critical": 70, "high": 50, "medium": 30, "low": 15}.get(rule.get("severity") or "medium", 30)
    if rule.get("known_exploit"):
        base += 20
    if host_public:
        base += 15
    if listen:
        base += 10
    if sensitive:
        base += 10
    if (rule.get("exploitability") or "") == "network-rce":
        base += 5
    if not running and not listen:
        base -= 8
    if false_positive:
        base = min(base, 28) - 12
    if base < 0:
        return 0
    if base > 100:
        return 100
    return base


def priority_band(score):
    if score >= 80:
        return "紧急"
    if score >= 60:
        return "高"
    if score >= 40:
        return "中"
    return "低"


def impact_analysis(rule, host_public, listen, running, false_positive, same_host_names):
    title = rule.get("impact") or rule.get("title") or "漏洞"
    if false_positive:
        urgency = "核实后再派发"
        summary = (
            "当前更像误报或未落地的配置：组件未在跑、无监听，且地址不在公网。"
            "自动扫描常把未暴露服务标成漏洞。先核实，再交给业务或开发，避免消耗信任。"
        )
    elif host_public and listen and (rule.get("exploitability") or "") == "network-rce":
        urgency = "立即处理"
        summary = (
            "面向互联网的服务存在可远程利用的漏洞（{}），属于 immediate 危险，应立刻限制暴露或打补丁。"
        ).format(title)
    elif host_public:
        urgency = "尽快处理"
        summary = (
            "主机地址落在公网。即便当前没有明确监听字段，暴露窗口仍然大于内网资产，应优先于同类内部漏洞。"
        )
    elif listen:
        urgency = "计划窗口修复"
        summary = (
            "同一漏洞出现在仅内网可达、且可能已有多层防护的服务器上，破坏面取决于攻击者进内网之后能碰到什么。"
            "按变更窗口修复，同时检查同机敏感组件。"
        )
    else:
        urgency = "低优先级"
        summary = "组件已安装但未表现为对外服务。先确认是否仍被业务使用，再安排补丁。"
    sensitive = [n for n in same_host_names if is_sensitive_name(n)]
    radius = ""
    if sensitive:
        radius = "同机还跑着 {}，被利用后的横向/数据面更大。".format("、".join(sensitive[:8]))
    elif host_public and listen:
        radius = "该主机是攻击面入口。补丁或下线监听前，假定公网攻击者可触及此服务。"
    else:
        radius = "快照里看不到身份与子网边，破坏范围只能按「同机组件」估计，不能当成完整攻击路径。"
    return {
        "urgency": urgency,
        "summary": summary,
        "blast_radius": radius,
        "sensitive": sensitive,
    }


def advice_text(rule):
    pkgs = packages_for(rule)
    lines = [rule.get("advice") or "按厂商公告升级到不受影响版本。"]
    if pkgs["rpm"]:
        lines.append("RPM：yum update -y " + " ".join(pkgs["rpm"]) + "  或  dnf update -y " + " ".join(pkgs["rpm"]))
    if pkgs["deb"]:
        lines.append(
            "Debian/Ubuntu：apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "
            + " ".join(pkgs["deb"])
        )
    if rule.get("windows_fix"):
        lines.append("Windows：" + rule["windows_fix"])
    if not is_fixable(rule):
        lines.append("应用漏洞和应急漏洞不对齐云安全中心的一键修复：需要按建议登录目标或改依赖后重新采集验证。")
    else:
        lines.append("一键修复前会记录当前软件包版本，可在任务里回滚到修复前版本（不是云盘快照；内核回滚可能需要重启）。")
    return "\n".join(lines)


def resource_flags(host_kind, names):
    names = [canonical_name(n) for n in (names or [])]
    blob = " ".join(names)
    kind = host_kind or ""
    flags = {
        "vm": kind == "云服务器",
        "physical": kind == "硬件物理机",
        "container": kind == "Docker",
        "k8s": any(n in blob for n in _K8S_NAMES),
        "serverless": False,
        "database": any(n in blob for n in _DB_NAMES),
        "bucket": any(n in blob for n in _BUCKET_NAMES),
        "lb": any(n in blob for n in _LB_NAMES),
        "paas": False,
        "web": any(n in blob for n in _WEB_NAMES),
    }
    return flags


def scan_type_of(rule):
    return rule.get("scan") or "host"


# --- 规则库：用组件名+版本范围匹配，不是实时 CVE 订阅 ---

RULES = (
    {
        "id": "cve-2021-44228",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j 远程代码执行（Log4Shell）",
        "vuln_type": "emergency",
        "scan": "host",
        "severity": "critical",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("log4j", "log4j-core"),
        "ranges": (
            {"gte": "2.0.0", "lt": "2.17.0"},
            {"prefix": ("2.0-beta", "2.0-rc")},
        ),
        "fixable": False,
        "impact": "远程代码执行",
        "advice": "升级 log4j-core 到 2.17.1 及以上，或按 Apache 公告移除 JndiLookup。修复后重新采集验证 classpath。",
    },
    {
        "id": "cve-2022-3602",
        "cve": "CVE-2022-3602",
        "title": "OpenSSL 3.0 X.509 邮箱地址溢出",
        "vuln_type": "emergency",
        "scan": "host",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "linux",
        "names": ("openssl",),
        "version": {"gte": "3.0.0", "lt": "3.0.7"},
        "packages": {"rpm": ("openssl", "openssl-libs"), "deb": ("openssl", "libssl3")},
        "fixable": False,
        "impact": "可能的远程代码执行",
        "advice": "升级 OpenSSL 到 3.0.7 及以上。应急漏洞按云安全中心口径不提供一键修复，请在主机上更新后重新采集。",
    },
    {
        "id": "cve-2024-3094",
        "cve": "CVE-2024-3094",
        "title": "XZ Utils 供应链后门",
        "vuln_type": "emergency",
        "scan": "host",
        "severity": "critical",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "linux",
        "names": ("xz",),
        "ranges": ({"gte": "5.6.0", "lte": "5.6.1"},),
        "fixable": False,
        "impact": "SSH 认证可能被绕过",
        "advice": "降级或升级到不含后门的 xz（避免 5.6.0 / 5.6.1）。应急漏洞需登录主机处理。",
    },
    {
        "id": "cve-2014-0160",
        "cve": "CVE-2014-0160",
        "title": "OpenSSL Heartbleed / 1.0.x 停服线",
        "vuln_type": "linux",
        "scan": "host",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "linux",
        "names": ("openssl",),
        "version": {"prefix": ("0.", "1.0")},
        "packages": {"rpm": ("openssl", "openssl-libs"), "deb": ("openssl", "libssl1.0.0", "libssl1.1")},
        "impact": "内存泄露与历史高危缺陷",
        "advice": "OpenSSL 1.0 已停止维护。升级到发行版当前支持的 1.1.1 / 3.x 并重启依赖进程。",
    },
    {
        "id": "cve-2021-3156",
        "cve": "CVE-2021-3156",
        "title": "sudo Baron Samedit 堆溢出",
        "vuln_type": "linux",
        "scan": "host",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "local",
        "os": "linux",
        "names": ("sudo",),
        "version": {"lt": "1.9.5p2"},
        "packages": {"rpm": ("sudo",), "deb": ("sudo",)},
        "impact": "本地提权",
        "advice": "yum/dnf/apt 升级 sudo 到 1.9.5p2 及以上。",
    },
    {
        "id": "cve-2022-0847",
        "cve": "CVE-2022-0847",
        "title": "内核 Dirty Pipe 任意文件覆盖",
        "vuln_type": "linux",
        "scan": "host",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "local",
        "os": "linux",
        "match": "kernel",
        "version": {"gte": "5.8", "lt": "5.16.11"},
        "packages": {"rpm": ("kernel",), "deb": ("linux-image-generic",)},
        "impact": "本地提权",
        "advice": "升级内核并重启。内核补丁后需确认云安全/采集客户端仍兼容。",
    },
    {
        "id": "glibc-old",
        "cve": "",
        "title": "glibc 过旧（含历史 DNS/堆缺陷窗口）",
        "vuln_type": "linux",
        "scan": "host",
        "severity": "medium",
        "known_exploit": False,
        "exploitability": "local",
        "os": "linux",
        "names": ("glibc",),
        "version": {"lt": "2.28"},
        "packages": {"rpm": ("glibc",), "deb": ("libc6",)},
        "impact": "历史内存损坏与解析缺陷",
        "advice": "升级 glibc 到发行版当前支持版本。更新后建议重启或至少重启依赖进程。",
    },
    {
        "id": "openssh-old",
        "cve": "CVE-2016-0777",
        "title": "OpenSSH 过旧",
        "vuln_type": "linux",
        "scan": "host",
        "severity": "medium",
        "known_exploit": False,
        "exploitability": "network-rce",
        "os": "linux",
        "names": ("openssh", "sshd"),
        "version": {"lt": "8.0"},
        "packages": {"rpm": ("openssh", "openssh-server"), "deb": ("openssh-server", "openssh-client")},
        "impact": "远程认证与信息泄露类缺陷累积",
        "advice": "升级 OpenSSH 并检查 sshd_config。",
    },
    {
        "id": "cve-2023-48795",
        "cve": "CVE-2023-48795",
        "title": "OpenSSH Terrapin 前缀截断",
        "vuln_type": "linux",
        "scan": "host",
        "severity": "medium",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "linux",
        "names": ("openssh", "sshd"),
        "version": {"lt": "9.6"},
        "packages": {"rpm": ("openssh", "openssh-server"), "deb": ("openssh-server", "openssh-client")},
        "impact": "SSH 完整性可被削弱",
        "advice": "升级 OpenSSH 到 9.6 及以上，或按发行版公告更新。修复后重启 sshd。",
    },
    {
        "id": "openssl-111-eol",
        "cve": "",
        "title": "OpenSSL 1.1.1 已停止公共支持",
        "vuln_type": "linux",
        "scan": "baseline",
        "severity": "medium",
        "known_exploit": False,
        "exploitability": "info",
        "os": "linux",
        "names": ("openssl",),
        "version": {"prefix": ("1.1.0", "1.1.1")},
        "packages": {"rpm": ("openssl", "openssl-libs"), "deb": ("openssl", "libssl1.1")},
        "impact": "密码学库停服，后续 CVE 不再有上游补丁",
        "advice": "升级到 OpenSSL 3.x（发行版当前支持版本）并重启依赖进程。",
    },
    {
        "id": "python37-eol",
        "cve": "",
        "title": "Python 3.6 / 3.7 / 3.8 / 3.9 已停止维护",
        "vuln_type": "linux",
        "scan": "baseline",
        "severity": "medium",
        "known_exploit": False,
        "exploitability": "info",
        "os": "not-windows",
        "names": ("python", "python3"),
        "version": {"prefix": ("3.6", "3.7", "3.8", "3.9")},
        "fixable": False,
        "impact": "解释器停服",
        "advice": "迁移到 Python 3.10+。不要直接卸掉系统自带的 python3，除非已确认无依赖。",
    },
    {
        "id": "os-centos-eol",
        "cve": "",
        "title": "CentOS 6/7 已停止维护",
        "vuln_type": "linux",
        "scan": "baseline",
        "severity": "high",
        "known_exploit": False,
        "exploitability": "info",
        "os": "linux",
        "match": "os",
        "os_regex": r"centos[^\d]*[67](\D|$)",
        "fixable": False,
        "impact": "操作系统不再提供安全更新",
        "advice": "迁移到仍在维护的发行版（Rocky / Alma / 龙蜥 / 欧拉等），不能只打单个软件包。",
    },
    {
        "id": "os-win-eol",
        "cve": "",
        "title": "Windows XP/7/8/2008/2012 已停止支持",
        "vuln_type": "windows",
        "scan": "baseline",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "windows",
        "match": "os",
        "os_regex": r"windows\s*(xp|7|8(\.1)?|server\s*200[38]|server\s*2012)",
        "windows_fix": "按微软生命周期迁移到受支持的 Windows Server / 客户端版本。停服系统没有安全的一键补丁。",
        "fixable": False,
        "impact": "系统级远程利用面长期存在",
        "advice": "升级操作系统。云安全中心对停服 Windows 也不提供有效一键修复。",
    },
    {
        "id": "python2-eol",
        "cve": "",
        "title": "Python 2 已停止维护",
        "vuln_type": "linux",
        "scan": "baseline",
        "severity": "medium",
        "known_exploit": False,
        "exploitability": "info",
        "os": "not-windows",
        "names": ("python", "python2"),
        "version": {"prefix": ("2.",)},
        "packages": {"rpm": ("python",), "deb": ("python2.7",)},
        "fixable": False,
        "impact": "解释器不再收到安全修复",
        "advice": "迁移业务到 Python 3。不要把系统 python2 强行卸掉，除非已确认无依赖。",
    },
    {
        "id": "java-6-7",
        "cve": "",
        "title": "Java 6/7 已停止公共更新",
        "vuln_type": "app",
        "scan": "baseline",
        "severity": "medium",
        "known_exploit": False,
        "exploitability": "info",
        "os": "any",
        "names": ("java", "jdk", "jre"),
        "version": {"regex": r"(^|[\s.-])(1\.)?[67](\D|$)"},
        "fixable": False,
        "impact": "运行时停服",
        "advice": "升级到 JDK 8 / 11 / 17 等仍在维护的发行版，并回归测试。",
    },
    {
        "id": "cve-2022-22965",
        "cve": "CVE-2022-22965",
        "title": "Spring4Shell 远程代码执行",
        "vuln_type": "app",
        "scan": "web",
        "severity": "critical",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("spring-core", "spring-web", "spring-boot"),
        "version": {"gte": "5.3.0", "lt": "5.3.18"},
        "fixable": False,
        "impact": "远程代码执行",
        "advice": "升级 Spring Framework / Spring Boot 到官方修复版本。应用漏洞不提供一键修复。",
    },
    {
        "id": "fastjson-rce",
        "cve": "CVE-2022-25845",
        "title": "fastjson 反序列化",
        "vuln_type": "app",
        "scan": "host",
        "severity": "critical",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("fastjson",),
        "version": {"lt": "1.2.83"},
        "fixable": False,
        "impact": "远程代码执行",
        "advice": "升级 fastjson 到 1.2.83 及以上，或迁移到 fastjson2，并关闭 AutoType。",
    },
    {
        "id": "shiro-550",
        "cve": "CVE-2016-4437",
        "title": "Apache Shiro 默认密钥 / 反序列化",
        "vuln_type": "app",
        "scan": "web",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("shiro", "shiro-core"),
        "version": {"lt": "1.13.0"},
        "fixable": False,
        "impact": "认证绕过或远程代码执行",
        "advice": "升级 Shiro，轮换 rememberMe 密钥，避免硬编码默认 key。",
    },
    {
        "id": "xstream-rce",
        "cve": "CVE-2021-39144",
        "title": "XStream 反序列化",
        "vuln_type": "app",
        "scan": "host",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("xstream",),
        "version": {"lt": "1.4.18"},
        "fixable": False,
        "impact": "远程代码执行",
        "advice": "升级 XStream 并使用安全的解析白名单。",
    },
    {
        "id": "commons-collections",
        "cve": "CVE-2015-7501",
        "title": "Commons Collections 反序列化利用链",
        "vuln_type": "app",
        "scan": "host",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("commons-collections",),
        "version": {"lt": "3.2.2"},
        "fixable": False,
        "impact": "若应用存在不安全反序列化入口则可 RCE",
        "advice": "升级 commons-collections，并检查是否对不可信数据做了 Java 反序列化。未暴露入口时可能是误报，先核实。",
    },
    {
        "id": "struts2-rce",
        "cve": "CVE-2017-5638",
        "title": "Apache Struts2 远程代码执行族",
        "vuln_type": "app",
        "scan": "web",
        "severity": "critical",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("struts2-core", "struts2"),
        "version": {"lt": "2.5.30"},
        "fixable": False,
        "impact": "远程代码执行",
        "advice": "升级 Struts2 到官方仍维护的修复版本，或迁移框架。",
    },
    {
        "id": "thinkphp-rce",
        "cve": "",
        "title": "ThinkPHP 历史 RCE 窗口",
        "vuln_type": "webcms",
        "scan": "web",
        "severity": "critical",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("thinkphp",),
        "version": {"lt": "6.0.14"},
        "fixable": False,
        "impact": "Web 远程代码执行",
        "advice": "升级 ThinkPHP 并关闭调试。Web-CMS 一键修复需要可替换的安装包；当前快照只能给出建议。",
    },
    {
        "id": "wordpress-old",
        "cve": "",
        "title": "WordPress 核心过旧",
        "vuln_type": "webcms",
        "scan": "web",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("wordpress",),
        "version": {"lt": "6.4"},
        "fixable": False,
        "impact": "核心与插件漏洞累积",
        "advice": "升级 WordPress 核心与插件。无官方包管理时需在站点目录操作，不走 yum 一键修复。",
    },
    {
        "id": "discuz-old",
        "cve": "",
        "title": "Discuz! 过旧",
        "vuln_type": "webcms",
        "scan": "web",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("discuz",),
        "fixable": False,
        "impact": "Web 远程利用",
        "advice": "升级到官方仍维护版本，检查插件与模板。",
    },
    {
        "id": "tomcat-7",
        "cve": "",
        "title": "Apache Tomcat 7 / 8.0 停服线",
        "vuln_type": "webcms",
        "scan": "web",
        "severity": "high",
        "known_exploit": False,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("tomcat",),
        "ranges": ({"prefix": ("7.", "8.0")},),
        "packages": {"rpm": ("tomcat", "tomcat8"), "deb": ("tomcat9", "tomcat10")},
        "impact": "Web 容器停服",
        "advice": "升级到 Tomcat 9/10 并回归应用。包名因发行版而异，修复前请确认仓库中的目标版本。",
    },
    {
        "id": "mysql-eol",
        "cve": "",
        "title": "MySQL / MariaDB 5.5–5.6 停服",
        "vuln_type": "linux",
        "scan": "database",
        "severity": "high",
        "known_exploit": False,
        "exploitability": "network-rce",
        "os": "linux",
        "names": ("mysql", "mariadb"),
        "ranges": ({"prefix": ("5.0", "5.1", "5.5", "5.6")},),
        "packages": {"rpm": ("mysql", "mysql-server", "mariadb", "mariadb-server"), "deb": ("mysql-server", "mariadb-server")},
        "impact": "数据库引擎停服",
        "advice": "规划升级到 MySQL 8 / MariaDB 10.6+，先备份。一键更新可能跨大版本，生产请走变更窗口。",
    },
    {
        "id": "redis-old",
        "cve": "CVE-2022-0543",
        "title": "Redis 过旧（含 Lua 沙箱逃逸窗口）",
        "vuln_type": "linux",
        "scan": "database",
        "severity": "high",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "linux",
        "names": ("redis",),
        "version": {"lt": "6.2.7"},
        "packages": {"rpm": ("redis",), "deb": ("redis-server", "redis")},
        "impact": "未授权或沙箱逃逸时可远程执行",
        "advice": "升级 Redis，绑定内网、启用 ACL 密码，禁止对公网暴露 6379。",
    },
    {
        "id": "postgres-eol",
        "cve": "",
        "title": "PostgreSQL 9.x / 10 停服",
        "vuln_type": "linux",
        "scan": "database",
        "severity": "medium",
        "known_exploit": False,
        "exploitability": "info",
        "os": "linux",
        "names": ("postgres",),
        "ranges": ({"prefix": ("9.", "10.")},),
        "packages": {"rpm": ("postgresql", "postgresql-server"), "deb": ("postgresql",)},
        "impact": "数据库停服线",
        "advice": "按大版本升级手册迁移到 PostgreSQL 14+。",
    },
    {
        "id": "mongodb-3",
        "cve": "",
        "title": "MongoDB 3.x 停服",
        "vuln_type": "linux",
        "scan": "database",
        "severity": "medium",
        "known_exploit": False,
        "exploitability": "info",
        "os": "linux",
        "names": ("mongodb",),
        "version": {"prefix": ("3.",)},
        "packages": {"rpm": ("mongodb-org",), "deb": ("mongodb-org",)},
        "impact": "数据库停服线",
        "advice": "升级 MongoDB 并确认认证与绑定地址。",
    },
    {
        "id": "weblogic-old",
        "cve": "CVE-2017-10271",
        "title": "WebLogic 历史反序列化 / T3 利用面",
        "vuln_type": "webcms",
        "scan": "web",
        "severity": "critical",
        "known_exploit": True,
        "exploitability": "network-rce",
        "os": "any",
        "names": ("weblogic",),
        "fixable": False,
        "impact": "中间件远程代码执行",
        "advice": "安装 Oracle 补丁、关闭 T3/IIOP 或限制来源。Web-CMS/中间件无 yum 包时不能一键修复。",
    },
)

RULE_BY_ID = {r["id"]: r for r in RULES}


def iter_matches(host, components):
    """Yield dicts: rule, component (or None for os/kernel)."""
    comps = list(components or [])
    for rule in RULES:
        kind = rule.get("match") or "component"
        if kind in ("os", "kernel"):
            if match_rule(rule, host, None):
                yield {"rule": rule, "component": None}
            continue
        seen = set()
        for comp in comps:
            if not match_rule(rule, host, comp):
                continue
            key = (canonical_name(comp.get("name")), (comp.get("version") or ""))
            if key in seen:
                continue
            seen.add(key)
            yield {"rule": rule, "component": comp}


def type_label(code):
    for key, label in VULN_TYPES:
        if key == code:
            return label
    return code or ""


def scan_label(code):
    for key, label in SCAN_TYPES:
        if key == code:
            return label
    return code or ""
