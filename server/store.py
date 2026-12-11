# -*- coding: utf-8 -*-
"""SQLite 资产台账。按 UUID / IP+主机名 归并主机，每次上报覆盖该主机组件快照。"""

from __future__ import print_function

import csv
import io
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timedelta

import vulns

OUTPUT_FIELDS = [
    "本机IP", "操作系统", "组件类型", "组件名称", "组件版本", "安装路径", "端口号", "PID",
    "主机名", "UUID", "系统架构", "内核版本", "CPU型号", "内存容量",
    "IPv4地址", "IPv6地址", "MAC地址", "子网掩码", "默认网关", "DNS服务器",
    "发布商", "安装时间", "配置路径", "运行时路径", "主机类型",
]

RISK_CATEGORIES = ("高危系统组件", "应用组件")
RISK_NAMES = (
    "openssl", "glibc", "log4j", "log4j-core", "fastjson", "shiro-core",
    "xstream", "commons-collections", "struts2-core",
)

_OS_FAMILY_RE = (
    (re.compile(r"windows|microsoft", re.I), "Windows"),
    (re.compile(r"darwin|mac\s*os", re.I), "macOS"),
    (re.compile(r"kylin|麒麟", re.I), "Kylin"),
    (re.compile(r"uos|统信", re.I), "UOS"),
    (re.compile(r"openeuler|欧拉", re.I), "openEuler"),
    (re.compile(r"centos", re.I), "CentOS"),
    (re.compile(r"red hat|rhel|rocky|alma", re.I), "RHEL"),
    (re.compile(r"ubuntu", re.I), "Ubuntu"),
    (re.compile(r"debian", re.I), "Debian"),
    (re.compile(r"linux", re.I), "Linux"),
)


def _like_filter(where, args, q, field, columns):
    q = (q or "").strip()
    if not q:
        return
    cols = columns.get(field) if field and field != "all" else None
    if not cols:
        cols = columns.get("all") or []
    if not cols:
        return
    like = "%{}%".format(q)
    where.append("(" + " OR ".join(col + " LIKE ?" for col in cols) + ")")
    args.extend([like] * len(cols))


HOST_SEARCH = {
    "all": [
        "ip", "hostname", "os_name", "os_family", "uuid", "arch", "ipv4", "host_kind",
        "display_name", "owner", "remark", "tags", "env",
    ],
    "ip": ["ip", "ipv4"],
    "hostname": ["hostname", "display_name"],
    "os": ["os_name", "os_family"],
    "uuid": ["uuid"],
    "arch": ["arch"],
    "kind": ["host_kind"],
    "owner": ["owner"],
    "tag": ["tags"],
    "app": ["display_name"],
}

SOFTWARE_SEARCH = {
    "all": ["c.name", "c.version", "c.publisher", "c.category"],
    "name": ["c.name"],
    "version": ["c.version"],
    "category": ["c.category"],
    "publisher": ["c.publisher"],
}

FINDING_SEARCH = {
    "all": ["c.name", "c.version", "c.category", "h.ip", "h.hostname"],
    "name": ["c.name"],
    "version": ["c.version"],
    "category": ["c.category"],
    "ip": ["h.ip"],
    "hostname": ["h.hostname"],
}

VULN_SEARCH = {
    "all": ["v.cve", "v.title", "v.name", "v.version", "h.ip", "h.hostname"],
    "cve": ["v.cve", "v.title"],
    "name": ["v.name"],
    "version": ["v.version"],
    "ip": ["h.ip"],
    "hostname": ["h.hostname"],
}

VULN_STATUS_OPEN = ("unfixed", "fixing", "failed")

DEFAULT_NOTIFY_SETTINGS = {
    "poll_minutes": 15,
    "heat_threshold": 58,
    "max_hot": 5,
    "x": {"bearer": ""},
    "sms": {"enabled": False, "url": "", "phones": "", "method": "POST"},
    "dingtalk": {"enabled": False, "webhook": "", "secret": ""},
    "wecom": {"enabled": False, "webhook": ""},
    "feishu": {"enabled": False, "webhook": ""},
    "email": {
        "enabled": False, "smtp_host": "", "smtp_port": 465,
        "user": "", "password": "", "from": "", "to": "",
    },
}

SECRET_SETTING_KEYS = (
    ("x", "bearer"),
    ("sms", "url"),
    ("dingtalk", "webhook"),
    ("dingtalk", "secret"),
    ("wecom", "webhook"),
    ("feishu", "webhook"),
    ("email", "password"),
)


def now_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def normalize_tags(text):
    seen = []
    for part in re.split(r"[,，;；\s]+", text or ""):
        name = part.strip()
        if not name or name in seen:
            continue
        seen.append(name)
    return seen


def tags_text(value):
    if isinstance(value, (list, tuple)):
        return ",".join(normalize_tags(",".join(str(x) for x in value)))
    return ",".join(normalize_tags(value))


def _int_id(value, default=0):
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def os_family(os_name):
    text = os_name or ""
    for pattern, name in _OS_FAMILY_RE:
        if pattern.search(text):
            return name
    return "其他" if text else "未知"


def is_running(pid):
    text = (pid or "").strip()
    return bool(text) and text.lower() != "null"


def is_risk(category, name):
    cat = category or ""
    low = (name or "").lower()
    if cat in RISK_CATEGORIES:
        return True
    return any(key in low for key in RISK_NAMES)


_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

WORKLOAD_RULES = (
    ("aiml", ("tensorflow", "pytorch", "cuda", "ollama", "llm", "sklearn", "jupyter", "onnx")),
    ("storage", ("存储", "数据库", "database", "redis", "mongo", "mysql", "postgres", "sqlite", "es ", "elasticsearch")),
    ("api", ("api", "web", "中间件", "tomcat", "apache", "nginx", "gateway", "kong")),
    ("network", ("网络", "haproxy", "iptables", "ssh", "vpn", "firewall", "dns")),
    ("compute", ("主机", "虚拟", "容器", "docker", "kubernetes", "kube", "qemu", "kvm")),
)


def first_ipv4(text):
    match = _IPV4_RE.search(text or "")
    if not match:
        return ""
    return match.group(1)


def ip_scope(text):
    ip = first_ipv4(text)
    if not ip:
        return "unknown"
    parts = [int(x) for x in ip.split(".")]
    a, b = parts[0], parts[1]
    if a == 10 or a == 127 or a == 0:
        return "private"
    if a == 172 and 16 <= b <= 31:
        return "private"
    if a == 192 and b == 168:
        return "private"
    if a == 169 and b == 254:
        return "private"
    if a == 100 and 64 <= b <= 127:
        return "private"
    if a >= 224:
        return "other"
    return "public"


def has_listen_port(port):
    text = (port or "").strip().lower()
    return bool(text) and text not in ("null", "-", "none", "0")


# 高危端口：公网出现即互联网暴露；内网出现即内部攻击面（横向移动/撞库）
HIGH_RISK_PORTS = {
    21: "FTP 明文传输",
    23: "Telnet",
    22: "SSH 远程管理",
    135: "Windows RPC",
    137: "NetBIOS",
    139: "NetBIOS 会话",
    389: "LDAP",
    445: "SMB 文件共享",
    512: "rexec",
    513: "rlogin",
    514: "rsh",
    873: "rsync",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    2181: "ZooKeeper",
    2375: "Docker 未加密 API",
    2376: "Docker API",
    2379: "etcd",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5601: "Kibana",
    5672: "RabbitMQ",
    5900: "VNC",
    5985: "WinRM",
    6379: "Redis",
    7001: "WebLogic",
    8080: "常见管理/代理口",
    8443: "常见 HTTPS 管理口",
    8834: "Nessus",
    9090: "常见控制台",
    9200: "Elasticsearch",
    9300: "ES 传输",
    10250: "kubelet",
    11211: "Memcached",
    27017: "MongoDB",
    50070: "Hadoop NameNode",
}

# 内网几乎人人都开的管理口，只在公网计入暴露
INTERNET_ONLY_PORTS = frozenset({8080, 8443, 9090, 8834, 5601})
CRITICAL_EXPOSURE_PORTS = frozenset({
    23, 135, 139, 445, 1433, 1521, 2049, 2375, 2379, 3306, 3389, 5432,
    5900, 6379, 9200, 11211, 27017, 10250,
})
HIGH_VULN_SEVERITIES = frozenset({"critical", "high"})
OPEN_VULN_STATUSES = frozenset({"unfixed", "fixing", "failed"})


def parse_listen_ports(text):
    text = (text or "").strip()
    if not text or text.lower() in ("null", "-", "none"):
        return []
    found = []
    for match in re.finditer(r":(\d{1,5})\b", text):
        port = int(match.group(1))
        if 1 <= port <= 65535:
            found.append(port)
    for part in re.split(r"[,;/|\s]+", text):
        token = part.strip().lower().replace("/tcp", "").replace("/udp", "")
        if token.isdigit():
            port = int(token)
            if 1 <= port <= 65535:
                found.append(port)
    seen = []
    for port in found:
        if port not in seen:
            seen.append(port)
    return seen


def port_severity(port):
    return "critical" if port in CRITICAL_EXPOSURE_PORTS else "high"


def high_risk_ports_of(text, scope=""):
    hits = []
    for port in parse_listen_ports(text):
        if port not in HIGH_RISK_PORTS:
            continue
        if port in INTERNET_ONLY_PORTS and scope != "internet":
            continue
        hits.append({
            "port": port,
            "reason": HIGH_RISK_PORTS[port],
            "severity": port_severity(port),
        })
    return hits


def exposure_scope(host):
    scope = ip_scope("{} {}".format((host or {}).get("ip") or "", (host or {}).get("ipv4") or ""))
    if scope == "public":
        return "internet"
    if scope == "private":
        return "internal"
    return "unknown"


def summarize_exposures(items):
    def empty():
        return {"hosts": set(), "ports": 0, "vulns": 0, "critical": 0, "high": 0}

    buckets = {
        "internet": empty(),
        "internal": empty(),
        "unknown": empty(),
        "all": empty(),
    }
    for item in items:
        target = buckets.get(item.get("scope")) or buckets["unknown"]
        for bucket in (target, buckets["all"]):
            bucket["hosts"].add(item.get("host_id"))
            if item.get("kind") == "port":
                bucket["ports"] += 1
            else:
                bucket["vulns"] += 1
            if item.get("severity") == "critical":
                bucket["critical"] += 1
            elif item.get("severity") == "high":
                bucket["high"] += 1
    out = {}
    for key, bucket in buckets.items():
        out[key] = {
            "hosts": len(bucket["hosts"]),
            "ports": bucket["ports"],
            "vulns": bucket["vulns"],
            "items": bucket["ports"] + bucket["vulns"],
            "critical": bucket["critical"],
            "high": bucket["high"],
        }
    return out


def workload_bucket(category, name):
    text = "{} {}".format(category or "", name or "").lower()
    for bucket, keys in WORKLOAD_RULES:
        if any(key in text for key in keys):
            return bucket
    return "other"


SERVICE_TYPE_ORDER = (
    "Web应用服务",
    "AI服务",
    "数据库服务",
    "缓存与消息",
    "网关与代理",
    "存储服务",
    "容器与云原生",
    "运行环境",
    "可观测性",
    "开发与运维",
    "安全与系统服务",
    "基础组件",
    "其他",
)

_CATEGORY_SERVICE = {
    "Web及应用中间件": "Web应用服务",
    "数据库及数据生态": "数据库服务",
    "缓存、消息队列与分布式协调": "缓存与消息",
    "网关、代理与调度服务": "网关与代理",
    "分布式存储": "存储服务",
    "云原生与容器全栈组件": "容器与云原生",
    "编程语言运行环境": "运行环境",
    "日志、监控、告警与链路追踪": "可观测性",
    "版本控制工具": "开发与运维",
    "开发工具": "开发与运维",
    "持续集成与配置中心": "开发与运维",
    "系统基础与安全服务": "安全与系统服务",
    "主机安全与防护": "安全与系统服务",
    "远程访问": "安全与系统服务",
    "高危系统组件": "基础组件",
    "应用组件": "其他",
    "运行进程": "其他",
}

_NAME_SERVICE_RULES = (
    ("AI服务", (
        "ollama", "tensorflow", "pytorch", "cuda", "vllm", "triton", "jupyter",
        "onnx", "sklearn", "llama", "milvus", "chroma", "claude", "codex",
        "openai", "paddle", "tensorrt", "huggingface", "lmstudio", "comfyui",
        "stable-diffusion", "whisper", "langchain",
    )),
    ("Web应用服务", (
        "nginx", "httpd", "apache", "tomcat", "iis", "weblogic", "wildfly",
        "jetty", "php-fpm", "gunicorn", "uwsgi", "caddy", "openresty",
        "lighttpd", "tengine", "jboss", "websphere", "resin", "tongweb",
        "tonghttp", "wordpress", "discuz", "spring-boot", "glassfish",
        "litespeed", "apusic", "inforsuite", "primeton", "baolande",
    )),
    ("数据库服务", (
        "mysql", "mysqld", "postgres", "mongodb", "mariadb", "oracle",
        "sqlserver", "tidb", "clickhouse", "cassandra", "hive", "hbase",
    )),
    ("容器与云原生", (
        "docker", "containerd", "kubelet", "kube-apiserver", "kube-proxy",
        "kube-scheduler", "kube-controller", "cri-o", "podman",
    )),
)


def service_type(category, name):
    cat = category or ""
    if cat in ("主机", "host") or (name or "").lower() == "host":
        return ""
    low = (name or "").lower()
    for stype, keys in _NAME_SERVICE_RULES:
        if any(key in low for key in keys):
            return stype
    return _CATEGORY_SERVICE.get(cat) or "其他"


# 对齐云安全中心「资产指纹」中与运行中应用相关的分类：
# 中间件 / 数据库 / Web服务 / AI组件，以及中间件细类（系统服务、软件库、容器组件、Web容器、Web框架、Jar包）。
RUNTIME_KIND_ORDER = (
    "中间件",
    "语言环境",
    "数据库",
    "Web服务",
    "AI组件",
    "容器组件",
    "系统服务",
    "软件库",
    "Web容器",
    "Web框架",
    "Jar包",
    "其他进程",
)

_LANG_RUNTIME_NAMES = {
    "python", "python2", "python3", "java", "jdk", "jre", "php",
    "node", "nodejs", "go", "golang", "dotnet", "dotnet-framework",
    "ruby", "perl",
}

_NAME_RUNTIME_KIND = (
    ("AI组件", (
        "ollama", "tensorflow", "pytorch", "cuda", "vllm", "triton", "jupyter",
        "onnx", "sklearn", "llama", "milvus", "chroma", "claude", "codex",
        "openai", "paddle", "tensorrt", "huggingface", "lmstudio", "comfyui",
        "stable-diffusion", "whisper", "langchain",
    )),
    ("Jar包", (
        "fastjson", "log4j", "logback", "jackson-databind", "shiro", "xstream",
        "commons-collections", "hutool", "dubbo", "snakeyaml", "struts2", "netty",
        "spring-core", "spring-web",
    )),
    ("Web容器", (
        "tomcat", "weblogic", "jboss", "wildfly", "jetty", "iis", "tongweb",
        "websphere", "glassfish", "resin", "apusic", "inforsuite", "primeton",
        "baolande",
    )),
    ("Web框架", (
        "spring-boot", "wordpress", "discuz", "django", "flask", "express",
        "laravel", "thinkphp",
    )),
    ("Web服务", (
        "nginx", "httpd", "apache", "openresty", "tengine", "lighttpd", "caddy",
        "php-fpm", "gunicorn", "uwsgi", "litespeed", "tonghttp", "varnish",
        "kibana", "solr",
    )),
    ("数据库", (
        "mysql", "mysqld", "postgres", "mongodb", "mariadb", "oracle",
        "sqlserver", "tidb", "clickhouse", "cassandra", "hive", "hbase",
        "dm8", "kingbase", "gbase", "oceanbase", "polardb",
    )),
    ("容器组件", (
        "docker", "containerd", "kubelet", "kube-apiserver", "kube-proxy",
        "kube-scheduler", "kube-controller", "cri-o", "podman", "isulad",
    )),
    ("软件库", (
        "openssl", "glibc", "gmssl", "libssl",
    )),
    ("系统服务", (
        "sshd", "systemd", "cron", "rsyslog", "firewalld", "iptables", "auditd",
        "named", "dnsmasq", "ntpd", "chronyd",
    )),
    ("中间件", (
        "redis", "kafka", "rabbitmq", "rocketmq", "activemq", "pulsar",
        "zookeeper", "etcd", "nacos", "consul", "elasticsearch", "memcached",
        "haproxy", "keepalived", "nginx",
    )),
)

_CATEGORY_RUNTIME_KIND = {
    "数据库及数据生态": "数据库",
    "分布式存储": "数据库",
    "Web及应用中间件": "Web服务",
    "缓存、消息队列与分布式协调": "中间件",
    "网关、代理与调度服务": "中间件",
    "云原生与容器全栈组件": "容器组件",
    "编程语言运行环境": "语言环境",
    "日志、监控、告警与链路追踪": "中间件",
    "系统基础与安全服务": "系统服务",
    "主机安全与防护": "系统服务",
    "远程访问": "系统服务",
    "高危系统组件": "软件库",
    "应用组件": "Jar包",
    "运行进程": "其他进程",
    "runtime_process": "其他进程",
    "版本控制工具": "其他进程",
    "开发工具": "其他进程",
    "持续集成与配置中心": "中间件",
}


def runtime_kind(category, name):
    cat = category or ""
    if cat in ("主机", "host") or (name or "").lower() == "host":
        return ""
    low = (name or "").lower()
    if low in _LANG_RUNTIME_NAMES:
        return "语言环境"
    for kind, keys in _NAME_RUNTIME_KIND:
        if any(key in low for key in keys):
            return kind
    return _CATEGORY_RUNTIME_KIND.get(cat) or "其他进程"


PUBLISHER_BY_NAME = {
    "python": "Python Software Foundation",
    "python2": "Python Software Foundation",
    "python3": "Python Software Foundation",
    "java": "OpenJDK",
    "jdk": "OpenJDK",
    "jre": "OpenJDK",
    "php": "The PHP Group",
    "node": "OpenJS Foundation",
    "nodejs": "OpenJS Foundation",
    "go": "Google",
    "golang": "Google",
    "dotnet": "Microsoft",
    "dotnet-framework": "Microsoft",
    "ruby": "Ruby",
    "perl": "The Perl Foundation",
    "gunicorn": "gunicorn",
    "uwsgi": "unbit",
}


def fill_publisher(name, publisher="", install_path="", runtime_path=""):
    text = (publisher or "").strip()
    if text:
        return text
    path = "{} {}".format(install_path or "", runtime_path or "").replace("\\", "/").lower()
    if "/cellar/" in path or "/opt/homebrew/" in path:
        return "Homebrew"
    if "anaconda" in path or "miniconda" in path:
        return "Anaconda"
    if "corretto" in path:
        return "Amazon"
    if "dragonwell" in path:
        return "Alibaba"
    if "temurin" in path or "adoptium" in path:
        return "Eclipse Adoptium"
    if "zulu" in path:
        return "Azul"
    if "graalvm" in path:
        return "Oracle"
    return PUBLISHER_BY_NAME.get((name or "").lower(), "")


def _match_software(row, q, field):
    ql = (q or "").strip().lower()
    if not ql:
        return True
    buckets = {
        "name": [row.get("name")],
        "version": [row.get("version")],
        "publisher": [row.get("publisher")],
        "category": [row.get("category"), row.get("service_type"), row.get("runtime_kind")],
    }
    cols = buckets.get(field) if field and field != "all" else None
    if not cols:
        cols = [
            row.get("name"), row.get("version"), row.get("publisher"),
            row.get("category"), row.get("service_type"), row.get("runtime_kind"),
        ]
    return any(ql in str(col or "").lower() for col in cols)


def is_eol(os_name, name, version):
    osn = (os_name or "").lower()
    n = (name or "").lower()
    v = (version or "").lower().lstrip("v")
    if re.search(r"centos[^\d]*[67](\D|$)|windows\s*(xp|7|8(\.1)?|server\s*200[38]|server\s*2012)", osn):
        return True
    if n in ("python", "python2", "python3") and re.match(r"2\.", v):
        return True
    if n == "openssl" and re.match(r"(0\.|1\.0)", v):
        return True
    if n == "glibc" and re.match(r"2\.([0-9]|1[0-7])(\D|$)", v):
        return True
    if n in ("node", "nodejs"):
        major = re.match(r"(\d+)", v)
        if major and int(major.group(1)) < 20:
            return True
    if "java" in n and re.search(r"(^|[\s.-])(1\.)?[67](\D|$)", v):
        return True
    return False


HOST_KIND_ORDER = ("硬件物理机", "云服务器", "Docker")
_HOST_KIND_ALIAS = {
    "物理机": "硬件物理机", "baremetal": "硬件物理机", "physical": "硬件物理机",
    "ecs": "云服务器", "cloud": "云服务器", "kvm": "云服务器", "vm": "云服务器",
    "container": "Docker", "docker": "Docker",
}


def normalize_host_kind(value):
    text = (value or "").strip()
    if text in HOST_KIND_ORDER:
        return text
    return _HOST_KIND_ALIAS.get(text.lower()) or ""


def infer_host_kind(host, names=None):
    known = normalize_host_kind(host.get("host_kind") or host.get("主机类型"))
    if known:
        return known
    names = [str(n or "").lower() for n in (names or [])]
    blob = " ".join([
        host.get("os_name") or "", host.get("hostname") or "",
        host.get("cpu") or "", host.get("kernel") or "",
        host.get("uuid") or "",
    ]).lower()
    if re.search(r"docker|linuxkit|containeros", blob) or re.search(
        r"(^|[^a-z])([0-9a-f]{12}|docker-desktop)([^a-z]|$)", host.get("hostname") or "", re.I
    ):
        return "Docker"
    if any(n in ("aliyundun", "hostguard", "yunjing", "amazon-ssm-agent", "waagent", "qemu-ga", "vmtoolsd") for n in names):
        return "云服务器"
    if re.search(
        r"alibaba cloud|alinux|amazon linux|amzn|tencentos|tlinux|windows azure|"
        r"google compute|coreos|bottlerocket|qemu|kvm|virtual cpu|hypervisor|"
        r"vmware|xen|hyper-v",
        blob,
    ):
        return "云服务器"
    if re.match(r"^(iz[a-z0-9]|ecs-|i-[0-9a-f]{6}|ip-\d+-\d+|ec2amaz)", host.get("hostname") or "", re.I):
        return "云服务器"
    return "硬件物理机"


def _parse_ts(text):
    try:
        return datetime.strptime(text or "", "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def _hours_between(start, end):
    a, b = _parse_ts(start), _parse_ts(end)
    if not a or not b:
        return None
    return max(0.0, (b - a).total_seconds() / 3600.0)


def _avg(values):
    nums = [x for x in values if x is not None]
    if not nums:
        return None
    return sum(nums) / float(len(nums))


def _s(row, key):
    val = row.get(key)
    if val is None:
        return ""
    return str(val).strip()


def finding_severity(name, category):
    n = (name or "").lower()
    c = category or ""
    if re.search(r"log4j|fastjson|struts|shiro", n) or "SCA" in c:
        return "critical"
    if re.search(r"openssl|glibc|sudo|gnutls|nss", n) or "高危" in c:
        return "high"
    return "medium"


def normalize_architecture(value):
    raw = str(value or '').strip().lower()
    aliases = {
        'amd64': 'x86_64', 'x86_64': 'x86_64', 'x86-64': 'x86_64', 'x64': 'x86_64',
        'intel 64': 'x86_64', 'intel64': 'x86_64',
        'aarch64': 'ARM64', 'arm64': 'ARM64', 'arm64e': 'ARM64', 'arm64v8': 'ARM64',
        'i386': 'x86', 'i486': 'x86', 'i586': 'x86', 'i686': 'x86', '386': 'x86', 'x86': 'x86',
        'arm': 'arm', 'arm32': 'arm', 'armv7l': 'armv7', 'armv6l': 'armv6',
        'ppc64le': 'ppc64le', 'ppc64': 'ppc64', 's390x': 's390x',
        'riscv64': 'RISC-V', 'risc-v': 'RISC-V',
        'loong64': 'LoongArch', 'loongarch': 'LoongArch', 'loongarch64': 'LoongArch',
    }
    if not raw or raw in ('64-bit', '32-bit', '64 bit', '32 bit'):
        return '未知'
    return aliases.get(raw, raw)


class AssetStore(object):
    def __init__(self, db_path):
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent)
        self._lock = threading.Lock()
        self._init()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init(self):
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS hosts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        uuid TEXT NOT NULL DEFAULT '',
                        ip TEXT NOT NULL DEFAULT '',
                        hostname TEXT NOT NULL DEFAULT '',
                        os_name TEXT NOT NULL DEFAULT '',
                        os_family TEXT NOT NULL DEFAULT '',
                        arch TEXT NOT NULL DEFAULT '',
                        kernel TEXT NOT NULL DEFAULT '',
                        cpu TEXT NOT NULL DEFAULT '',
                        memory TEXT NOT NULL DEFAULT '',
                        ipv4 TEXT NOT NULL DEFAULT '',
                        ipv6 TEXT NOT NULL DEFAULT '',
                        mac TEXT NOT NULL DEFAULT '',
                        netmask TEXT NOT NULL DEFAULT '',
                        gateway TEXT NOT NULL DEFAULT '',
                        dns TEXT NOT NULL DEFAULT '',
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        component_count INTEGER NOT NULL DEFAULT 0,
                        running_count INTEGER NOT NULL DEFAULT 0,
                        risk_count INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE IF NOT EXISTS components (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        host_id INTEGER NOT NULL,
                        category TEXT NOT NULL DEFAULT '',
                        name TEXT NOT NULL DEFAULT '',
                        version TEXT NOT NULL DEFAULT '',
                        install_path TEXT NOT NULL DEFAULT '',
                        port TEXT NOT NULL DEFAULT '',
                        pid TEXT NOT NULL DEFAULT '',
                        publisher TEXT NOT NULL DEFAULT '',
                        install_time TEXT NOT NULL DEFAULT '',
                        config_path TEXT NOT NULL DEFAULT '',
                        runtime_path TEXT NOT NULL DEFAULT '',
                        running INTEGER NOT NULL DEFAULT 0,
                        risk INTEGER NOT NULL DEFAULT 0,
                        FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
                    );
                    CREATE TABLE IF NOT EXISTS ingests (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        source TEXT NOT NULL DEFAULT '',
                        host_count INTEGER NOT NULL DEFAULT 0,
                        row_count INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS connectors (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL DEFAULT '',
                        kind TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'disconnected',
                        enabled INTEGER NOT NULL DEFAULT 1,
                        config_json TEXT NOT NULL DEFAULT '{}',
                        secret_json TEXT NOT NULL DEFAULT '{}',
                        token_hash TEXT NOT NULL DEFAULT '',
                        last_error TEXT NOT NULL DEFAULT '',
                        last_run_at TEXT NOT NULL DEFAULT '',
                        last_ok_at TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_conn_kind ON connectors(kind);
                    CREATE INDEX IF NOT EXISTS idx_conn_token ON connectors(token_hash);
                    CREATE TABLE IF NOT EXISTS finding_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        host_id INTEGER NOT NULL,
                        name TEXT NOT NULL DEFAULT '',
                        version TEXT NOT NULL DEFAULT '',
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        resolved_at TEXT NOT NULL DEFAULT '',
                        reopen_count INTEGER NOT NULL DEFAULT 0,
                        FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
                    );
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_host_name_ver
                        ON finding_events(host_id, name, version);
                    CREATE TABLE IF NOT EXISTS vuln_hits (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        host_id INTEGER NOT NULL,
                        rule_id TEXT NOT NULL,
                        cve TEXT NOT NULL DEFAULT '',
                        title TEXT NOT NULL DEFAULT '',
                        vuln_type TEXT NOT NULL DEFAULT '',
                        scan_type TEXT NOT NULL DEFAULT '',
                        severity TEXT NOT NULL DEFAULT '',
                        name TEXT NOT NULL DEFAULT '',
                        version TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'unfixed',
                        score INTEGER NOT NULL DEFAULT 0,
                        band TEXT NOT NULL DEFAULT '',
                        false_positive INTEGER NOT NULL DEFAULT 0,
                        public INTEGER NOT NULL DEFAULT 0,
                        listen INTEGER NOT NULL DEFAULT 0,
                        running INTEGER NOT NULL DEFAULT 0,
                        sensitive INTEGER NOT NULL DEFAULT 0,
                        known_exploit INTEGER NOT NULL DEFAULT 0,
                        fixable INTEGER NOT NULL DEFAULT 0,
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        resolved_at TEXT NOT NULL DEFAULT '',
                        last_error TEXT NOT NULL DEFAULT '',
                        FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
                    );
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_host_rule_name_ver
                        ON vuln_hits(host_id, rule_id, name, version);
                    CREATE INDEX IF NOT EXISTS idx_vuln_type ON vuln_hits(vuln_type, status);
                    CREATE TABLE IF NOT EXISTS vuln_jobs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at TEXT NOT NULL,
                        finished_at TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'running',
                        kind TEXT NOT NULL DEFAULT 'fix',
                        rule_ids TEXT NOT NULL DEFAULT '',
                        hit_ids TEXT NOT NULL DEFAULT '',
                        host_count INTEGER NOT NULL DEFAULT 0,
                        patched INTEGER NOT NULL DEFAULT 0,
                        skipped INTEGER NOT NULL DEFAULT 0,
                        parent_id INTEGER NOT NULL DEFAULT 0,
                        rollback_job_id INTEGER NOT NULL DEFAULT 0,
                        snapshot_json TEXT NOT NULL DEFAULT '',
                        log TEXT NOT NULL DEFAULT ''
                    );
                    CREATE INDEX IF NOT EXISTS idx_hosts_ip ON hosts(ip);
                    CREATE INDEX IF NOT EXISTS idx_comp_host ON components(host_id);
                    CREATE INDEX IF NOT EXISTS idx_comp_name ON components(name);
                    CREATE TABLE IF NOT EXISTS departments (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL UNIQUE,
                        owner TEXT NOT NULL DEFAULT '',
                        remark TEXT NOT NULL DEFAULT '',
                        tags TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS applications (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        dept_id INTEGER NOT NULL DEFAULT 0,
                        name TEXT NOT NULL,
                        owner TEXT NOT NULL DEFAULT '',
                        remark TEXT NOT NULL DEFAULT '',
                        tags TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        UNIQUE(dept_id, name)
                    );
                    CREATE TABLE IF NOT EXISTS component_meta (
                        host_id INTEGER NOT NULL,
                        name TEXT NOT NULL DEFAULT '',
                        version TEXT NOT NULL DEFAULT '',
                        install_path TEXT NOT NULL DEFAULT '',
                        display_name TEXT NOT NULL DEFAULT '',
                        remark TEXT NOT NULL DEFAULT '',
                        tags TEXT NOT NULL DEFAULT '',
                        PRIMARY KEY (host_id, name, version, install_path)
                    );
                    """
                )
                conn.commit()
                self._ensure_host_kind(conn)
                self._ensure_publishers(conn)
                self._ensure_vuln_job_cols(conn)
                self._ensure_cmdb(conn)
                self._ensure_intel(conn)
                self._backfill_finding_events(conn)
                self._sync_all_vulns(conn)
                conn.commit()
            finally:
                conn.close()

    def _ensure_host_kind(self, conn):
        cols = [r[1] for r in conn.execute("PRAGMA table_info(hosts)")]
        if "host_kind" not in cols:
            conn.execute("ALTER TABLE hosts ADD COLUMN host_kind TEXT NOT NULL DEFAULT ''")
        for host in conn.execute("SELECT * FROM hosts"):
            if normalize_host_kind(host["host_kind"]):
                continue
            names = [
                r["name"]
                for r in conn.execute("SELECT name FROM components WHERE host_id = ?", (host["id"],))
            ]
            kind = infer_host_kind(dict(host), names)
            conn.execute("UPDATE hosts SET host_kind = ? WHERE id = ?", (kind, host["id"]))

    def _ensure_publishers(self, conn):
        for row in conn.execute(
            "SELECT id, name, publisher, install_path, runtime_path FROM components WHERE publisher = ''"
        ):
            pub = fill_publisher(row["name"], "", row["install_path"], row["runtime_path"])
            if pub:
                conn.execute("UPDATE components SET publisher = ? WHERE id = ?", (pub, row["id"]))

    def _ensure_vuln_job_cols(self, conn):
        cols = [r[1] for r in conn.execute("PRAGMA table_info(vuln_jobs)")]
        for name, ddl in (
            ("kind", "TEXT NOT NULL DEFAULT 'fix'"),
            ("snapshot_json", "TEXT NOT NULL DEFAULT ''"),
            ("parent_id", "INTEGER NOT NULL DEFAULT 0"),
            ("rollback_job_id", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if name not in cols:
                conn.execute("ALTER TABLE vuln_jobs ADD COLUMN {} {}".format(name, ddl))

    def _ensure_cmdb(self, conn):
        host_cols = [r[1] for r in conn.execute("PRAGMA table_info(hosts)")]
        for name, ddl in (
            ("cpu_arch", "TEXT NOT NULL DEFAULT ''"),
            ("dept_id", "INTEGER NOT NULL DEFAULT 0"),
            ("app_id", "INTEGER NOT NULL DEFAULT 0"),
            ("display_name", "TEXT NOT NULL DEFAULT ''"),
            ("owner", "TEXT NOT NULL DEFAULT ''"),
            ("remark", "TEXT NOT NULL DEFAULT ''"),
            ("tags", "TEXT NOT NULL DEFAULT ''"),
            ("env", "TEXT NOT NULL DEFAULT ''"),
        ):
            if name not in host_cols:
                conn.execute("ALTER TABLE hosts ADD COLUMN {} {}".format(name, ddl))
        for row in conn.execute("SELECT id, arch FROM hosts"):
            normalized = normalize_architecture(row['arch'])
            conn.execute("UPDATE hosts SET arch = ?, cpu_arch = ? WHERE id = ?", (normalized, normalized, row['id']))
        comp_cols = [r[1] for r in conn.execute("PRAGMA table_info(components)")]
        for name, ddl in (
            ("display_name", "TEXT NOT NULL DEFAULT ''"),
            ("remark", "TEXT NOT NULL DEFAULT ''"),
            ("tags", "TEXT NOT NULL DEFAULT ''"),
        ):
            if name not in comp_cols:
                conn.execute("ALTER TABLE components ADD COLUMN {} {}".format(name, ddl))

    def _ensure_intel(self, conn):
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS intel_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                cve TEXT NOT NULL DEFAULT '',
                cves_json TEXT NOT NULL DEFAULT '[]',
                title TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'high',
                heat INTEGER NOT NULL DEFAULT 0,
                sources_json TEXT NOT NULL DEFAULT '[]',
                components_json TEXT NOT NULL DEFAULT '[]',
                impact_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'new',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                promoted_at TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_intel_heat ON intel_items(heat DESC, last_seen DESC);
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL DEFAULT 'intel',
                title TEXT NOT NULL DEFAULT '',
                body TEXT NOT NULL DEFAULT '',
                intel_id INTEGER NOT NULL DEFAULT 0,
                scan_task_id INTEGER NOT NULL DEFAULT 0,
                read_at TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_notif_unread ON notifications(read_at, id DESC);
            CREATE TABLE IF NOT EXISTS notification_deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                notification_id INTEGER NOT NULL,
                channel TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT '',
                error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                intel_id INTEGER NOT NULL DEFAULT 0,
                title TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending_auth',
                scope_json TEXT NOT NULL DEFAULT '{}',
                result_json TEXT NOT NULL DEFAULT '{}',
                authorized_at TEXT NOT NULL DEFAULT '',
                finished_at TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_scan_status ON scan_tasks(status, id DESC);
            CREATE TABLE IF NOT EXISTS platform_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL DEFAULT ''
            );
            """
        )
        intel_cols = [r[1] for r in conn.execute("PRAGMA table_info(intel_items)")]
        if "event_kind" not in intel_cols:
            conn.execute("ALTER TABLE intel_items ADD COLUMN event_kind TEXT NOT NULL DEFAULT 'vuln'")
        if "brief_json" not in intel_cols:
            conn.execute("ALTER TABLE intel_items ADD COLUMN brief_json TEXT NOT NULL DEFAULT '{}'")

    def ingest_rows(self, rows, source="upload"):
        # type: (list, str) -> dict
        groups = {}
        for raw in rows or []:
            if not isinstance(raw, dict):
                continue
            row = {k: _s(raw, k) for k in OUTPUT_FIELDS}
            if not any(row.values()):
                continue
            key = row.get("UUID") or "{}|{}".format(row.get("本机IP") or "", row.get("主机名") or "")
            if not key.strip("|"):
                continue
            groups.setdefault(key, []).append(row)

        touched = []
        with self._lock:
            conn = self._connect()
            try:
                for key, group in groups.items():
                    host_id = self._upsert_host(conn, group)
                    touched.append(host_id)
                conn.execute(
                    "INSERT INTO ingests(source, host_count, row_count, created_at) VALUES (?,?,?,?)",
                    (source or "upload", len(groups), sum(len(v) for v in groups.values()), now_iso()),
                )
                conn.commit()
            finally:
                conn.close()
        return {"hosts": len(groups), "rows": sum(len(v) for v in groups.values()), "host_ids": touched}

    def _upsert_host(self, conn, rows):
        envelope = rows[0]
        for row in rows:
            if (row.get("组件类型") or "") == "主机" or (row.get("组件名称") or "").lower() == "host":
                envelope = row
                break
        comps = [
            r for r in rows
            if (r.get("组件类型") or "") != "主机" and (r.get("组件名称") or "").lower() != "host"
        ]
        uuid = envelope.get("UUID") or ""
        ip = envelope.get("本机IP") or ""
        hostname = envelope.get("主机名") or ""
        existing = None
        if uuid:
            existing = conn.execute("SELECT id, first_seen FROM hosts WHERE uuid = ?", (uuid,)).fetchone()
        if existing is None and ip and hostname:
            existing = conn.execute(
                "SELECT id, first_seen FROM hosts WHERE ip = ? AND hostname = ?",
                (ip, hostname),
            ).fetchone()
        seen = now_iso()
        running = sum(1 for c in comps if is_running(c.get("PID")))
        risk = sum(1 for c in comps if is_risk(c.get("组件类型"), c.get("组件名称")))
        kind = infer_host_kind(envelope, [c.get("组件名称") for c in comps])
        fields = (
            uuid, ip, hostname,
            envelope.get("操作系统") or "",
            os_family(envelope.get("操作系统") or ""),
            normalize_architecture(envelope.get("系统架构") or ""),
            envelope.get("内核版本") or "",
            envelope.get("CPU型号") or "",
            envelope.get("内存容量") or "",
            envelope.get("IPv4地址") or "",
            envelope.get("IPv6地址") or "",
            envelope.get("MAC地址") or "",
            envelope.get("子网掩码") or "",
            envelope.get("默认网关") or "",
            envelope.get("DNS服务器") or "",
            kind,
            seen, len(comps), running, risk,
        )
        if existing:
            host_id = existing["id"]
            conn.execute(
                """UPDATE hosts SET
                    uuid=?, ip=?, hostname=?, os_name=?, os_family=?, arch=?, kernel=?,
                    cpu=?, memory=?, ipv4=?, ipv6=?, mac=?, netmask=?, gateway=?, dns=?,
                    host_kind=?, last_seen=?, component_count=?, running_count=?, risk_count=?
                    WHERE id=?""",
                fields + (host_id,),
            )
            conn.execute("DELETE FROM components WHERE host_id = ?", (host_id,))
            # dept_id / app_id / 订正字段不在此覆盖
        else:
            cur = conn.execute(
                """INSERT INTO hosts (
                    uuid, ip, hostname, os_name, os_family, arch, kernel, cpu, memory,
                    ipv4, ipv6, mac, netmask, gateway, dns, host_kind, first_seen, last_seen,
                    component_count, running_count, risk_count
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                fields[:16] + (seen,) + fields[16:],
            )
            host_id = cur.lastrowid
        conn.execute('UPDATE hosts SET cpu_arch = ? WHERE id = ?',
                     (normalize_architecture(envelope.get('系统架构')), host_id))
        for c in comps:
            running_flag = 1 if is_running(c.get("PID")) else 0
            risk_flag = 1 if is_risk(c.get("组件类型"), c.get("组件名称")) else 0
            conn.execute(
                """INSERT INTO components (
                    host_id, category, name, version, install_path, port, pid,
                    publisher, install_time, config_path, runtime_path, running, risk
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    host_id,
                    c.get("组件类型") or "",
                    c.get("组件名称") or "",
                    c.get("组件版本") or "",
                    c.get("安装路径") or "",
                    c.get("端口号") or "",
                    c.get("PID") or "",
                    fill_publisher(
                        c.get("组件名称"), c.get("发布商"),
                        c.get("安装路径"), c.get("运行时路径"),
                    ),
                    c.get("安装时间") or "",
                    c.get("配置路径") or "",
                    c.get("运行时路径") or "",
                    running_flag,
                    risk_flag,
                ),
            )
        self._apply_component_meta(conn, host_id)
        self._sync_finding_events(conn, host_id)
        self._sync_vuln_hits(conn, host_id)
        return host_id

    def overview(self):
        with self._lock:
            conn = self._connect()
            try:
                host_n = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
                comp_n = conn.execute("SELECT COUNT(*) FROM components").fetchone()[0]
                run_n = conn.execute("SELECT COUNT(*) FROM components WHERE running = 1").fetchone()[0]
                risk_n = conn.execute("SELECT COUNT(*) FROM components WHERE risk = 1").fetchone()[0]
                risk_hosts = conn.execute("SELECT COUNT(*) FROM hosts WHERE risk_count > 0").fetchone()[0]
                families = [
                    {"name": r["os_family"], "count": r["c"]}
                    for r in conn.execute(
                        "SELECT os_family, COUNT(*) AS c FROM hosts GROUP BY os_family ORDER BY c DESC"
                    )
                ]
                categories = [
                    {"name": r["category"], "count": r["c"]}
                    for r in conn.execute(
                        "SELECT category, COUNT(*) AS c FROM components GROUP BY category ORDER BY c DESC"
                    )
                ]
                top_software = [
                    {"name": r["name"], "hosts": r["c"], "versions": r["v"]}
                    for r in conn.execute(
                        """SELECT name, COUNT(DISTINCT host_id) AS c, COUNT(DISTINCT version) AS v
                           FROM components GROUP BY name ORDER BY c DESC, name LIMIT 12"""
                    )
                ]
                recent = [self._host_brief(r) for r in conn.execute(
                    "SELECT * FROM hosts ORDER BY last_seen DESC LIMIT 8"
                )]
                last_ingest = conn.execute(
                    "SELECT source, host_count, row_count, created_at FROM ingests ORDER BY id DESC LIMIT 1"
                ).fetchone()
                conn_rows = conn.execute(
                    "SELECT kind, status, COUNT(*) AS c FROM connectors GROUP BY kind, status"
                ).fetchall()
                connectors = {"total": 0, "connected": 0, "api": 0, "ansible_ssh": 0}
                for r in conn_rows:
                    connectors["total"] += r["c"]
                    if r["status"] == "connected":
                        connectors["connected"] += r["c"]
                    if r["kind"] in connectors:
                        connectors[r["kind"]] += r["c"]
                vulns = self._vuln_overview(conn)
                exposure_items = self._exposure_items(conn)
                intel = self._intel_overview(conn)
                return {
                    "hosts": host_n,
                    "components": comp_n,
                    "running": run_n,
                    "risk": risk_n,
                    "risk_hosts": risk_hosts,
                    "exposure": summarize_exposures(exposure_items),
                    "os_families": families,
                    "categories": categories,
                    "top_software": top_software,
                    "recent_hosts": recent,
                    "last_ingest": dict(last_ingest) if last_ingest else None,
                    "connectors": connectors,
                    "vulns": vulns,
                    "intel": intel,
                    "departments": conn.execute("SELECT COUNT(*) FROM departments").fetchone()[0],
                    "applications": conn.execute("SELECT COUNT(*) FROM applications").fetchone()[0],
                    "unassigned_hosts": conn.execute(
                        "SELECT COUNT(*) FROM hosts WHERE app_id = 0 AND dept_id = 0"
                    ).fetchone()[0],
                }
            finally:
                conn.close()

    def list_hosts(self, q="", field="", family="", kind="", page=1, page_size=20,
                   scope="", shadow="", listen="", toxic="", eol="",
                   dept_id="", app_id="", tag="", asset=""):
        page = max(1, int(page or 1))
        page_size = min(100, max(1, int(page_size or 20)))
        kind = normalize_host_kind(kind)
        asset = (asset or "").strip().lower()
        if asset == "container" and not kind:
            kind = "Docker"
        where = ["1=1"]
        args = []
        _like_filter(where, args, q, field, HOST_SEARCH)
        if family:
            where.append("os_family = ?")
            args.append(family)
        if kind:
            where.append("host_kind = ?")
            args.append(kind)
        elif asset == "host":
            where.append("(host_kind IS NULL OR host_kind = '' OR host_kind != 'Docker')")
        if dept_id not in ("", None):
            where.append("dept_id = ?")
            args.append(_int_id(dept_id, 0))
        if app_id not in ("", None):
            where.append("app_id = ?")
            args.append(_int_id(app_id, 0))
        sql = " FROM hosts WHERE " + " AND ".join(where)
        extra = any([scope, shadow, listen, toxic, eol])
        with self._lock:
            conn = self._connect()
            try:
                kind_counts = {name: 0 for name in HOST_KIND_ORDER}
                for r in conn.execute("SELECT host_kind, COUNT(*) AS c FROM hosts GROUP BY host_kind"):
                    name = normalize_host_kind(r["host_kind"]) or "硬件物理机"
                    kind_counts[name] = kind_counts.get(name, 0) + r["c"]
                rows = conn.execute(
                    "SELECT *" + sql + " ORDER BY last_seen DESC", args
                ).fetchall()
                hosts = [self._host_brief(r) for r in rows]
                self._enrich_hosts(conn, hosts)
                if tag:
                    hosts = [h for h in hosts if tag in (h.get("tag_list") or [])]
                if extra:
                    comps_by = {}
                    ids = [h["id"] for h in hosts]
                    if ids:
                        qmarks = ",".join("?" * len(ids))
                        for c in conn.execute(
                            "SELECT host_id, name, version, port, risk FROM components WHERE host_id IN ({})".format(qmarks),
                            ids,
                        ):
                            comps_by.setdefault(c["host_id"], []).append(dict(c))
                    cutoff_7d = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
                    hosts = [
                        h for h in hosts
                        if self._host_metric_match(
                            h, comps_by.get(h["id"]) or [],
                            scope, shadow, listen, toxic, eol, cutoff_7d,
                        )
                    ]
                total = len(hosts)
                start = (page - 1) * page_size
                families = [
                    {"name": r["os_family"], "count": r["c"]}
                    for r in conn.execute(
                        """SELECT os_family, COUNT(*) AS c FROM hosts
                           WHERE IFNULL(os_family,'') != ''
                           GROUP BY os_family ORDER BY c DESC"""
                    )
                ]
                return {
                    "total": total,
                    "page": page,
                    "page_size": page_size,
                    "kinds": [{"name": n, "count": kind_counts[n]} for n in HOST_KIND_ORDER],
                    "families": families,
                    "items": hosts[start:start + page_size],
                    "tags": self._all_tags(conn),
                }
            finally:
                conn.close()

    def _host_metric_match(self, host, comps, scope, shadow, listen, toxic, eol, cutoff_7d):
        sc = ip_scope("{} {}".format(host.get("ip") or "", host.get("ipv4") or ""))
        if scope == "public" and sc != "public":
            return False
        if scope == "private" and sc != "private":
            return False
        unlabeled = not (host.get("uuid") or "").strip() or not (host.get("hostname") or "").strip()
        is_new = (host.get("first_seen") or "") >= cutoff_7d
        if shadow == "new7d" and not is_new:
            return False
        if shadow == "unlabeled" and not unlabeled:
            return False
        if shadow in ("1", "true") and not (is_new or unlabeled):
            return False
        has_listen = any(has_listen_port(c.get("port")) for c in comps)
        has_risk = any(c.get("risk") for c in comps)
        if listen in ("1", "true") and not has_listen:
            return False
        if toxic in ("1", "true") and not (sc == "public" and has_listen and has_risk):
            return False
        if eol in ("1", "true"):
            hit = is_eol(host.get("os_name"), "", "")
            if not hit:
                hit = any(is_eol(host.get("os_name"), c.get("name"), c.get("version")) for c in comps)
            if not hit:
                return False
        return True

    def get_host(self, host_id):
        with self._lock:
            conn = self._connect()
            try:
                host = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
                if host is None:
                    return None
                comps = conn.execute(
                    "SELECT * FROM components WHERE host_id = ? ORDER BY category, name",
                    (host_id,),
                ).fetchall()
                grouped = []
                by_cat = {}
                for c in comps:
                    item = self._comp_dict(c)
                    item["service_type"] = service_type(item.get("category"), item.get("name"))
                    if not item["service_type"]:
                        continue
                    cat = item["service_type"]
                    if cat not in by_cat:
                        by_cat[cat] = {"category": cat, "items": []}
                        grouped.append(by_cat[cat])
                    by_cat[cat]["items"].append(item)
                rank = {name: i for i, name in enumerate(SERVICE_TYPE_ORDER)}
                grouped.sort(key=lambda g: (rank.get(g["category"], len(rank)), g["category"]))
                data = self._host_brief(host)
                data["components"] = [self._comp_dict(c) for c in comps]
                data["categories"] = grouped
                self._enrich_hosts(conn, [data])
                return data
            finally:
                conn.close()

    def _apply_component_meta(self, conn, host_id):
        metas = conn.execute(
            "SELECT name, version, install_path, display_name, remark, tags FROM component_meta WHERE host_id = ?",
            (host_id,),
        ).fetchall()
        for meta in metas:
            conn.execute(
                """UPDATE components SET display_name = ?, remark = ?, tags = ?
                   WHERE host_id = ? AND name = ? AND version = ? AND install_path = ?""",
                (
                    meta["display_name"], meta["remark"], meta["tags"],
                    host_id, meta["name"], meta["version"], meta["install_path"],
                ),
            )

    def _org_maps(self, conn):
        depts = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM departments")}
        apps = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM applications")}
        return depts, apps

    def _enrich_hosts(self, conn, hosts):
        depts, apps = self._org_maps(conn)
        for host in hosts:
            dept = depts.get(host.get("dept_id") or 0) or {}
            app = apps.get(host.get("app_id") or 0) or {}
            host["dept_name"] = dept.get("name") or ""
            host["app_name"] = app.get("name") or ""
            host["title"] = host.get("display_name") or host.get("hostname") or host.get("ip") or ""
            host["tag_list"] = normalize_tags(host.get("tags"))
            if app and not host.get("dept_id") and app.get("dept_id"):
                host["dept_id"] = app["dept_id"]
                host["dept_name"] = (depts.get(app["dept_id"]) or {}).get("name") or ""

    def cmdb_tree(self, q="", tag="", asset=""):
        q = (q or "").strip()
        tag = (tag or "").strip()
        asset = (asset or "").strip().lower()
        with self._lock:
            conn = self._connect()
            try:
                depts = [dict(r) for r in conn.execute(
                    "SELECT * FROM departments ORDER BY name"
                )]
                apps = [dict(r) for r in conn.execute(
                    "SELECT * FROM applications ORDER BY name"
                )]
                hosts = [self._host_brief(r) for r in conn.execute(
                    "SELECT * FROM hosts ORDER BY hostname, ip"
                )]
                if asset == "container":
                    hosts = [h for h in hosts if normalize_host_kind(h.get("host_kind")) == "Docker"]
                elif asset == "host":
                    hosts = [h for h in hosts if normalize_host_kind(h.get("host_kind")) != "Docker"]
                self._enrich_hosts(conn, hosts)
                if q:
                    low = q.lower()
                    hosts = [
                        h for h in hosts
                        if low in (h.get("title") or "").lower()
                        or low in (h.get("ip") or "").lower()
                        or low in (h.get("hostname") or "").lower()
                        or low in (h.get("dept_name") or "").lower()
                        or low in (h.get("app_name") or "").lower()
                        or low in (h.get("tags") or "").lower()
                        or low in (h.get("owner") or "").lower()
                    ]
                if tag:
                    hosts = [h for h in hosts if tag in (h.get("tag_list") or [])]
                by_app = {}
                by_dept_loose = {}
                unassigned = []
                for host in hosts:
                    app_id = host.get("app_id") or 0
                    dept_id = host.get("dept_id") or 0
                    if app_id:
                        by_app.setdefault(app_id, []).append(host)
                    elif dept_id:
                        by_dept_loose.setdefault(dept_id, []).append(host)
                    else:
                        unassigned.append(host)
                apps_by_dept = {}
                for app in apps:
                    items = by_app.get(app["id"]) or []
                    app["hosts"] = items
                    app["host_count"] = len(items)
                    app["running_count"] = sum(h.get("running_count") or 0 for h in items)
                    app["risk_count"] = sum(h.get("risk_count") or 0 for h in items)
                    app["tag_list"] = normalize_tags(app.get("tags"))
                    apps_by_dept.setdefault(app.get("dept_id") or 0, []).append(app)
                tree = []
                for dept in depts:
                    children = apps_by_dept.get(dept["id"]) or []
                    loose = by_dept_loose.get(dept["id"]) or []
                    dept_hosts = list(loose)
                    for app in children:
                        dept_hosts.extend(app["hosts"])
                    dept["applications"] = children
                    dept["loose_hosts"] = loose
                    dept["app_count"] = len(children)
                    dept["host_count"] = len(dept_hosts)
                    dept["tag_list"] = normalize_tags(dept.get("tags"))
                    tree.append(dept)
                orphan_apps = apps_by_dept.get(0) or []
                tags = self._all_tags(conn)
                return {
                    "departments": tree,
                    "orphan_apps": orphan_apps,
                    "unassigned": {
                        "host_count": len(unassigned),
                        "hosts": unassigned,
                    },
                    "stats": {
                        "departments": len(tree),
                        "applications": len(apps),
                        "hosts": len(hosts),
                        "unassigned": len(unassigned),
                    },
                    "tags": tags,
                }
            finally:
                conn.close()

    def _all_tags(self, conn):
        bag = []
        for sql in (
            "SELECT tags FROM departments",
            "SELECT tags FROM applications",
            "SELECT tags FROM hosts",
            "SELECT tags FROM components",
        ):
            try:
                for row in conn.execute(sql):
                    bag.extend(normalize_tags(row["tags"]))
            except sqlite3.OperationalError:
                continue
        seen = []
        for name in bag:
            if name not in seen:
                seen.append(name)
        return seen

    def list_departments(self):
        with self._lock:
            conn = self._connect()
            try:
                rows = [dict(r) for r in conn.execute("SELECT * FROM departments ORDER BY name")]
                counts = {
                    r["dept_id"]: r["c"]
                    for r in conn.execute(
                        "SELECT dept_id, COUNT(*) AS c FROM hosts GROUP BY dept_id"
                    )
                }
                app_counts = {
                    r["dept_id"]: r["c"]
                    for r in conn.execute(
                        "SELECT dept_id, COUNT(*) AS c FROM applications GROUP BY dept_id"
                    )
                }
                for row in rows:
                    row["host_count"] = counts.get(row["id"], 0)
                    row["app_count"] = app_counts.get(row["id"], 0)
                    row["tag_list"] = normalize_tags(row.get("tags"))
                return rows
            finally:
                conn.close()

    def create_department(self, body):
        name = (body.get("name") or "").strip()
        if not name:
            raise ValueError("部门名称不能为空")
        now = now_iso()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """INSERT INTO departments(name, owner, remark, tags, created_at, updated_at)
                       VALUES (?,?,?,?,?,?)""",
                    (name, (body.get("owner") or "").strip(), (body.get("remark") or "").strip(),
                     tags_text(body.get("tags")), now, now),
                )
                conn.commit()
                return self._get_department(conn, cur.lastrowid)
            except sqlite3.IntegrityError:
                raise ValueError("部门已存在")
            finally:
                conn.close()

    def update_department(self, dept_id, body):
        with self._lock:
            conn = self._connect()
            try:
                row = self._get_department(conn, dept_id)
                if row is None:
                    return None
                name = (body.get("name") if "name" in body else row["name"]) or ""
                name = name.strip()
                if not name:
                    raise ValueError("部门名称不能为空")
                conn.execute(
                    """UPDATE departments SET name=?, owner=?, remark=?, tags=?, updated_at=?
                       WHERE id=?""",
                    (
                        name,
                        (body.get("owner") if "owner" in body else row["owner"]) or "",
                        (body.get("remark") if "remark" in body else row["remark"]) or "",
                        tags_text(body.get("tags") if "tags" in body else row["tags"]),
                        now_iso(),
                        dept_id,
                    ),
                )
                conn.commit()
                return self._get_department(conn, dept_id)
            except sqlite3.IntegrityError:
                raise ValueError("部门名称冲突")
            finally:
                conn.close()

    def delete_department(self, dept_id):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE hosts SET dept_id = 0 WHERE dept_id = ?", (dept_id,))
                conn.execute("UPDATE applications SET dept_id = 0 WHERE dept_id = ?", (dept_id,))
                cur = conn.execute("DELETE FROM departments WHERE id = ?", (dept_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def _get_department(self, conn, dept_id):
        row = conn.execute("SELECT * FROM departments WHERE id = ?", (dept_id,)).fetchone()
        return dict(row) if row else None

    def list_applications(self, dept_id=None):
        with self._lock:
            conn = self._connect()
            try:
                if dept_id:
                    rows = conn.execute(
                        "SELECT * FROM applications WHERE dept_id = ? ORDER BY name",
                        (_int_id(dept_id),),
                    ).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM applications ORDER BY name").fetchall()
                depts, _apps = self._org_maps(conn)
                counts = {
                    r["app_id"]: r["c"]
                    for r in conn.execute("SELECT app_id, COUNT(*) AS c FROM hosts GROUP BY app_id")
                }
                items = []
                for row in rows:
                    item = dict(row)
                    item["dept_name"] = (depts.get(item.get("dept_id") or 0) or {}).get("name") or ""
                    item["host_count"] = counts.get(item["id"], 0)
                    item["tag_list"] = normalize_tags(item.get("tags"))
                    items.append(item)
                return items
            finally:
                conn.close()

    def create_application(self, body):
        name = (body.get("name") or "").strip()
        if not name:
            raise ValueError("应用系统名称不能为空")
        dept_id = _int_id(body.get("dept_id"), 0)
        now = now_iso()
        with self._lock:
            conn = self._connect()
            try:
                if dept_id and self._get_department(conn, dept_id) is None:
                    raise ValueError("部门不存在")
                cur = conn.execute(
                    """INSERT INTO applications(dept_id, name, owner, remark, tags, created_at, updated_at)
                       VALUES (?,?,?,?,?,?,?)""",
                    (dept_id, name, (body.get("owner") or "").strip(),
                     (body.get("remark") or "").strip(), tags_text(body.get("tags")), now, now),
                )
                conn.commit()
                return self._get_application(conn, cur.lastrowid)
            except sqlite3.IntegrityError:
                raise ValueError("同一部门下应用名称已存在")
            finally:
                conn.close()

    def update_application(self, app_id, body):
        with self._lock:
            conn = self._connect()
            try:
                row = self._get_application(conn, app_id)
                if row is None:
                    return None
                name = (body.get("name") if "name" in body else row["name"]) or ""
                name = name.strip()
                if not name:
                    raise ValueError("应用系统名称不能为空")
                dept_id = _int_id(body.get("dept_id"), row.get("dept_id") or 0) if "dept_id" in body else (row.get("dept_id") or 0)
                if dept_id and self._get_department(conn, dept_id) is None:
                    raise ValueError("部门不存在")
                conn.execute(
                    """UPDATE applications SET dept_id=?, name=?, owner=?, remark=?, tags=?, updated_at=?
                       WHERE id=?""",
                    (
                        dept_id, name,
                        (body.get("owner") if "owner" in body else row["owner"]) or "",
                        (body.get("remark") if "remark" in body else row["remark"]) or "",
                        tags_text(body.get("tags") if "tags" in body else row["tags"]),
                        now_iso(), app_id,
                    ),
                )
                if "dept_id" in body:
                    conn.execute("UPDATE hosts SET dept_id = ? WHERE app_id = ?", (dept_id, app_id))
                conn.commit()
                return self._get_application(conn, app_id)
            except sqlite3.IntegrityError:
                raise ValueError("同一部门下应用名称已存在")
            finally:
                conn.close()

    def delete_application(self, app_id):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE hosts SET app_id = 0 WHERE app_id = ?", (app_id,))
                cur = conn.execute("DELETE FROM applications WHERE id = ?", (app_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def _get_application(self, conn, app_id):
        row = conn.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
        if row is None:
            return None
        item = dict(row)
        dept = self._get_department(conn, item.get("dept_id") or 0)
        item["dept_name"] = (dept or {}).get("name") or ""
        item["tag_list"] = normalize_tags(item.get("tags"))
        return item

    def update_host_meta(self, host_id, body):
        with self._lock:
            conn = self._connect()
            try:
                host = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
                if host is None:
                    return None
                host = dict(host)
                dept_id = host.get("dept_id") or 0
                app_id = host.get("app_id") or 0
                if "app_id" in body:
                    app_id = _int_id(body.get("app_id"), 0)
                    if app_id:
                        app = self._get_application(conn, app_id)
                        if app is None:
                            raise ValueError("应用系统不存在")
                        if "dept_id" not in body:
                            dept_id = app.get("dept_id") or 0
                if "dept_id" in body:
                    dept_id = _int_id(body.get("dept_id"), 0)
                    if dept_id and self._get_department(conn, dept_id) is None:
                        raise ValueError("部门不存在")
                conn.execute(
                    """UPDATE hosts SET dept_id=?, app_id=?, display_name=?, owner=?, remark=?, tags=?, env=?
                       WHERE id=?""",
                    (
                        dept_id, app_id,
                        (body.get("display_name") if "display_name" in body else host.get("display_name")) or "",
                        (body.get("owner") if "owner" in body else host.get("owner")) or "",
                        (body.get("remark") if "remark" in body else host.get("remark")) or "",
                        tags_text(body.get("tags") if "tags" in body else host.get("tags")),
                        (body.get("env") if "env" in body else host.get("env")) or "",
                        host_id,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        return self.get_host(host_id)

    def update_component_meta(self, comp_id, body):
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM components WHERE id = ?", (comp_id,)).fetchone()
                if row is None:
                    return None
                row = dict(row)
                display_name = (body.get("display_name") if "display_name" in body else row.get("display_name")) or ""
                remark = (body.get("remark") if "remark" in body else row.get("remark")) or ""
                tags = tags_text(body.get("tags") if "tags" in body else row.get("tags"))
                conn.execute(
                    "UPDATE components SET display_name=?, remark=?, tags=? WHERE id=?",
                    (display_name, remark, tags, comp_id),
                )
                key = (row["host_id"], row["name"], row["version"], row["install_path"])
                exists = conn.execute(
                    """SELECT 1 FROM component_meta
                       WHERE host_id=? AND name=? AND version=? AND install_path=?""",
                    key,
                ).fetchone()
                if exists:
                    conn.execute(
                        """UPDATE component_meta SET display_name=?, remark=?, tags=?
                           WHERE host_id=? AND name=? AND version=? AND install_path=?""",
                        (display_name, remark, tags) + key,
                    )
                else:
                    conn.execute(
                        """INSERT INTO component_meta(host_id, name, version, install_path, display_name, remark, tags)
                           VALUES (?,?,?,?,?,?,?)""",
                        key + (display_name, remark, tags),
                    )
                conn.commit()
                updated = conn.execute("SELECT * FROM components WHERE id = ?", (comp_id,)).fetchone()
                return self._comp_dict(updated)
            finally:
                conn.close()

    def list_tags(self):
        with self._lock:
            conn = self._connect()
            try:
                return {"items": self._all_tags(conn)}
            finally:
                conn.close()

    def list_findings(self, q="", field="", page=1, page_size=40, sev=""):
        page = max(1, int(page or 1))
        page_size = min(100, max(1, int(page_size or 40)))
        sev = (sev or "").strip().lower()
        where = ["c.risk = 1"]
        args = []
        _like_filter(where, args, q, field, FINDING_SEARCH)
        sql = (
            " FROM components c JOIN hosts h ON h.id = c.host_id WHERE "
            + " AND ".join(where)
        )
        with self._lock:
            conn = self._connect()
            try:
                by_name = [
                    {"name": r["name"], "hosts": r["c"]}
                    for r in conn.execute(
                        """SELECT name, COUNT(DISTINCT host_id) AS c FROM components
                           WHERE risk = 1 GROUP BY name ORDER BY c DESC, name LIMIT 12"""
                    )
                ]
                select = (
                    """SELECT c.id, c.name, c.version, c.category, c.running, c.install_path,
                              h.id AS host_id, h.ip, h.hostname, h.os_family
                       """ + sql + " ORDER BY c.name, h.ip"
                )
                rows = conn.execute(select, args).fetchall()
                all_items = [
                    dict(
                        list(dict(r).items())
                        + [("service_type", service_type(r["category"], r["name"]) or "其他")]
                    )
                    for r in rows
                ]
                sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
                for it in all_items:
                    level = finding_severity(it.get("name"), it.get("category"))
                    if level in sev_counts:
                        sev_counts[level] += 1
                if sev:
                    all_items = [
                        it for it in all_items
                        if finding_severity(it.get("name"), it.get("category")) == sev
                    ]
                total = len(all_items)
                start = (page - 1) * page_size
                return {
                    "total": total,
                    "page": page,
                    "page_size": page_size,
                    "by_name": by_name,
                    "sev_counts": sev_counts,
                    "items": all_items[start:start + page_size],
                }
            finally:
                conn.close()

    def _exposure_items(self, conn):
        depts, apps = self._org_maps(conn)
        hosts = {}
        for row in conn.execute("SELECT * FROM hosts"):
            host = self._host_brief(row)
            dept = depts.get(host.get("dept_id") or 0) or {}
            app = apps.get(host.get("app_id") or 0) or {}
            host["dept_name"] = dept.get("name") or ""
            host["app_name"] = app.get("name") or ""
            if app and not host.get("dept_id") and app.get("dept_id"):
                host["dept_id"] = app["dept_id"]
                host["dept_name"] = (depts.get(app["dept_id"]) or {}).get("name") or ""
            host["exposure_scope"] = exposure_scope(host)
            hosts[host["id"]] = host

        items = []
        seen_ports = set()
        for row in conn.execute(
            "SELECT id, host_id, name, category, port, running FROM components"
        ):
            host = hosts.get(row["host_id"])
            if not host:
                continue
            scope = host["exposure_scope"]
            for hit in high_risk_ports_of(row["port"], scope):
                key = (host["id"], hit["port"])
                if key in seen_ports:
                    continue
                seen_ports.add(key)
                items.append({
                    "id": "port-{}-{}".format(host["id"], hit["port"]),
                    "kind": "port",
                    "scope": scope,
                    "severity": hit["severity"],
                    "host_id": host["id"],
                    "ip": host.get("ip") or "",
                    "hostname": host.get("hostname") or "",
                    "title": host.get("title") or "",
                    "os_family": host.get("os_family") or "",
                    "dept_name": host.get("dept_name") or "",
                    "app_name": host.get("app_name") or "",
                    "port": hit["port"],
                    "reason": hit["reason"],
                    "component": row["name"] or "",
                    "category": row["category"] or "",
                    "running": bool(row["running"]),
                    "cve": "",
                    "rule_id": "",
                    "issue": "{} / {}".format(hit["port"], hit["reason"]),
                    "status": "open",
                })

        for row in conn.execute(
            """SELECT id, host_id, rule_id, cve, title, severity, name, version,
                      status, score, band, public, listen, running
               FROM vuln_hits
               WHERE status IN ('unfixed','fixing','failed') AND false_positive = 0"""
        ):
            host = hosts.get(row["host_id"])
            if not host:
                continue
            severity = (row["severity"] or "medium").lower()
            if severity not in HIGH_VULN_SEVERITIES:
                continue
            items.append({
                "id": "vuln-{}".format(row["id"]),
                "kind": "vuln",
                "scope": host["exposure_scope"],
                "severity": severity,
                "host_id": host["id"],
                "ip": host.get("ip") or "",
                "hostname": host.get("hostname") or "",
                "title": host.get("title") or "",
                "os_family": host.get("os_family") or "",
                "dept_name": host.get("dept_name") or "",
                "app_name": host.get("app_name") or "",
                "port": "",
                "reason": "",
                "component": row["name"] or "",
                "category": "",
                "running": bool(row["running"]),
                "cve": row["cve"] or row["rule_id"] or "",
                "rule_id": row["rule_id"] or "",
                "issue": row["title"] or row["cve"] or row["rule_id"] or "",
                "version": row["version"] or "",
                "status": row["status"] or "unfixed",
                "band": row["band"] or "",
                "listen": bool(row["listen"]),
                "score": row["score"] or 0,
            })

        items.sort(key=lambda item: (
            {"internet": 0, "internal": 1, "unknown": 2}.get(item.get("scope"), 9),
            {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(item.get("severity"), 9),
            {"vuln": 0, "port": 1}.get(item.get("kind"), 9),
            -(item.get("score") or 0),
            item.get("ip") or "",
            item.get("issue") or "",
        ))
        return items

    def list_exposures(self, scope="", kind="", q="", field="", page=1, page_size=40, sev=""):
        page = max(1, int(page or 1))
        page_size = min(100, max(1, int(page_size or 40)))
        scope = (scope or "").strip().lower()
        if scope == "public":
            scope = "internet"
        elif scope == "private":
            scope = "internal"
        kind = (kind or "").strip().lower()
        sev = (sev or "").strip().lower()
        q = (q or "").strip().lower()
        field = (field or "").strip() or "all"
        with self._lock:
            conn = self._connect()
            try:
                items = self._exposure_items(conn)
            finally:
                conn.close()
        summary = summarize_exposures(items)
        if scope in ("internet", "internal", "unknown"):
            items = [it for it in items if it.get("scope") == scope]
        if kind in ("port", "vuln"):
            items = [it for it in items if it.get("kind") == kind]
        if sev in HIGH_VULN_SEVERITIES:
            items = [it for it in items if it.get("severity") == sev]
        if q:
            filtered = []
            for it in items:
                hay = {
                    "all": " ".join([
                        str(it.get("ip") or ""), str(it.get("hostname") or ""),
                        str(it.get("title") or ""), str(it.get("dept_name") or ""),
                        str(it.get("app_name") or ""), str(it.get("issue") or ""),
                        str(it.get("component") or ""), str(it.get("cve") or ""),
                        str(it.get("port") or ""), str(it.get("reason") or ""),
                    ]),
                    "ip": str(it.get("ip") or ""),
                    "hostname": str(it.get("hostname") or ""),
                    "dept": str(it.get("dept_name") or ""),
                    "app": str(it.get("app_name") or ""),
                    "port": str(it.get("port") or ""),
                    "cve": str(it.get("cve") or ""),
                    "name": str(it.get("component") or it.get("issue") or ""),
                }.get(field) or " ".join([
                    str(it.get("ip") or ""), str(it.get("issue") or ""),
                    str(it.get("component") or ""),
                ])
                if q in hay.lower():
                    filtered.append(it)
            items = filtered
        total = len(items)
        start = (page - 1) * page_size
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "summary": summary,
            "items": items[start:start + page_size],
        }

    def delete_host(self, host_id):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM finding_events WHERE host_id = ?", (host_id,))
                cur = conn.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def _backfill_finding_events(self, conn):
        try:
            n = conn.execute("SELECT COUNT(*) FROM finding_events").fetchone()[0]
        except sqlite3.OperationalError:
            return
        if n:
            return
        for row in conn.execute(
            """SELECT c.host_id, c.name, c.version, h.first_seen, h.last_seen
               FROM components c JOIN hosts h ON h.id = c.host_id
               WHERE c.risk = 1"""
        ):
            conn.execute(
                """INSERT OR IGNORE INTO finding_events(
                    host_id, name, version, first_seen, last_seen, resolved_at, reopen_count
                ) VALUES (?,?,?,?,?,?,0)""",
                (
                    row["host_id"], row["name"], row["version"] or "",
                    row["first_seen"] or now_iso(), row["last_seen"] or now_iso(), "",
                ),
            )

    def _sync_finding_events(self, conn, host_id):
        now = now_iso()
        current = {
            (r["name"], r["version"] or "")
            for r in conn.execute(
                "SELECT name, version FROM components WHERE host_id = ? AND risk = 1",
                (host_id,),
            )
        }
        existing = {
            (r["name"], r["version"]): r
            for r in conn.execute(
                "SELECT * FROM finding_events WHERE host_id = ?", (host_id,)
            )
        }
        for name, ver in current:
            row = existing.get((name, ver))
            if row is None:
                conn.execute(
                    """INSERT INTO finding_events(
                        host_id, name, version, first_seen, last_seen, resolved_at, reopen_count
                    ) VALUES (?,?,?,?,?,?,0)""",
                    (host_id, name, ver, now, now, ""),
                )
            elif row["resolved_at"]:
                conn.execute(
                    """UPDATE finding_events SET resolved_at='', last_seen=?, reopen_count=reopen_count+1
                       WHERE id=?""",
                    (now, row["id"]),
                )
            else:
                conn.execute(
                    "UPDATE finding_events SET last_seen=? WHERE id=?",
                    (now, row["id"]),
                )
        for key, row in existing.items():
            if key not in current and not row["resolved_at"]:
                conn.execute(
                    "UPDATE finding_events SET resolved_at=? WHERE id=?",
                    (now, row["id"]),
                )

    def _sync_all_vulns(self, conn):
        for row in conn.execute("SELECT id FROM hosts"):
            self._sync_vuln_hits(conn, row["id"])

    def _sync_vuln_hits(self, conn, host_id):
        host_row = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
        if host_row is None:
            return
        host = dict(host_row)
        comps = [dict(r) for r in conn.execute(
            "SELECT * FROM components WHERE host_id = ?", (host_id,)
        )]
        names = [c.get("name") or "" for c in comps]
        public = 1 if ip_scope("{} {}".format(host.get("ip") or "", host.get("ipv4") or "")) == "public" else 0
        any_listen = any(has_listen_port(c.get("port")) for c in comps)
        now = now_iso()
        current = {}
        for hit in vulns.iter_matches(host, comps):
            rule = hit["rule"]
            comp = hit["component"] or {}
            kind = rule.get("match") or "component"
            if kind == "os":
                name, version = "os", host.get("os_name") or ""
                listen, running = any_listen, True
            elif kind == "kernel":
                name, version = "kernel", host.get("kernel") or ""
                listen, running = any_listen, True
            else:
                name = comp.get("name") or ""
                version = comp.get("version") or ""
                listen = has_listen_port(comp.get("port"))
                running = bool(comp.get("running"))
            version_unknown = not (version or "").strip() and kind == "component"
            sensitive = 1 if (
                vulns.is_sensitive_name(name) or any(vulns.is_sensitive_name(n) for n in names)
            ) else 0
            fp = vulns.likely_false_positive(rule, bool(public), comp if kind == "component" else None, version_unknown)
            score = vulns.priority_score(
                rule, bool(public), listen, running, bool(sensitive), fp
            )
            key = (rule["id"], name, version)
            current[key] = {
                "rule_id": rule["id"],
                "cve": rule.get("cve") or "",
                "title": rule.get("title") or "",
                "vuln_type": rule.get("vuln_type") or "",
                "scan_type": vulns.scan_type_of(rule),
                "severity": rule.get("severity") or "medium",
                "name": name,
                "version": version,
                "score": score,
                "band": vulns.priority_band(score),
                "false_positive": 1 if fp else 0,
                "public": public,
                "listen": 1 if listen else 0,
                "running": 1 if running else 0,
                "sensitive": sensitive,
                "known_exploit": 1 if rule.get("known_exploit") else 0,
                "fixable": 1 if vulns.is_fixable(rule) else 0,
            }
        existing = {
            (r["rule_id"], r["name"], r["version"]): r
            for r in conn.execute("SELECT * FROM vuln_hits WHERE host_id = ?", (host_id,))
        }
        for key, data in current.items():
            row = existing.get(key)
            if row is None:
                conn.execute(
                    """INSERT INTO vuln_hits(
                        host_id, rule_id, cve, title, vuln_type, scan_type, severity,
                        name, version, status, score, band, false_positive, public, listen,
                        running, sensitive, known_exploit, fixable, first_seen, last_seen,
                        resolved_at, last_error
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        host_id, data["rule_id"], data["cve"], data["title"], data["vuln_type"],
                        data["scan_type"], data["severity"], data["name"], data["version"],
                        "unfixed", data["score"], data["band"], data["false_positive"],
                        data["public"], data["listen"], data["running"], data["sensitive"],
                        data["known_exploit"], data["fixable"], now, now, "", "",
                    ),
                )
            else:
                status = row["status"]
                resolved = row["resolved_at"] or ""
                if status == "ignored":
                    new_status, new_resolved = "ignored", ""
                elif status == "fixed" or resolved:
                    new_status, new_resolved = "unfixed", ""
                else:
                    new_status, new_resolved = status or "unfixed", ""
                conn.execute(
                    """UPDATE vuln_hits SET cve=?, title=?, vuln_type=?, scan_type=?,
                       severity=?, status=?, score=?, band=?, false_positive=?, public=?,
                       listen=?, running=?, sensitive=?, known_exploit=?, fixable=?,
                       last_seen=?, resolved_at=? WHERE id=?""",
                    (
                        data["cve"], data["title"], data["vuln_type"], data["scan_type"],
                        data["severity"], new_status, data["score"], data["band"],
                        data["false_positive"], data["public"], data["listen"],
                        data["running"], data["sensitive"], data["known_exploit"],
                        data["fixable"], now, new_resolved, row["id"],
                    ),
                )
        for key, row in existing.items():
            if key in current:
                continue
            if row["status"] in ("fixed", "ignored") and row["resolved_at"]:
                continue
            conn.execute(
                "UPDATE vuln_hits SET status=?, resolved_at=? WHERE id=?",
                ("fixed", now if not row["resolved_at"] else row["resolved_at"], row["id"]),
            )

    def _vuln_overview(self, conn):
        unfixed = conn.execute(
            "SELECT COUNT(*) FROM vuln_hits WHERE status IN ('unfixed','fixing','failed')"
        ).fetchone()[0]
        hosts = conn.execute(
            """SELECT COUNT(DISTINCT host_id) FROM vuln_hits
               WHERE status IN ('unfixed','fixing','failed')"""
        ).fetchone()[0]
        fixable = conn.execute(
            """SELECT COUNT(*) FROM vuln_hits
               WHERE status IN ('unfixed','failed') AND fixable = 1"""
        ).fetchone()[0]
        urgent = conn.execute(
            """SELECT COUNT(*) FROM vuln_hits
               WHERE status IN ('unfixed','fixing','failed') AND band = '紧急'"""
        ).fetchone()[0]
        fp = conn.execute(
            """SELECT COUNT(*) FROM vuln_hits
               WHERE status IN ('unfixed','fixing','failed') AND false_positive = 1"""
        ).fetchone()[0]
        by_type = []
        counts = {r["vuln_type"]: r["c"] for r in conn.execute(
            """SELECT vuln_type, COUNT(*) AS c FROM vuln_hits
               WHERE status IN ('unfixed','fixing','failed') GROUP BY vuln_type"""
        )}
        for code, label in vulns.VULN_TYPES:
            by_type.append({"id": code, "label": label, "count": counts.get(code, 0)})
        return {
            "unfixed": unfixed,
            "hosts": hosts,
            "fixable": fixable,
            "urgent": urgent,
            "false_positive": fp,
            "by_type": by_type,
        }

    def resource_inventory(self):
        with self._lock:
            conn = self._connect()
            try:
                hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts")]
                comps = [dict(r) for r in conn.execute(
                    "SELECT host_id, name FROM components"
                )]
            finally:
                conn.close()
        names_by_host = {}
        for c in comps:
            names_by_host.setdefault(c["host_id"], []).append(c.get("name") or "")
        totals = {key: {"hosts": 0} for key, _label, _hint in vulns.RESOURCE_CATALOG}
        for host in hosts:
            flags = vulns.resource_flags(host.get("host_kind"), names_by_host.get(host["id"]) or [])
            for key, on in flags.items():
                if on:
                    totals[key]["hosts"] += 1
        items = []
        missing = []
        for key, label, hint in vulns.RESOURCE_CATALOG:
            count = totals[key]["hosts"]
            source = "snapshot" if count else "none"
            if key in ("serverless", "paas") or (key == "bucket" and not count):
                source = "none"
            if not count:
                missing.append(label)
            items.append({
                "id": key,
                "label": label,
                "hosts": count,
                "source": source,
                "hint": hint,
            })
        return {
            "hosts": len(hosts),
            "items": items,
            "missing": missing,
            "note": (
                "当前资产来自主机采集快照，按类型归类虚拟机/容器/数据库/Web 等。"
                "Kubernetes 全集群、无服务器函数、云存储桶、云负载均衡和 PaaS 需要对应云账号连接器，尚未接入。"
            ),
        }

    def list_vulns(self, vuln_type="", scan="", status="unfixed", band="", fp="",
                   q="", field="", page=1, page_size=30, fixable=""):
        page = max(1, int(page or 1))
        page_size = min(100, max(1, int(page_size or 30)))
        where = ["1=1"]
        args = []
        if vuln_type:
            where.append("v.vuln_type = ?")
            args.append(vuln_type)
        if scan == "network":
            where.append("v.public = 1")
        elif scan:
            where.append("v.scan_type = ?")
            args.append(scan)
        if band:
            where.append("v.band = ?")
            args.append(band)
        if fp == "1":
            where.append("v.false_positive = 1")
        elif fp == "0":
            where.append("v.false_positive = 0")
        if fixable in ("1", "true"):
            where.append("v.fixable = 1")
        if status == "unfixed" or not status:
            where.append("v.status IN ('unfixed','fixing','failed')")
        elif status != "all":
            where.append("v.status = ?")
            args.append(status)
        _like_filter(where, args, q, field, VULN_SEARCH)
        sql = (
            " FROM vuln_hits v JOIN hosts h ON h.id = v.host_id WHERE "
            + " AND ".join(where)
        )
        with self._lock:
            conn = self._connect()
            try:
                overview = self._vuln_overview(conn)
                scan_counts = {r["scan_type"]: r["c"] for r in conn.execute(
                    """SELECT scan_type, COUNT(*) AS c FROM vuln_hits
                       WHERE status IN ('unfixed','fixing','failed') GROUP BY scan_type"""
                )}
                scan_counts["network"] = conn.execute(
                    """SELECT COUNT(*) FROM vuln_hits
                       WHERE status IN ('unfixed','fixing','failed') AND public = 1"""
                ).fetchone()[0]
                band_counts = {r["band"]: r["c"] for r in conn.execute(
                    """SELECT band, COUNT(*) AS c FROM vuln_hits
                       WHERE status IN ('unfixed','fixing','failed') GROUP BY band"""
                )}
                grouped = {}
                rows = conn.execute(
                    """SELECT v.*, h.ip, h.hostname, h.os_family, h.os_name, h.host_kind
                       """ + sql + " ORDER BY v.score DESC, v.id DESC",
                    args,
                ).fetchall()
                rollback_map = self._rollback_by_rule(conn)
            finally:
                conn.close()
        for r in rows:
            item = dict(r)
            rule_id = item["rule_id"]
            bucket = grouped.get(rule_id)
            if bucket is None:
                rule = vulns.RULE_BY_ID.get(rule_id) or {}
                bucket = {
                    "rule_id": rule_id,
                    "cve": item["cve"] or rule.get("cve") or "",
                    "title": item["title"],
                    "vuln_type": item["vuln_type"],
                    "vuln_type_label": vulns.type_label(item["vuln_type"]),
                    "scan_type": item["scan_type"],
                    "scan_label": vulns.scan_label(item["scan_type"]),
                    "severity": item["severity"],
                    "known_exploit": bool(item["known_exploit"]),
                    "fixable": bool(item["fixable"]),
                    "advice": vulns.advice_text(rule) if rule else "",
                    "hosts": 0,
                    "unfixed": 0,
                    "false_positive": 0,
                    "score": 0,
                    "band": "低",
                    "status": "unfixed",
                    "public_hosts": 0,
                    "fixed_at": "",
                    "hits": [],
                }
                grouped[rule_id] = bucket
            bucket["hits"].append(item)
            bucket["hosts"] += 1
            if item["status"] in VULN_STATUS_OPEN:
                bucket["unfixed"] += 1
            if item["false_positive"]:
                bucket["false_positive"] += 1
            if item["public"]:
                bucket["public_hosts"] += 1
            resolved = item.get("resolved_at") or ""
            if resolved and resolved > (bucket["fixed_at"] or ""):
                bucket["fixed_at"] = resolved
            if item["score"] > bucket["score"]:
                bucket["score"] = item["score"]
                bucket["band"] = item["band"]
            if item["status"] == "fixing":
                bucket["status"] = "fixing"
            elif item["status"] == "failed" and bucket["status"] != "fixing":
                bucket["status"] = "failed"
        items = sorted(grouped.values(), key=lambda x: (-x["score"], x["title"]))
        total = len(items)
        start = (page - 1) * page_size
        page_items = items[start:start + page_size]
        for it in page_items:
            it["hits"] = it["hits"][:12]
            rb = rollback_map.get(it["rule_id"]) or {}
            it["rollback_job_id"] = rb.get("job_id") or 0
            it["kernel_warning"] = bool(rb.get("kernel_warning"))
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "overview": overview,
            "scan_counts": [
                {"id": code, "label": label, "count": scan_counts.get(code, 0)}
                for code, label in vulns.SCAN_TYPES
            ],
            "band_counts": [
                {"id": name, "count": band_counts.get(name, 0)}
                for name in ("紧急", "高", "中", "低")
            ],
            "types": overview["by_type"],
            "items": page_items,
        }

    def vuln_detail(self, rule_id, status="unfixed"):
        rule = vulns.RULE_BY_ID.get(rule_id)
        if rule is None:
            return None
        where = ["v.rule_id = ?"]
        args = [rule_id]
        if status == "unfixed" or not status:
            where.append("v.status IN ('unfixed','fixing','failed')")
        elif status != "all":
            where.append("v.status = ?")
            args.append(status)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """SELECT v.*, h.ip, h.hostname, h.os_family, h.os_name, h.host_kind, h.ipv4
                       FROM vuln_hits v JOIN hosts h ON h.id = v.host_id
                       WHERE """ + " AND ".join(where) + " ORDER BY v.score DESC, h.ip",
                    args,
                ).fetchall()
                host_ids = [r["host_id"] for r in rows]
                names_by_host = {}
                if host_ids:
                    qmarks = ",".join("?" * len(host_ids))
                    for c in conn.execute(
                        "SELECT host_id, name FROM components WHERE host_id IN ({})".format(qmarks),
                        host_ids,
                    ):
                        names_by_host.setdefault(c["host_id"], []).append(c["name"])
                rollback_map = self._rollback_by_rule(conn)
            finally:
                conn.close()
        hits = []
        for r in rows:
            item = dict(r)
            host_public = bool(item.get("public"))
            listen = bool(item.get("listen"))
            running = bool(item.get("running"))
            fp = bool(item.get("false_positive"))
            item["analysis"] = vulns.impact_analysis(
                rule, host_public, listen, running, fp,
                names_by_host.get(item["host_id"]) or [],
            )
            item["advice"] = vulns.advice_text(rule)
            hits.append(item)
        worst = hits[0] if hits else None
        analysis = worst["analysis"] if worst else vulns.impact_analysis(
            rule, False, False, False, False, []
        )
        fixed_at = ""
        for item in hits:
            resolved = item.get("resolved_at") or ""
            if resolved and resolved > fixed_at:
                fixed_at = resolved
        rb = rollback_map.get(rule_id) or {}
        return {
            "rule_id": rule_id,
            "cve": rule.get("cve") or "",
            "title": rule.get("title") or "",
            "vuln_type": rule.get("vuln_type") or "",
            "vuln_type_label": vulns.type_label(rule.get("vuln_type") or ""),
            "scan_type": vulns.scan_type_of(rule),
            "scan_label": vulns.scan_label(vulns.scan_type_of(rule)),
            "severity": rule.get("severity") or "medium",
            "known_exploit": bool(rule.get("known_exploit")),
            "fixable": vulns.is_fixable(rule),
            "exploitability": rule.get("exploitability") or "",
            "advice": vulns.advice_text(rule),
            "packages": vulns.packages_for(rule),
            "analysis": analysis,
            "hosts": len(hits),
            "fixed_at": fixed_at,
            "rollback_job_id": rb.get("job_id") or 0,
            "kernel_warning": bool(rb.get("kernel_warning")),
            "items": hits,
        }

    def _rollback_by_rule(self, conn):
        rows = conn.execute(
            """SELECT * FROM vuln_jobs
               WHERE IFNULL(kind,'fix') != 'rollback'
                 AND status IN ('ok','partial')
                 AND rollback_job_id = 0
                 AND snapshot_json != ''
               ORDER BY id DESC"""
        ).fetchall()
        by_rule = {}
        for row in rows:
            pub = self._vuln_job_public(row)
            if not pub.get("can_rollback"):
                continue
            info = {
                "job_id": pub["id"],
                "kernel_warning": bool(pub.get("kernel_warning")),
            }
            for rid in (row["rule_ids"] or "").split(","):
                rid = rid.strip()
                if rid and rid not in by_rule:
                    by_rule[rid] = info
        return by_rule

    def get_vuln_hits(self, hit_ids=None, rule_ids=None, status_open=True):
        hit_ids = [int(x) for x in (hit_ids or []) if str(x).isdigit() or isinstance(x, int)]
        rule_ids = [str(x) for x in (rule_ids or []) if x]
        if not hit_ids and not rule_ids:
            return []
        where = []
        args = []
        if hit_ids:
            where.append("v.id IN ({})".format(",".join("?" * len(hit_ids))))
            args.extend(hit_ids)
        if rule_ids:
            where.append("v.rule_id IN ({})".format(",".join("?" * len(rule_ids))))
            args.extend(rule_ids)
        clause = " OR ".join(where)
        extra = ""
        if status_open:
            extra = " AND v.status IN ('unfixed','failed','fixing')"
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """SELECT v.*, h.ip, h.hostname, h.os_family, h.os_name, h.host_kind, h.ipv4
                       FROM vuln_hits v JOIN hosts h ON h.id = v.host_id
                       WHERE ({}){} ORDER BY v.score DESC""".format(clause, extra),
                    args,
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def update_vuln_hits(self, hit_ids, status, error="", resolve=False):
        hit_ids = [int(x) for x in (hit_ids or [])]
        if not hit_ids:
            return 0
        now = now_iso()
        resolved = now if resolve else ""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """UPDATE vuln_hits SET status=?, last_error=?, resolved_at=?
                       WHERE id IN ({})""".format(",".join("?" * len(hit_ids))),
                    [status, error or "", resolved] + hit_ids,
                )
                conn.commit()
                return len(hit_ids)
            finally:
                conn.close()

    def create_vuln_job(self, rule_ids, hit_ids, kind="fix", parent_id=0):
        now = now_iso()
        kind = "rollback" if kind == "rollback" else "fix"
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """INSERT INTO vuln_jobs(
                        created_at, finished_at, status, kind, rule_ids, hit_ids,
                        host_count, patched, skipped, parent_id, rollback_job_id,
                        snapshot_json, log
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        now, "", "running", kind,
                        ",".join(rule_ids or []),
                        ",".join(str(x) for x in (hit_ids or [])),
                        0, 0, 0, int(parent_id or 0), 0, "", "",
                    ),
                )
                conn.commit()
                return cur.lastrowid
            finally:
                conn.close()

    def finish_vuln_job(self, job_id, status, host_count=0, patched=0, skipped=0,
                        log="", snapshot=None):
        now = now_iso()
        snap = ""
        if snapshot is not None:
            snap = json.dumps(snapshot, ensure_ascii=False)
        with self._lock:
            conn = self._connect()
            try:
                if snapshot is not None:
                    conn.execute(
                        """UPDATE vuln_jobs SET finished_at=?, status=?, host_count=?,
                           patched=?, skipped=?, log=?, snapshot_json=? WHERE id=?""",
                        (now, status, host_count, patched, skipped, log or "", snap, job_id),
                    )
                else:
                    conn.execute(
                        """UPDATE vuln_jobs SET finished_at=?, status=?, host_count=?,
                           patched=?, skipped=?, log=? WHERE id=?""",
                        (now, status, host_count, patched, skipped, log or "", job_id),
                    )
                conn.commit()
            finally:
                conn.close()

    def mark_job_rolled_back(self, job_id, rollback_job_id):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE vuln_jobs SET rollback_job_id=? WHERE id=?",
                    (int(rollback_job_id), int(job_id)),
                )
                conn.commit()
            finally:
                conn.close()

    def get_vuln_job(self, job_id):
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM vuln_jobs WHERE id = ?", (int(job_id),)
                ).fetchone()
                return self._vuln_job_public(row, include_snapshot=True) if row else None
            finally:
                conn.close()

    def list_vuln_jobs(self, limit=20):
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM vuln_jobs ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
                return [self._vuln_job_public(r) for r in rows]
            finally:
                conn.close()

    def _vuln_job_public(self, row, include_snapshot=False):
        from vulns import is_kernel_pkg
        d = dict(row)
        snap = {}
        try:
            loaded = json.loads(d.get("snapshot_json") or "")
            if isinstance(loaded, dict):
                snap = loaded
        except Exception:
            snap = {}
        hosts = snap.get("hosts") or []
        kind = d.get("kind") or "fix"
        rolled = int(d.get("rollback_job_id") or 0)
        can = (
            kind != "rollback"
            and (d.get("status") or "") in ("ok", "partial")
            and rolled == 0
            and bool(hosts)
        )
        d["can_rollback"] = can
        d["kernel_warning"] = any(
            is_kernel_pkg(name)
            for host in hosts
            for name in (host.get("packages") or {})
        )
        d["snapshot_hosts"] = len(hosts)
        d.pop("snapshot_json", None)
        if include_snapshot:
            d["snapshot"] = snap
        return d

    def inventory_metrics(self):
        cutoff_7d = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            conn = self._connect()
            try:
                hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts")]
                comps = [dict(r) for r in conn.execute(
                    """SELECT c.*, h.os_name, h.ip AS host_ip, h.ipv4, h.uuid, h.hostname
                       FROM components c JOIN hosts h ON h.id = c.host_id"""
                )]
                events = [dict(r) for r in conn.execute("SELECT * FROM finding_events")]
                exposure_items = self._exposure_items(conn)
            finally:
                conn.close()
        host_n = len(hosts)
        public_hosts = 0
        private_hosts = 0
        unknown_ip = 0
        new_7d = 0
        unlabeled = 0
        shadow_hosts = 0
        listen_hosts = set()
        toxic_hosts = set()
        buckets = {"compute": 0, "storage": 0, "network": 0, "api": 0, "aiml": 0, "other": 0}
        eol_instances = 0
        eol_hosts = set()
        listen_by_host = {}
        risk_by_host = {}
        for c in comps:
            hid = c["host_id"]
            buckets[workload_bucket(c.get("category"), c.get("name"))] += 1
            if has_listen_port(c.get("port")):
                listen_hosts.add(hid)
                listen_by_host[hid] = True
            if c.get("risk"):
                risk_by_host[hid] = True
            if is_eol(c.get("os_name"), c.get("name"), c.get("version")):
                eol_instances += 1
                eol_hosts.add(hid)
        for h in hosts:
            if is_eol(h.get("os_name"), "", ""):
                eol_hosts.add(h["id"])
            scope = ip_scope("{} {}".format(h.get("ip") or "", h.get("ipv4") or ""))
            if scope == "public":
                public_hosts += 1
            elif scope == "private":
                private_hosts += 1
            else:
                unknown_ip += 1
            if (h.get("first_seen") or "") >= cutoff_7d:
                new_7d += 1
                is_new = True
            else:
                is_new = False
            unlabeled_host = not (h.get("uuid") or "").strip() or not (h.get("hostname") or "").strip()
            if unlabeled_host:
                unlabeled += 1
            if is_new or unlabeled_host:
                shadow_hosts += 1
            if h["id"] in risk_by_host and h["id"] in listen_hosts and scope == "public":
                toxic_hosts.add(h["id"])
        known_ip = public_hosts + private_hosts
        exposure_ratio = (float(public_hosts) / known_ip) if known_ip else None
        open_ev = [e for e in events if not e.get("resolved_at")]
        closed_ev = [e for e in events if e.get("resolved_at")]
        host_first = {h["id"]: h.get("first_seen") for h in hosts}
        mttd = _avg([_hours_between(host_first.get(e["host_id"]), e.get("first_seen")) for e in open_ev])
        mttr = _avg([_hours_between(e.get("first_seen"), e.get("resolved_at")) for e in closed_ev])
        total_ev = len(events)
        fix_rate = (float(len(closed_ev)) / total_ev) if total_ev else None
        recurrence = (float(sum(1 for e in events if e.get("reopen_count"))) / total_ev) if total_ev else None
        return {
            "inventory": {
                "hosts": host_n,
                "components": len(comps),
                "clouds": {"aws": 0, "azure": 0, "gcp": 0, "kubernetes": 0, "host": host_n},
                "workloads": buckets,
                "shadow_new_7d": new_7d,
                "shadow_unlabeled": unlabeled,
                "shadow_hosts": shadow_hosts,
                "public_hosts": public_hosts,
                "private_hosts": private_hosts,
                "unknown_ip": unknown_ip,
                "listen_hosts": len(listen_hosts),
                "exposure_ratio": exposure_ratio,
            },
            "risk": {
                "toxic_hosts": len(toxic_hosts),
                "graph_ready": False,
                "eol_instances": eol_instances,
                "eol_hosts": len(eol_hosts),
                "open_findings": len(open_ev) if events else sum(1 for c in comps if c.get("risk")),
                "resolved_findings": len(closed_ev),
                "total_findings": len(events) if events else sum(1 for c in comps if c.get("risk")),
                "risk_hosts": len(risk_by_host),
            },
            "ops": {
                "mttd_hours": mttd,
                "mttr_hours": mttr,
                "fix_rate": fix_rate,
                "recurrence_rate": recurrence,
                "resolved_findings": len(closed_ev),
                "reopened_findings": sum(1 for e in events if e.get("reopen_count")),
            },
            "exposure": summarize_exposures(exposure_items),
        }

    def list_software(self, q="", field="", category="", runtime="", page=1, page_size=30):
        page = max(1, int(page or 1))
        page_size = min(100, max(1, int(page_size or 30)))
        q = (q or "").strip()
        field = (field or "").strip()
        category = (category or "").strip()
        runtime = (runtime or "").strip()
        sql_where = " WHERE c.category != ? AND LOWER(IFNULL(c.name,'')) != ?"
        args = ["主机", "host"]
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """SELECT c.name, c.version, c.category,
                              MAX(c.publisher) AS publisher,
                              COUNT(*) AS installs,
                              COUNT(DISTINCT c.host_id) AS hosts,
                              SUM(c.running) AS running,
                              SUM(c.risk) AS risk
                       FROM components c"""
                    + sql_where
                    + """ GROUP BY c.name, c.version, c.category
                       ORDER BY hosts DESC, c.name, c.version""",
                    args,
                ).fetchall()
                vuln_rows = conn.execute(
                    """SELECT name, version, COUNT(*) AS c
                       FROM vuln_hits
                       WHERE status IN ('unfixed','fixing','failed')
                       GROUP BY name, version"""
                ).fetchall()
                comp_stats = conn.execute(
                    """SELECT COUNT(*) AS installs,
                              COUNT(DISTINCT name) AS names,
                              COUNT(DISTINCT host_id) AS hosts,
                              SUM(running) AS running,
                              SUM(risk) AS risk,
                              COUNT(DISTINCT CASE WHEN running = 1 THEN host_id END) AS running_hosts,
                              SUM(CASE WHEN running = 1 AND TRIM(IFNULL(port,'')) NOT IN ('','null','-','0','none')
                                  THEN 1 ELSE 0 END) AS listen
                       FROM components
                       WHERE category != ? AND LOWER(IFNULL(name,'')) != ?""",
                    args,
                ).fetchone()
            finally:
                conn.close()
        vuln_counts = {(r["name"], r["version"] or ""): r["c"] for r in vuln_rows}
        items = []
        for r in rows:
            d = dict(r)
            d["service_type"] = service_type(d.get("category"), d.get("name")) or "其他"
            d["publisher"] = fill_publisher(d.get("name"), d.get("publisher"))
            d["runtime_kind"] = runtime_kind(d.get("category"), d.get("name")) if (d.get("running") or 0) else ""
            risk_n = int(d.get("risk") or 0)
            vuln_n = vuln_counts.get((d.get("name"), d.get("version") or ""), 0)
            d["risk_count"] = risk_n if risk_n >= vuln_n else vuln_n
            items.append(d)
        seen = set()
        cats = []
        for name in SERVICE_TYPE_ORDER:
            if any(x["service_type"] == name for x in items):
                cats.append(name)
                seen.add(name)
        for x in items:
            if x["service_type"] not in seen:
                cats.append(x["service_type"])
                seen.add(x["service_type"])
        running_items = [x for x in items if (x.get("running") or 0) > 0]
        runtime_kinds = []
        kind_seen = set()
        for name in RUNTIME_KIND_ORDER:
            if any(x.get("runtime_kind") == name for x in running_items):
                runtime_kinds.append(name)
                kind_seen.add(name)
        for x in running_items:
            if x.get("runtime_kind") and x["runtime_kind"] not in kind_seen:
                runtime_kinds.append(x["runtime_kind"])
                kind_seen.add(x["runtime_kind"])
        stats = dict(comp_stats) if comp_stats else {}
        summary = {
            "names": int(stats.get("names") or 0),
            "versions": len(items),
            "hosts": int(stats.get("hosts") or 0),
            "installs": int(stats.get("installs") or 0),
            "running": int(stats.get("running") or 0),
            "risk": sum(1 for x in items if x.get("risk_count")),
            "categories": len(cats),
            "runtime_items": len(running_items),
            "runtime_kinds": len(runtime_kinds),
            "runtime_hosts": int(stats.get("running_hosts") or 0),
            "runtime_risk": sum(1 for x in running_items if x.get("risk_count")),
            "listen": int(stats.get("listen") or 0),
        }
        if q:
            items = [x for x in items if _match_software(x, q, field)]
        if category == "运行中的进程":
            items = [x for x in items if (x.get("running") or 0) > 0]
            if runtime:
                items = [x for x in items if x.get("runtime_kind") == runtime]
        elif category:
            items = [
                x for x in items
                if x["service_type"] == category or x.get("category") == category
            ]
        total = len(items)
        start = (page - 1) * page_size
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "categories": cats,
            "runtime_kinds": runtime_kinds,
            "has_running": bool(running_items),
            "summary": summary,
            "items": items[start:start + page_size],
        }

    def software_hosts(self, name, version=""):
        return (self.software_detail(name, version).get("items") or [])

    def software_detail(self, name, version=""):
        name = (name or "").strip()
        version = version if version is not None else ""
        args = [name]
        extra = ""
        if version != "":
            extra = " AND c.version = ?"
            args.append(version)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """SELECT h.id, h.ip, h.hostname, h.os_name, h.os_family, h.host_kind,
                              h.arch, h.ipv4, h.last_seen,
                              c.version, c.pid, c.port, c.install_path, c.runtime_path,
                              c.running, c.risk, c.publisher, c.category
                       FROM components c JOIN hosts h ON h.id = c.host_id
                       WHERE c.name = ?""" + extra + " ORDER BY h.ip",
                    args,
                ).fetchall()
                items = [dict(r) for r in rows]
                vargs = [name]
                vextra = ""
                if version != "":
                    vextra = " AND v.version = ?"
                    vargs.append(version)
                vrows = conn.execute(
                    """SELECT v.*, h.ip, h.hostname, h.os_family
                       FROM vuln_hits v JOIN hosts h ON h.id = v.host_id
                       WHERE v.name = ?""" + vextra + " ORDER BY v.score DESC, v.id DESC",
                    vargs,
                ).fetchall()
            finally:
                conn.close()
        publisher = ""
        category = ""
        running = 0
        risk_n = 0
        host_ids = set()
        for it in items:
            it["publisher"] = fill_publisher(it.get("name") or name, it.get("publisher"), it.get("install_path"), it.get("runtime_path"))
            if it.get("publisher") and not publisher:
                publisher = it["publisher"]
            if it.get("category") and not category:
                category = it["category"]
            if it.get("running"):
                running += 1
            if it.get("risk"):
                risk_n += 1
            host_ids.add(it.get("id"))
        grouped = {}
        for r in vrows:
            item = dict(r)
            rule_id = item.get("rule_id") or ""
            bucket = grouped.get(rule_id)
            if bucket is None:
                rule = vulns.RULE_BY_ID.get(rule_id) or {}
                impact = rule.get("impact") or item.get("title") or ""
                exploit = rule.get("exploitability") or ""
                description = impact
                if exploit:
                    description = (description + "（" + exploit + "）") if description else exploit
                bucket = {
                    "rule_id": rule_id,
                    "cve": item.get("cve") or rule.get("cve") or "",
                    "title": item.get("title") or rule.get("title") or rule_id,
                    "severity": item.get("severity") or rule.get("severity") or "medium",
                    "band": item.get("band") or "",
                    "status": item.get("status") or "unfixed",
                    "known_exploit": bool(item.get("known_exploit") or rule.get("known_exploit")),
                    "fixable": bool(item.get("fixable")),
                    "description": description,
                    "advice": vulns.advice_text(rule) if rule else (rule.get("advice") or ""),
                    "hosts": 0,
                    "unfixed": 0,
                    "score": 0,
                    "items": [],
                }
                grouped[rule_id] = bucket
            bucket["hosts"] += 1
            if item.get("status") in VULN_STATUS_OPEN:
                bucket["unfixed"] += 1
            if (item.get("score") or 0) > bucket["score"]:
                bucket["score"] = item.get("score") or 0
                bucket["band"] = item.get("band") or bucket["band"]
            if item.get("status") == "fixing":
                bucket["status"] = "fixing"
            elif item.get("status") == "failed" and bucket["status"] != "fixing":
                bucket["status"] = "failed"
            elif item.get("status") == "fixed" and bucket["status"] not in ("fixing", "failed", "unfixed"):
                bucket["status"] = "fixed"
            bucket["items"].append({
                "id": item.get("id"),
                "host_id": item.get("host_id"),
                "ip": item.get("ip"),
                "hostname": item.get("hostname"),
                "status": item.get("status"),
                "version": item.get("version"),
                "false_positive": bool(item.get("false_positive")),
            })
        vulns_out = sorted(grouped.values(), key=lambda x: (-x["score"], x["title"]))
        vuln_open = sum(1 for r in vrows if r["status"] in VULN_STATUS_OPEN)
        return {
            "name": name,
            "version": version,
            "publisher": publisher,
            "category": category,
            "service_type": service_type(category, name) or "其他",
            "runtime_kind": runtime_kind(category, name) if running else "",
            "installs": len(items),
            "hosts": len(host_ids),
            "running": running,
            "risk_count": risk_n if risk_n >= vuln_open else vuln_open,
            "items": items,
            "vulns": vulns_out,
        }

    def rescan_vulns(self):
        with self._lock:
            conn = self._connect()
            try:
                self._sync_all_vulns(conn)
                conn.commit()
                return self._vuln_overview(conn)
            finally:
                conn.close()

    def _loads(self, text, fallback):
        try:
            data = json.loads(text or "")
        except Exception:
            return fallback
        return data if isinstance(data, type(fallback)) else fallback

    def _intel_public(self, row, include_impact=True):
        d = dict(row)
        d["cves"] = self._loads(d.pop("cves_json", "[]"), [])
        d["sources"] = self._loads(d.pop("sources_json", "[]"), [])
        d["components"] = self._loads(d.pop("components_json", "[]"), [])
        impact = self._loads(d.pop("impact_json", "{}"), {})
        if include_impact:
            d["impact"] = impact
        d["source_count"] = len(d["sources"])
        d["event_kind"] = d.get("event_kind") or "vuln"
        d["brief"] = self._loads(d.pop("brief_json", "{}"), {})
        return d

    def _intel_overview(self, conn):
        try:
            hot = [
                self._intel_public(r)
                for r in conn.execute(
                    """SELECT * FROM intel_items
                       WHERE status != 'dismissed'
                       ORDER BY heat DESC, last_seen DESC LIMIT 8"""
                )
            ]
            pending = conn.execute(
                "SELECT COUNT(*) FROM scan_tasks WHERE status = 'pending_auth'"
            ).fetchone()[0]
            unread = conn.execute(
                "SELECT COUNT(*) FROM notifications WHERE read_at = ''"
            ).fetchone()[0]
            today = now_iso()[:10] + "%"
            month = now_iso()[:7] + "%"
            date_clause = """status != 'dismissed'
                     AND (first_seen LIKE ? OR last_seen LIKE ? OR promoted_at LIKE ?)"""
            today_n = conn.execute(
                "SELECT COUNT(*) FROM intel_items WHERE " + date_clause,
                (today, today, today),
            ).fetchone()[0]
            month_n = conn.execute(
                "SELECT COUNT(*) FROM intel_items WHERE " + date_clause,
                (month, month, month),
            ).fetchone()[0]
            today_hot = [
                self._intel_public(r)
                for r in conn.execute(
                    """SELECT * FROM intel_items
                       WHERE """ + date_clause + """
                       ORDER BY heat DESC, last_seen DESC LIMIT 8""",
                    (today, today, today),
                )
            ]
        except sqlite3.OperationalError:
            return {"hot": [], "pending_scans": 0, "unread": 0, "today": 0, "month": 0, "today_hot": []}
        return {
            "hot": hot,
            "pending_scans": pending,
            "unread": unread,
            "today": today_n,
            "month": month_n,
            "today_hot": today_hot,
        }

    def get_notify_settings(self, mask=False):
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT value FROM platform_settings WHERE key = 'notify'"
                ).fetchone()
            finally:
                conn.close()
        data = json.loads(json.dumps(DEFAULT_NOTIFY_SETTINGS))
        stored = self._loads(row["value"] if row else "", {})
        for key, val in stored.items():
            if isinstance(val, dict) and isinstance(data.get(key), dict):
                merged = dict(data[key])
                merged.update(val)
                data[key] = merged
            else:
                data[key] = val
        if mask:
            return self._mask_settings(data)
        return data

    def _mask_settings(self, data):
        out = json.loads(json.dumps(data))
        for group, key in SECRET_SETTING_KEYS:
            block = out.get(group)
            if not isinstance(block, dict):
                continue
            val = block.get(key) or ""
            if val:
                block[key] = ("*" * min(8, len(val))) + (val[-4:] if len(val) > 6 else "")
                block[key + "_set"] = True
            else:
                block[key + "_set"] = False
        return out

    def update_notify_settings(self, body):
        current = self.get_notify_settings(mask=False)
        incoming = body or {}
        for key, val in incoming.items():
            if key.endswith("_set"):
                continue
            if isinstance(val, dict) and isinstance(current.get(key), dict):
                merged = dict(current[key])
                for sub, subval in val.items():
                    if sub.endswith("_set"):
                        continue
                    if isinstance(subval, str) and set(subval) <= set("*") and current[key].get(sub):
                        continue
                    if isinstance(subval, str) and "*" in subval and subval.endswith(
                        (current[key].get(sub) or "")[-4:]
                    ) and current[key].get(sub):
                        continue
                    merged[sub] = subval
                current[key] = merged
            else:
                current[key] = val
        try:
            current["poll_minutes"] = max(5, min(180, int(current.get("poll_minutes") or 15)))
            current["heat_threshold"] = max(30, min(95, int(current.get("heat_threshold") or 58)))
            current["max_hot"] = max(3, min(12, int(current.get("max_hot") or 8)))
        except (TypeError, ValueError):
            pass
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT OR REPLACE INTO platform_settings(key, value) VALUES('notify', ?)",
                    (json.dumps(current, ensure_ascii=False),),
                )
                conn.commit()
            finally:
                conn.close()
        return self.get_notify_settings(mask=True)

    def upsert_intel(self, item):
        item = item or {}
        fp = (item.get("fingerprint") or "").strip()
        if not fp:
            raise ValueError("情报缺少 fingerprint")
        now = now_iso()
        cves = item.get("cves") or ([item.get("cve")] if item.get("cve") else [])
        sources = item.get("sources") or []
        components = item.get("components") or []
        with self._lock:
            conn = self._connect()
            try:
                existing = conn.execute(
                    "SELECT * FROM intel_items WHERE fingerprint = ?", (fp,)
                ).fetchone()
                if existing:
                    old_sources = self._loads(existing["sources_json"], [])
                    seen = {(s.get("id"), s.get("url")) for s in old_sources}
                    for src in sources:
                        key = (src.get("id"), src.get("url"))
                        if key not in seen:
                            old_sources.append(src)
                            seen.add(key)
                    old_comps = self._loads(existing["components_json"], [])
                    for name in components:
                        if name not in old_comps:
                            old_comps.append(name)
                    old_cves = self._loads(existing["cves_json"], [])
                    for cve in cves:
                        if cve and cve not in old_cves:
                            old_cves.append(cve)
                    heat = max(int(existing["heat"] or 0), int(item.get("heat") or 0))
                    title = item.get("title") or existing["title"]
                    summary = item.get("summary") or existing["summary"]
                    severity = item.get("severity") or existing["severity"]
                    cve = (old_cves[0] if old_cves else "") or existing["cve"]
                    event_kind = item.get("event_kind") or existing["event_kind"] or "vuln"
                    promoted = existing["promoted_at"] or ""
                    is_new = not promoted
                    if is_new:
                        promoted = now
                    conn.execute(
                        """UPDATE intel_items SET
                            cve=?, cves_json=?, title=?, summary=?, severity=?, heat=?,
                            event_kind=?, sources_json=?, components_json=?, status=?,
                            last_seen=?, promoted_at=?
                           WHERE id=?""",
                        (
                            cve,
                            json.dumps(old_cves, ensure_ascii=False),
                            title, summary, severity, heat,
                            event_kind,
                            json.dumps(old_sources, ensure_ascii=False),
                            json.dumps(old_comps, ensure_ascii=False),
                            existing["status"] if existing["status"] != "dismissed" else "new",
                            now, promoted, existing["id"],
                        ),
                    )
                    intel_id = existing["id"]
                else:
                    is_new = True
                    cur = conn.execute(
                        """INSERT INTO intel_items (
                            fingerprint, cve, cves_json, title, summary, severity, heat,
                            event_kind, sources_json, components_json, impact_json, status,
                            first_seen, last_seen, promoted_at
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            fp,
                            item.get("cve") or (cves[0] if cves else ""),
                            json.dumps(cves, ensure_ascii=False),
                            item.get("title") or "",
                            item.get("summary") or "",
                            item.get("severity") or "high",
                            int(item.get("heat") or 0),
                            item.get("event_kind") or "vuln",
                            json.dumps(sources, ensure_ascii=False),
                            json.dumps(components, ensure_ascii=False),
                            "{}",
                            "new", now, now, now,
                        ),
                    )
                    intel_id = cur.lastrowid
                impact = self._impact_for(conn, cves, components)
                conn.execute(
                    "UPDATE intel_items SET impact_json=? WHERE id=?",
                    (json.dumps(impact, ensure_ascii=False), intel_id),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM intel_items WHERE id=?", (intel_id,)).fetchone()
                return self._intel_public(row), is_new
            finally:
                conn.close()

    def _impact_for(self, conn, cves, components):
        cves = [str(c).upper() for c in (cves or []) if c]
        comps = [vulns.canonical_name(n) for n in (components or []) if n]
        host_ids = set()
        running = 0
        names = []
        if comps:
            for row in conn.execute("SELECT host_id, name, running FROM components"):
                can = vulns.canonical_name(row["name"])
                raw = (row["name"] or "").lower()
                if can in comps or any(c in raw or c in can for c in comps):
                    host_ids.add(row["host_id"])
                    if row["name"] and row["name"] not in names:
                        names.append(row["name"])
                    if row["running"]:
                        running += 1
        if cves:
            ph = ",".join("?" * len(cves))
            for row in conn.execute(
                "SELECT DISTINCT host_id, name FROM vuln_hits WHERE upper(cve) IN ({})".format(ph),
                cves,
            ):
                host_ids.add(row["host_id"])
                if row["name"] and row["name"] not in names:
                    names.append(row["name"])
        public_ids = set()
        samples = []
        depts = []
        apps = []
        envs = []
        kinds = []
        listen_ids = set()
        if host_ids:
            qmarks = ",".join("?" * len(host_ids))
            hid_list = list(host_ids)
            try:
                for row in conn.execute(
                    """SELECT host_id, port FROM components
                       WHERE host_id IN ({})""".format(qmarks),
                    hid_list,
                ):
                    if has_listen_port(row["port"]):
                        listen_ids.add(row["host_id"])
            except sqlite3.OperationalError:
                pass
        for hid in sorted(host_ids):
            host = None
            try:
                host = conn.execute(
                    """SELECT h.id, h.ip, h.hostname, h.ipv4,
                              IFNULL(h.env,'') AS env,
                              IFNULL(h.host_kind,'') AS host_kind,
                              IFNULL(d.name,'') AS dept_name,
                              IFNULL(a.name,'') AS app_name
                       FROM hosts h
                       LEFT JOIN departments d ON d.id = h.dept_id
                       LEFT JOIN applications a ON a.id = h.app_id
                       WHERE h.id=?""",
                    (hid,),
                ).fetchone()
            except sqlite3.OperationalError:
                host = conn.execute(
                    "SELECT id, ip, hostname, ipv4 FROM hosts WHERE id=?", (hid,)
                ).fetchone()
            if host is None:
                continue
            host = dict(host)
            pub = ip_scope(host.get("ipv4") or host.get("ip")) == "public"
            if pub:
                public_ids.add(hid)
            dept_name = (host.get("dept_name") or "").strip()
            app_name = (host.get("app_name") or "").strip()
            env_name = (host.get("env") or "").strip()
            kind_name = (host.get("host_kind") or "").strip()
            if dept_name and dept_name not in depts:
                depts.append(dept_name)
            if app_name and app_name not in apps:
                apps.append(app_name)
            if env_name and env_name not in envs:
                envs.append(env_name)
            if kind_name and kind_name not in kinds:
                kinds.append(kind_name)
            if len(samples) < 16:
                samples.append({
                    "id": hid,
                    "ip": host.get("ip"),
                    "hostname": host.get("hostname"),
                    "public": pub,
                    "dept_name": dept_name,
                    "app_name": app_name,
                    "env": env_name,
                    "listen": hid in listen_ids,
                })
        vuln_hits = 0
        if cves:
            ph = ",".join("?" * len(cves))
            vuln_hits = conn.execute(
                """SELECT COUNT(*) FROM vuln_hits
                   WHERE upper(cve) IN ({}) AND status IN ('unfixed','fixing','failed')""".format(ph),
                cves,
            ).fetchone()[0]
        elif comps:
            vuln_hits = conn.execute(
                """SELECT COUNT(*) FROM vuln_hits
                   WHERE status IN ('unfixed','fixing','failed') AND name != ''"""
            ).fetchone()[0]
            # 上面过宽；按组件名再收窄
            vuln_hits = 0
            for row in conn.execute(
                "SELECT name FROM vuln_hits WHERE status IN ('unfixed','fixing','failed')"
            ):
                if vulns.canonical_name(row["name"]) in comps:
                    vuln_hits += 1
        return {
            "hosts": len(host_ids),
            "public_hosts": len(public_ids),
            "running": running,
            "listen_hosts": len(listen_ids),
            "names": names[:24],
            "samples": samples,
            "cves": cves,
            "components": comps,
            "vuln_hits": vuln_hits,
            "depts": depts[:12],
            "apps": apps[:12],
            "envs": envs[:8],
            "kinds": kinds[:8],
        }

    def refresh_intel_impact(self, intel_id):
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM intel_items WHERE id=?", (intel_id,)).fetchone()
                if row is None:
                    return None
                item = self._intel_public(row)
                impact = self._impact_for(conn, item.get("cves") or [item.get("cve")], item.get("components"))
                conn.execute(
                    "UPDATE intel_items SET impact_json=? WHERE id=?",
                    (json.dumps(impact, ensure_ascii=False), intel_id),
                )
                conn.commit()
                item["impact"] = impact
                return item
            finally:
                conn.close()

    def list_intel(self, limit=20):
        limit = max(1, min(int(limit or 20), 50))
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """SELECT * FROM intel_items
                       WHERE status != 'dismissed'
                       ORDER BY heat DESC, last_seen DESC LIMIT ?""",
                    (limit,),
                ).fetchall()
                pending = {}
                for r in conn.execute(
                    """SELECT * FROM scan_tasks
                       WHERE intel_id != 0
                       ORDER BY id DESC"""
                ):
                    if r["intel_id"] not in pending:
                        pending[r["intel_id"]] = dict(r)
                items = []
                for row in rows:
                    item = self._intel_public(row)
                    task = pending.get(item["id"])
                    item["scan_task"] = self._scan_public(task) if task else None
                    items.append(item)
                return {
                    "items": items,
                    "overview": self._intel_overview(conn),
                    "refreshed_at": self._setting_get(conn, "intel_refreshed_at"),
                    "last_errors": self._loads(self._setting_get(conn, "intel_last_errors") or "[]", []),
                }
            finally:
                conn.close()

    def ticker_intel(self):
        data = self.list_intel(limit=8)
        items = []
        for it in data.get("items") or []:
            impact = it.get("impact") or {}
            items.append({
                "id": it["id"],
                "cve": it.get("cve") or "",
                "title": it.get("title") or "",
                "heat": it.get("heat") or 0,
                "event_kind": it.get("event_kind") or "vuln",
                "severity": it.get("severity") or "high",
                "hosts": impact.get("hosts") or 0,
                "public_hosts": impact.get("public_hosts") or 0,
                "scan_task_id": (it.get("scan_task") or {}).get("id") or 0,
                "scan_status": (it.get("scan_task") or {}).get("status") or "",
            })
        ov = data.get("overview") or {}
        return {
            "items": items,
            "pending_scans": ov.get("pending_scans") or 0,
            "today": ov.get("today") or 0,
            "month": ov.get("month") or 0,
        }

    def get_intel(self, intel_id):
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM intel_items WHERE id=?", (intel_id,)).fetchone()
                if row is None:
                    return None
                item = self._intel_public(row)
                task = conn.execute(
                    "SELECT * FROM scan_tasks WHERE intel_id=? ORDER BY id DESC LIMIT 1",
                    (intel_id,),
                ).fetchone()
                item["scan_task"] = self._scan_public(task) if task else None
            finally:
                conn.close()
        fresh = self.refresh_intel_impact(intel_id)
        if fresh:
            item["impact"] = fresh.get("impact") or item.get("impact") or {}
        brief = item.get("brief") or {}
        if not brief.get("ready") or brief.get("version") != 5:
            try:
                import intel as intel_mod
                brief = intel_mod.build_brief(item)
                self._save_intel_brief(intel_id, brief)
                item["brief"] = brief
            except Exception:
                try:
                    import intel as intel_mod
                    item["brief"] = intel_mod.build_brief(item, fetch_remote=False)
                except Exception:
                    item["brief"] = brief
        return item

    def _save_intel_brief(self, intel_id, brief):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE intel_items SET brief_json=? WHERE id=?",
                    (json.dumps(brief or {}, ensure_ascii=False), intel_id),
                )
                conn.commit()
            except sqlite3.OperationalError:
                pass
            finally:
                conn.close()

    def dismiss_intel(self, intel_id):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE intel_items SET status='dismissed' WHERE id=?", (intel_id,))
                conn.commit()
                return conn.total_changes > 0
            finally:
                conn.close()

    def mark_intel_status(self, intel_id, status):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE intel_items SET status=? WHERE id=?", (status, intel_id))
                conn.commit()
            finally:
                conn.close()

    def _setting_get(self, conn, key):
        row = conn.execute("SELECT value FROM platform_settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else ""

    def set_intel_refresh_meta(self, refreshed_at, errors):
        with self._lock:
            conn = self._connect()
            try:
                for key, val in (
                    ("intel_refreshed_at", refreshed_at or now_iso()),
                    ("intel_last_errors", json.dumps(errors or [], ensure_ascii=False)),
                ):
                    conn.execute(
                        "INSERT OR REPLACE INTO platform_settings(key, value) VALUES(?,?)",
                        (key, val),
                    )
                conn.commit()
            finally:
                conn.close()

    def _scan_public(self, row):
        if row is None:
            return None
        d = dict(row)
        d["scope"] = self._loads(d.pop("scope_json", "{}"), {})
        d["result"] = self._loads(d.pop("result_json", "{}"), {})
        return d

    def ensure_scan_task_for_intel(self, intel_id):
        with self._lock:
            conn = self._connect()
            try:
                item = conn.execute("SELECT * FROM intel_items WHERE id=?", (intel_id,)).fetchone()
                if item is None:
                    raise ValueError("情报不存在")
                existing = conn.execute(
                    """SELECT * FROM scan_tasks
                       WHERE intel_id=? AND status IN ('pending_auth','authorized','running')
                       ORDER BY id DESC LIMIT 1""",
                    (intel_id,),
                ).fetchone()
                if existing:
                    return self._scan_public(existing), False
                impact = self._loads(item["impact_json"], {})
                scope = {
                    "cves": self._loads(item["cves_json"], []),
                    "components": self._loads(item["components_json"], []),
                    "impact": impact,
                }
                reason = "高危情报热度 {}，来源交叉后自动生成扫描任务，等待安全管理员授权。".format(
                    item["heat"]
                )
                cur = conn.execute(
                    """INSERT INTO scan_tasks (
                        intel_id, title, reason, status, scope_json, result_json, created_at
                    ) VALUES (?,?,?,?,?,?,?)""",
                    (
                        intel_id,
                        item["title"] or item["cve"] or "高危漏洞扫描",
                        reason,
                        "pending_auth",
                        json.dumps(scope, ensure_ascii=False),
                        "{}",
                        now_iso(),
                    ),
                )
                conn.execute("UPDATE intel_items SET status='pending_scan' WHERE id=?", (intel_id,))
                conn.commit()
                row = conn.execute("SELECT * FROM scan_tasks WHERE id=?", (cur.lastrowid,)).fetchone()
                return self._scan_public(row), True
            finally:
                conn.close()

    def list_scan_tasks(self, status="", limit=30):
        limit = max(1, min(int(limit or 30), 80))
        sql = "SELECT * FROM scan_tasks"
        args = []
        if status:
            sql += " WHERE status=?"
            args.append(status)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            conn = self._connect()
            try:
                rows = [self._scan_public(r) for r in conn.execute(sql, args)]
                pending = conn.execute(
                    "SELECT COUNT(*) FROM scan_tasks WHERE status='pending_auth'"
                ).fetchone()[0]
                return {"items": rows, "pending": pending}
            finally:
                conn.close()

    def get_scan_task(self, task_id):
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM scan_tasks WHERE id=?", (task_id,)).fetchone()
                if row is None:
                    return None
                task = self._scan_public(row)
                if task.get("intel_id"):
                    intel = conn.execute(
                        "SELECT * FROM intel_items WHERE id=?", (task["intel_id"],)
                    ).fetchone()
                    task["intel"] = self._intel_public(intel) if intel else None
                return task
            finally:
                conn.close()

    def set_scan_task(self, task_id, status, result=None, authorize=False):
        now = now_iso()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM scan_tasks WHERE id=?", (task_id,)).fetchone()
                if row is None:
                    return None
                fields = ["status=?"]
                args = [status]
                if authorize:
                    fields.append("authorized_at=?")
                    args.append(now)
                if result is not None:
                    fields.append("result_json=?")
                    args.append(json.dumps(result, ensure_ascii=False))
                if status in ("done", "failed", "rejected"):
                    fields.append("finished_at=?")
                    args.append(now)
                args.append(task_id)
                conn.execute(
                    "UPDATE scan_tasks SET {} WHERE id=?".format(", ".join(fields)),
                    args,
                )
                intel_id = row["intel_id"]
                if intel_id:
                    intel_status = {
                        "authorized": "scanning",
                        "running": "scanning",
                        "done": "scanned",
                        "failed": "scan_failed",
                        "rejected": "dismissed",
                    }.get(status)
                    if intel_status:
                        conn.execute(
                            "UPDATE intel_items SET status=? WHERE id=?",
                            (intel_status, intel_id),
                        )
                conn.commit()
                return self._scan_public(
                    conn.execute("SELECT * FROM scan_tasks WHERE id=?", (task_id,)).fetchone()
                )
            finally:
                conn.close()

    def create_notification(self, kind, title, body, intel_id=0, scan_task_id=0):
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """INSERT INTO notifications(kind, title, body, intel_id, scan_task_id, created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (kind or "intel", title or "", body or "", intel_id or 0, scan_task_id or 0, now_iso()),
                )
                conn.commit()
                return cur.lastrowid
            finally:
                conn.close()

    def add_delivery(self, notification_id, channel, status, error=""):
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """INSERT INTO notification_deliveries(
                        notification_id, channel, status, error, created_at
                    ) VALUES (?,?,?,?,?)""",
                    (notification_id, channel or "", status or "", error or "", now_iso()),
                )
                conn.commit()
            finally:
                conn.close()

    def list_notifications(self, unread=False, limit=30):
        limit = max(1, min(int(limit or 30), 80))
        sql = "SELECT * FROM notifications"
        args = []
        if unread:
            sql += " WHERE read_at = ''"
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            conn = self._connect()
            try:
                items = [dict(r) for r in conn.execute(sql, args)]
                unread_n = conn.execute(
                    "SELECT COUNT(*) FROM notifications WHERE read_at = ''"
                ).fetchone()[0]
                return {"items": items, "unread": unread_n}
            finally:
                conn.close()

    def notification_summary(self):
        with self._lock:
            conn = self._connect()
            try:
                unread = conn.execute(
                    "SELECT COUNT(*) FROM notifications WHERE read_at = ''"
                ).fetchone()[0]
                pending = conn.execute(
                    "SELECT COUNT(*) FROM scan_tasks WHERE status='pending_auth'"
                ).fetchone()[0]
                latest = conn.execute(
                    "SELECT id, title, kind, intel_id, scan_task_id, created_at FROM notifications ORDER BY id DESC LIMIT 5"
                ).fetchall()
                return {
                    "unread": unread,
                    "pending_scans": pending,
                    "latest": [dict(r) for r in latest],
                }
            finally:
                conn.close()

    def mark_notifications_read(self, ids=None, all_items=False):
        now = now_iso()
        with self._lock:
            conn = self._connect()
            try:
                if all_items:
                    conn.execute("UPDATE notifications SET read_at=? WHERE read_at=''", (now,))
                else:
                    ids = [int(x) for x in (ids or []) if str(x).isdigit() or isinstance(x, int)]
                    if not ids:
                        return {"ok": True, "unread": self.notification_summary()["unread"]}
                    ph = ",".join("?" * len(ids))
                    conn.execute(
                        "UPDATE notifications SET read_at=? WHERE id IN ({})".format(ph),
                        [now] + ids,
                    )
                conn.commit()
            finally:
                conn.close()
        return self.notification_summary()

    def _host_brief(self, row):
        d = dict(row)
        d["os_family"] = d.get("os_family") or os_family(d.get("os_name") or "")
        d["host_kind"] = infer_host_kind(d)
        d["dept_id"] = d.get("dept_id") or 0
        d["app_id"] = d.get("app_id") or 0
        d["title"] = d.get("display_name") or d.get("hostname") or d.get("ip") or ""
        d["tag_list"] = normalize_tags(d.get("tags"))
        return d

    def _comp_dict(self, row):
        d = dict(row)
        d["publisher"] = fill_publisher(
            d.get("name"), d.get("publisher"), d.get("install_path"), d.get("runtime_path")
        )
        d["title"] = d.get("display_name") or d.get("name") or ""
        d["tag_list"] = normalize_tags(d.get("tags"))
        return d

    def list_connectors(self):
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM connectors ORDER BY id DESC"
                ).fetchall()
                return [self._connector_public(r) for r in rows]
            finally:
                conn.close()

    def get_connector(self, connector_id, include_secrets=False):
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM connectors WHERE id = ?", (connector_id,)
                ).fetchone()
                if row is None:
                    return None
                data = self._connector_public(row)
                if include_secrets:
                    data["_secret"] = self._secret_dict(row["secret_json"])
                    data["_config"] = self._json_dict(row["config_json"])
                    data["_token_hash"] = row["token_hash"]
                return data
            finally:
                conn.close()

    def find_connector_by_token(self, token):
        token = (token or "").strip()
        if not token:
            return None
        digest = _token_hash(token)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM connectors WHERE kind = 'api' AND enabled = 1 AND token_hash = ?",
                    (digest,),
                ).fetchone()
                return self._connector_public(row) if row else None
            finally:
                conn.close()

    def create_connector(self, kind, name, config, secret):
        kind = (kind or "").strip()
        name = (name or "").strip()
        config = config or {}
        secret = secret or {}
        if kind not in ("api", "ansible_ssh"):
            raise ValueError("kind 必须是 api 或 ansible_ssh")
        if not name:
            raise ValueError("缺少名称")
        token = ""
        token_hash = ""
        if kind == "api":
            token = _new_token()
            token_hash = _token_hash(token)
            secret = dict(secret)
            secret["token_suffix"] = token[-4:]
        now = now_iso()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """INSERT INTO connectors(
                        name, kind, status, enabled, config_json, secret_json, token_hash,
                        last_error, last_run_at, last_ok_at, created_at, updated_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        name, kind, "disconnected", 1,
                        json.dumps(config, ensure_ascii=False),
                        json.dumps(self._scrub_secret(secret), ensure_ascii=False),
                        token_hash, "", "", "", now, now,
                    ),
                )
                conn.commit()
                connector_id = cur.lastrowid
            finally:
                conn.close()
        data = self.get_connector(connector_id)
        if token:
            data["token"] = token
        return data

    def update_connector(self, connector_id, name=None, config=None, secret=None, enabled=None):
        current = self.get_connector(connector_id, include_secrets=True)
        if current is None:
            return None
        cfg = current["_config"]
        sec = current["_secret"]
        if name is not None:
            name = name.strip() or current["name"]
        else:
            name = current["name"]
        if config:
            cfg.update(config)
        if secret:
            for key, val in secret.items():
                if val is None or val == "":
                    continue
                sec[key] = val
        enabled_n = current["enabled"] if enabled is None else (1 if enabled else 0)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """UPDATE connectors SET name=?, enabled=?, config_json=?, secret_json=?, updated_at=?
                       WHERE id=?""",
                    (
                        name, enabled_n,
                        json.dumps(cfg, ensure_ascii=False),
                        json.dumps(self._scrub_secret(sec), ensure_ascii=False),
                        now_iso(), connector_id,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        return self.get_connector(connector_id)

    def delete_connector(self, connector_id):
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM connectors WHERE id = ?", (connector_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def mark_connector(self, connector_id, status, error="", ok=False):
        now = now_iso()
        with self._lock:
            conn = self._connect()
            try:
                if ok:
                    conn.execute(
                        """UPDATE connectors SET status=?, last_error=?, last_run_at=?, last_ok_at=?, updated_at=?
                           WHERE id=?""",
                        (status, error or "", now, now, now, connector_id),
                    )
                else:
                    conn.execute(
                        """UPDATE connectors SET status=?, last_error=?, last_run_at=?, updated_at=?
                           WHERE id=?""",
                        (status, error or "", now, now, connector_id),
                    )
                conn.commit()
            finally:
                conn.close()

    def _connector_public(self, row):
        d = dict(row)
        config = self._json_dict(d.pop("config_json", "{}"))
        secret = self._json_dict(d.pop("secret_json", "{}"))
        d.pop("token_hash", None)
        d["config"] = config
        d["has_secret"] = bool(secret.get("ssh_password") or secret.get("ssh_key") or secret.get("pull_token"))
        d["token_suffix"] = secret.get("token_suffix") or ""
        d["host_count"] = len(_split_hosts(config.get("hosts") or ""))
        return d

    def _json_dict(self, text):
        try:
            data = json.loads(text or "{}")
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def _secret_dict(self, text):
        return self._json_dict(text)

    def _scrub_secret(self, secret):
        out = {}
        for key, val in (secret or {}).items():
            if val is None:
                continue
            out[key] = val
        return out


def _new_token():
    import secrets
    return secrets.token_urlsafe(24)


def _token_hash(token):
    import hashlib
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def _split_hosts(text):
    items = []
    for part in re.split(r"[\s,;]+", text or ""):
        host = part.strip()
        if host:
            items.append(host)
    return items


def ingest_template_csv():
    """采集/连接器上传用的 CSV 模板（UTF-8 BOM，Excel 可直接打开）。"""
    samples = (
        {
            "本机IP": "192.168.1.10",
            "操作系统": "CentOS Linux 7.9.2009",
            "组件类型": "主机",
            "组件名称": "host",
            "主机名": "app-01",
            "UUID": "550e8400-e29b-41d4-a716-446655440000",
            "系统架构": "x86_64",
            "内核版本": "3.10.0-1160.el7.x86_64",
            "CPU型号": "Intel Xeon",
            "内存容量": "16GB",
            "IPv4地址": "192.168.1.10",
            "子网掩码": "255.255.255.0",
            "默认网关": "192.168.1.1",
            "DNS服务器": "8.8.8.8",
            "主机类型": "硬件物理机",
        },
        {
            "本机IP": "192.168.1.10",
            "操作系统": "CentOS Linux 7.9.2009",
            "组件类型": "系统基础与安全服务",
            "组件名称": "sshd",
            "组件版本": "7.4p1",
            "安装路径": "/usr/sbin/sshd",
            "端口号": "22",
            "PID": "1234",
            "主机名": "app-01",
            "UUID": "550e8400-e29b-41d4-a716-446655440000",
            "系统架构": "x86_64",
            "发布商": "OpenSSH",
            "主机类型": "硬件物理机",
        },
        {
            "本机IP": "192.168.1.10",
            "操作系统": "CentOS Linux 7.9.2009",
            "组件类型": "高危系统组件",
            "组件名称": "openssl",
            "组件版本": "1.0.2k",
            "安装路径": "/usr/lib64",
            "主机名": "app-01",
            "UUID": "550e8400-e29b-41d4-a716-446655440000",
            "系统架构": "x86_64",
            "发布商": "OpenSSL",
            "主机类型": "硬件物理机",
        },
    )
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=OUTPUT_FIELDS, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for sample in samples:
        writer.writerow({key: sample.get(key, "") for key in OUTPUT_FIELDS})
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def parse_ingest_payload(body, filename="", content_type=""):
    # type: (bytes, str, str) -> list
    if not body:
        return []
    name = (filename or "").lower()
    ctype = (content_type or "").lower()
    text = body.decode("utf-8-sig", errors="replace")
    if name.endswith(".json") or "json" in ctype or text.lstrip().startswith("{") or text.lstrip().startswith("["):
        return _rows_from_json(json.loads(text))
    return _rows_from_csv(text)


def _rows_from_csv(text):
    reader = csv.DictReader(io.StringIO(text))
    rows = []
    for raw in reader:
        row = {}
        for key, val in (raw or {}).items():
            k = (key or "").lstrip("\ufeff").strip()
            row[k] = "" if val is None else str(val).strip()
        rows.append(row)
    return rows


def _rows_from_json(data):
    if isinstance(data, list):
        if data and isinstance(data[0], dict) and "组件名称" in data[0]:
            return data
        rows = []
        for item in data:
            if isinstance(item, dict):
                rows.extend(_rows_from_json(item))
        return rows
    if not isinstance(data, dict):
        return []
    if "rows" in data and isinstance(data["rows"], list):
        return _rows_from_json(data["rows"])
    if "categories" in data:
        rows = []
        for cat in data.get("categories") or []:
            for comp in (cat.get("components") or []):
                if isinstance(comp, dict):
                    rows.append(comp)
        if rows:
            return rows
    if "组件名称" in data or "本机IP" in data:
        return [data]
    return []
