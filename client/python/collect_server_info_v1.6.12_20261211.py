#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
服务器运行时资产采集脚本。版本见 COLLECTOR_VERSION。
对齐云安全中心 / 火山引擎主机资产：默认只输出企业应用场景，
不把系统守护进程当成资产行。

默认入账：
  主机（操作系统、内核、网卡信封）
  语言运行时（Java / Python / PHP / Node 等）
  Web 中间件（Nginx / Apache / Tomcat / WebLogic 等）
  数据库与缓存（MySQL / PostgreSQL / Redis 等）
  消息与云原生（Kafka / Docker / K8s 等）
  Java 应用组件（fastjson / log4j 等，从运行中 JVM 的 maps/classpath 识别）
  SSH 服务端（sshd）
  白名单开发工具（node / git / claude / codex 等，按已安装路径入账）
  Windows 白名单装机（IIS / .NET Framework / SQL Server 注册表）
  主机安全 Agent、信创中间件（iSulad / 神通 / 东方通周边）

中间件/数据库按规则支持安装态检测，其余要求进程在跑。--all-processes 可恢复全量运行进程。兼容 Python 3.6+
"""

import argparse
import csv
import io
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import unicodedata
import zipfile
import zlib

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore

try:
    import resource
except ImportError:
    resource = None  # type: ignore

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_RULES_CANDIDATES = [
    SCRIPT_DIR / "rules" / "services.yaml",
    SCRIPT_DIR / "services.yaml",
]
LOGS_DIR = SCRIPT_DIR / "logs"

# 现场区分用：改逻辑时递增。CSV「采集器版本」列与 --version 同源。
COLLECTOR_VERSION = "1.6.12"
COLLECTOR_RELEASE = "2026-12-11"
COLLECTOR_VERSION_FULL = "{} ({})".format(COLLECTOR_VERSION, COLLECTOR_RELEASE)

# 内网 Linux 业务机、只读 /proc 的经验值（不是「机器能扛多少」）。
# 普通应用机约 80–400 个进程；K8s 节点常见 400–1500；超过 2000 极少。
# 5000 偏大：若对全部 PID 扫 fd，读系统调用会被放大；现改为只扫「规则命中」的 PID。
MAX_RUNTIME_SEC = 45
MAX_PROCESSES = 2000
MAX_FD_PER_PROC = 400
MAX_FD_TOTAL = 8000
MAX_CMD_OUTPUT = 64 * 1024
MAX_PS_OUTPUT = 2 * 1024 * 1024
MAX_FILE_READ = 32 * 1024
MAX_EXE_HEAD = 32 * 1024
MAX_EXE_PATTERN_SCAN = 4 * 1024 * 1024
CMD_TIMEOUT_SEC = 3
NICE_LEVEL = 10
MAX_RULES_BYTES = 1024 * 1024
MAX_CSV_CELL = 800
MAX_EXE_SCAN = 32 * 1024 * 1024
MAX_DPKG_STATUS_BYTES = 8 * 1024 * 1024
MAX_DPKG_LIST_FILES = 4000
MAX_RPM_FILE_QUERIES = 1000
MAX_PE_RESOURCE_WALK = 96
MAX_ELF_RODATA = 256 * 1024
MAX_MAPS_BYTES = 512 * 1024
MAX_SCA_JARS_PER_PROC = 120
MAX_SCA_COMPONENTS = 200
# 版本不执行业务二进制 --version；此超时仅留给 rpm -qf / Windows 只读查询
VERSION_CMD_TIMEOUT_SEC = 3
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_SEMVER_RE = re.compile(r"(?:^|[/\\._-])v?(\d+\.\d+\.\d+)(?:[/\\._-]|$)")
_NODE_BIN_VER_RE = re.compile(rb"node\.js/v?(\d+\.\d+\.\d+[0-9A-Za-z.+-]*)")
_NODE_INSTALL_VER_RE = re.compile(
    r"(?:Cellar/node|versions/node|node-versions)/v?(\d+\.\d+\.\d+)|(?:^|/)node-v(\d+\.\d+\.\d+)",
    re.I,
)
_PY_BIN_VER_RE = re.compile(r"(?:^|[/\\])python(\d+\.\d+(?:\.\d+)?)(?:\.exe)?$", re.I)
_PY_FRAMEWORK_VER_RE = re.compile(r"Python\d*\.framework/Versions/(\d+\.\d+(?:\.\d+)?)", re.I)
_PY_CELLAR_VER_RE = re.compile(r"Cellar/python@?(\d+\.\d+(?:\.\d+)?)/", re.I)

# 前 8 列与历史 CSV 保持一致，后续为新增信封/属性列
OUTPUT_FIELDS = [
    "本机IP",
    "操作系统",
    "组件类型",
    "组件名称",
    "组件版本",
    "安装路径",
    "端口号",
    "PID",
    "主机名",
    "UUID",
    "系统架构",
    "内核版本",
    "CPU型号",
    "内存容量",
    "IPv4地址",
    "IPv6地址",
    "MAC地址",
    "子网掩码",
    "默认网关",
    "DNS服务器",
    "发布商",
    "安装时间",
    "配置路径",
    "运行时路径",
    "主机类型",
    "采集器版本",
]


class ServiceInfo(object):
    def __init__(
        self,
        name,
        category_id,
        category_name,
        version="",
        install_path="",
        port="",
        pid="null",
        publisher="",
        install_time="",
        config_path="",
        runtime_path="",
        evidence_paths=None,
    ):
        self.name = name
        self.category_id = category_id
        self.category_name = category_name
        self.version = version
        self.install_path = install_path
        self.port = port
        self.pid = pid
        self.publisher = publisher
        self.install_time = install_time
        self.config_path = config_path
        self.runtime_path = runtime_path
        self.evidence_paths = evidence_paths or []


class ServerContext(object):
    def __init__(self, local_ip="", os_name="", components=None, host=None):
        self.local_ip = local_ip
        self.os_name = os_name
        self.components = components if components is not None else []
        self.host = host if host is not None else {}


def resolve_rules_path(explicit=""):
    # type: (str) -> Path
    if explicit:
        return Path(explicit)
    for candidate in DEFAULT_RULES_CANDIDATES:
        if candidate.exists():
            return candidate
    return DEFAULT_RULES_CANDIDATES[0]


def load_rules(rules_path):
    # type: (Path) -> Dict[str, Any]
    if not rules_path.exists():
        return {"categories": {}}

    try:
        size = rules_path.stat().st_size
    except OSError:
        return {"categories": {}}
    if size > MAX_RULES_BYTES:
        raise ValueError("规则文件过大（>{} bytes）".format(MAX_RULES_BYTES))

    content = rules_path.read_text(encoding="utf-8")
    if rules_path.suffix in (".yaml", ".yml"):
        if yaml is None:
            raise RuntimeError("解析 YAML 规则需要安装 PyYAML: pip install pyyaml")
        data = yaml.safe_load(content)
    else:
        data = json.loads(content)

    if "categories" not in data:
        raise ValueError("规则文件格式错误: 缺少 categories 节点")
    return data


def _clip(text, limit=MAX_CSV_CELL, keep_newlines=False):
    # type: (str, int, bool) -> str
    text = text or ""
    if keep_newlines:
        text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    else:
        text = text.replace("\r", " ").replace("\n", " ").strip()
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def _join_unique(items, sep="; ", limit=16):
    # type: (List[str], str, int) -> str
    seen = []  # type: List[str]
    for item in items:
        value = _clip(item, 120)
        if not value or value in seen:
            continue
        seen.append(value)
        if len(seen) >= limit:
            break
    return sep.join(seen)


def _plain_ip(value):
    # type: (str) -> str
    value = (value or "").strip().strip('"').strip("'")
    if "=" in value:
        value = value.split("=", 1)[-1].strip()
    value = value.split("%", 1)[0].strip()
    if not value or value in ("0.0.0.0", "::"):
        return ""
    if _IPV4_RE.match(value):
        return value
    if ":" in value:
        return value
    return ""


def _join_ips(items, limit=16):
    # type: (List[str], int) -> str
    return _join_unique([_plain_ip(item) for item in items], sep="\n", limit=limit)


def _join_lines(items, limit=16):
    # type: (List[str], int) -> str
    return _join_unique(items, sep="\n", limit=limit)


def _first_addr(text):
    # type: (str) -> str
    if not text:
        return ""
    return text.replace("\n", ";").split(";")[0].strip()


def _open_regular_readonly(path):
    # type: (str) -> int
    """只打开普通文件。避开 FIFO/设备导致的阻塞，以及把目录当文件读。"""
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = -1
    try:
        fd = os.open(path, flags)
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            os.close(fd)
            return -1
        return fd
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return -1


def _read_text_limited(path, max_bytes=MAX_FILE_READ):
    # type: (Any, int) -> str
    fd = _open_regular_readonly(str(path))
    if fd < 0:
        return ""
    try:
        data = os.read(fd, max_bytes)
        return data.decode("utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _preexec_low_priority():
    # type: () -> None
    try:
        os.nice(NICE_LEVEL)
    except (OSError, AttributeError):
        pass


def run_cmd(cmd, timeout=CMD_TIMEOUT_SEC, max_output=MAX_CMD_OUTPUT):
    # type: (str, int, int) -> str
    kwargs = {
        "shell": True,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "timeout": timeout,
    }  # type: Dict[str, Any]
    if sys.platform != "win32":
        kwargs["preexec_fn"] = _preexec_low_priority
        kwargs["close_fds"] = True
    try:
        result = subprocess.run(cmd, **kwargs)
        output = (result.stdout or b"") + (result.stderr or b"")
        if max_output and len(output) > max_output:
            output = output[:max_output]
        return output.decode("utf-8", errors="replace").strip()
    except (subprocess.TimeoutExpired, OSError, UnicodeDecodeError, ValueError):
        return ""


def run_cmd_argv(argv, timeout=CMD_TIMEOUT_SEC, max_output=MAX_CMD_OUTPUT):
    # type: (List[str], int, int) -> str
    """不走 shell，只用于 rpm -qf 这类固定参数的只读查询。"""
    if not argv:
        return ""
    kwargs = {
        "shell": False,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "timeout": timeout,
    }  # type: Dict[str, Any]
    if sys.platform != "win32":
        kwargs["preexec_fn"] = _preexec_low_priority
        kwargs["close_fds"] = True
    try:
        result = subprocess.run(argv, **kwargs)
        output = (result.stdout or b"") + (result.stderr or b"")
        if max_output and len(output) > max_output:
            output = output[:max_output]
        return output.decode("utf-8", errors="replace").strip()
    except (subprocess.TimeoutExpired, OSError, UnicodeDecodeError, ValueError):
        return ""


def apply_resource_limits():
    # type: () -> None
    """降低优先级并限制地址空间 / CPU，防止采集把机器拖死。"""
    if sys.platform != "win32":
        try:
            os.nice(NICE_LEVEL)
        except (OSError, AttributeError):
            pass
    if resource is None or sys.platform != "linux":
        return

    def _set(limit_name, value):
        # type: (str, int) -> None
        if not hasattr(resource, limit_name):
            return
        limit = getattr(resource, limit_name)
        try:
            current = resource.getrlimit(limit)
            hard = current[1]
            soft = value if hard <= 0 else min(value, hard)
            resource.setrlimit(limit, (soft, hard if hard > 0 else soft))
        except (ValueError, OSError):
            try:
                resource.setrlimit(limit, (value, value))
            except (ValueError, OSError):
                pass

    _set("RLIMIT_AS", 1024 * 1024 * 1024)
    _set("RLIMIT_CPU", 120)
    _set("RLIMIT_FSIZE", 32 * 1024 * 1024)
    _set("RLIMIT_NOFILE", 512)


class CollectionTimeout(Exception):
    pass


def _watchdog_handler(signum, frame):
    # type: (int, Any) -> None
    raise CollectionTimeout("采集超过 {}s，已停止以免影响业务".format(MAX_RUNTIME_SEC))


def install_watchdog(seconds):
    # type: (int) -> None
    if sys.platform == "win32" or not hasattr(signal, "SIGALRM"):
        return
    try:
        signal.signal(signal.SIGALRM, _watchdog_handler)
        signal.alarm(int(seconds))
    except (OSError, ValueError, AttributeError):
        pass


def clear_watchdog():
    # type: () -> None
    if sys.platform == "win32" or not hasattr(signal, "alarm"):
        return
    try:
        signal.alarm(0)
    except (OSError, ValueError, AttributeError):
        pass


def ensure_logs_dir():
    # type: () -> Path
    return SCRIPT_DIR


def relocate_hs_err_logs():
    # type: () -> None
    """已禁用：采集过程不移动、不创建业务/日志文件。"""
    return


def _prepare_version_cmd(cmd):
    # type: (str) -> str
    return cmd


def get_local_ip():
    # type: () -> str
    """优先用本机网卡地址，避免依赖外网连通性。"""
    host = collect_host_inventory()
    ipv4 = host.get("IPv4地址", "")
    if ipv4:
        return _first_addr(ipv4)
    return host.get("本机IP", "")


def get_os_info():
    # type: () -> str
    if sys.platform == "win32":
        caption = ""
        version = ""
        raw = run_cmd("wmic os get Caption,Version /value", timeout=CMD_TIMEOUT_SEC)
        for line in raw.splitlines():
            if line.startswith("Caption="):
                caption = line.split("=", 1)[-1].strip()
            elif line.startswith("Version="):
                version = line.split("=", 1)[-1].strip()
        return _clip("{} {}".format(caption, version).strip()) or platform.platform()

    os_release = Path("/etc/os-release")
    if os_release.exists():
        info = {}  # type: Dict[str, str]
        for line in _read_text_limited(os_release).splitlines():
            if "=" in line:
                key, val = line.split("=", 1)
                info[key] = val.strip().strip('"')
        name = info.get("PRETTY_NAME") or info.get("NAME", "")
        version = info.get("VERSION_ID", "")
        if name and version and version not in name:
            return _clip("{} {}".format(name, version).strip())
        return _clip(name or version)

    return _clip(run_cmd("uname -sr", timeout=3) or platform.platform())


def _linux_cpu_model():
    # type: () -> str
    """x86 用 model name；飞腾/鲲鹏/龙芯等常见 Hardware、cpu model。"""
    hardware = ""
    cpu_model = ""
    implementer = ""
    part = ""
    for line in _read_text_limited("/proc/cpuinfo").splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key_l = key.strip().lower()
        val = val.strip()
        if not val:
            continue
        if key_l == "model name":
            return val
        if key_l == "hardware":
            hardware = val
        elif key_l == "cpu model":
            cpu_model = val
        elif key_l == "cpu implementer":
            implementer = val
        elif key_l == "cpu part":
            part = val
    if hardware:
        return hardware
    if cpu_model:
        return cpu_model
    if implementer or part:
        return _clip("{} {}".format(implementer, part).strip())
    return platform.processor() or platform.machine() or ""


def _linux_memory():
    # type: () -> str
    for line in _read_text_limited("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:") and ":" in line:
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                kb = int(parts[1])
                gb = kb / 1024.0 / 1024.0
                return "{:.1f} GB".format(gb)
    return ""


def _linux_uuid():
    # type: () -> str
    for path in ("/etc/machine-id", "/sys/class/dmi/id/product_uuid", "/etc/machine-id"):
        value = _read_text_limited(path, 128).strip()
        if value:
            return value.splitlines()[0].strip()
    return ""


def detect_host_kind():
    # type: () -> str
    """区分硬件物理机 / 云服务器 / Docker。只读系统信息，不调云厂商 API。"""
    if sys.platform == "win32":
        blob = " ".join([
            _wmic_value_map(run_cmd("wmic computersystem get Manufacturer,Model /value", timeout=4)).get("Manufacturer", ""),
            _wmic_value_map(run_cmd("wmic computersystem get Manufacturer,Model /value", timeout=4)).get("Model", ""),
            _wmic_value_map(run_cmd("wmic bios get Manufacturer /value", timeout=4)).get("Manufacturer", ""),
        ]).lower()
        if "docker" in blob or "container" in blob:
            return "Docker"
        if any(k in blob for k in (
            "amazon", "google compute", "hyper-v", "vmware",
            "xen", "kvm", "qemu", "bochs", "virtualbox", "parallels", "openstack",
            "alibaba", "tencent", "qcloud", "virtual machine",
        )):
            return "云服务器"
        return "硬件物理机"
    if sys.platform == "linux":
        if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
            return "Docker"
        cgroup = _read_text_limited("/proc/1/cgroup", 8192) + " " + _read_text_limited("/proc/self/cgroup", 8192)
        if re.search(r"docker|kubepods|containerd|lxc|libpod|podman", cgroup, re.I):
            return "Docker"
        envc = (os.environ.get("container") or "").lower()
        if envc in ("docker", "lxc", "podman", "oci", "container"):
            return "Docker"
        virt = (run_cmd("systemd-detect-virt", timeout=2) or "").strip().lower()
        if virt in ("docker", "podman", "lxc", "lxc-libvirt", "container", "openvz", "systemd-nspawn", "wsl"):
            return "Docker"
        vendor = _read_text_limited("/sys/class/dmi/id/sys_vendor", 256)
        product = _read_text_limited("/sys/class/dmi/id/product_name", 256)
        family = _read_text_limited("/sys/class/dmi/id/product_family", 256)
        bios = _read_text_limited("/sys/class/dmi/id/bios_vendor", 256)
        blob = " ".join([vendor, product, family, bios, virt]).lower()
        if any(k in blob for k in (
            "alibaba", "alibabacloud", "amazon", "ec2", "google", "gce", "microsoft",
            "hyper-v", "azure", "tencent", "qcloud", "huawei", "openstack", "ovh",
            "xen", "kvm", "qemu", "vmware", "virtualbox", "bochs", "parallels",
            "bhyve", "digitalocean", "linode", "ucloud", "baidu", "jdcloud",
        )) or virt in ("kvm", "qemu", "vmware", "microsoft", "xen", "oracle", "parallels", "bhyve", "amazon"):
            return "云服务器"
        cpuinfo = _read_text_limited("/proc/cpuinfo", 8192).lower()
        if "hypervisor" in cpuinfo:
            return "云服务器"
        if os.path.isdir("/var/lib/cloud") or os.path.exists("/sys/hypervisor/type"):
            return "云服务器"
        return "硬件物理机"
    blob = " ".join([
        run_cmd("sysctl -n hw.model", timeout=2),
        run_cmd("sysctl -n machdep.cpu.brand_string", timeout=2),
    ]).lower()
    if any(k in blob for k in ("virtual", "vmware", "parallels", "qemu", "kvm")):
        return "云服务器"
    return "硬件物理机"


def _linux_gateway():
    # type: () -> str
    gateways = []  # type: List[str]
    for line in _read_text_limited("/proc/net/route").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        if parts[1] != "00000000":
            continue
        try:
            flags = int(parts[3], 16)
        except ValueError:
            continue
        if not flags & 0x2:
            continue
        try:
            gw = socket.inet_ntoa(struct.pack("<I", int(parts[2], 16)))
        except (ValueError, OSError, struct.error):
            continue
        if gw and gw not in gateways:
            gateways.append(gw)
    return _join_unique(gateways, limit=8)


def _linux_dns():
    # type: () -> str
    servers = []  # type: List[str]
    for line in _read_text_limited("/etc/resolv.conf").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
    return _join_ips(servers, limit=8)


def _iface_ipv4_mask(ifname):
    # type: (str) -> Tuple[str, str]
    if fcntl is None:
        return "", ""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return "", ""
    try:
        ifreq = struct.pack("256s", ifname[:15].encode("utf-8", errors="ignore"))
        try:
            ip = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x8915, ifreq)[20:24])
        except (OSError, IOError):
            ip = ""
        try:
            mask = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x891b, ifreq)[20:24])
        except (OSError, IOError):
            mask = ""
        return ip, mask
    except (OSError, struct.error):
        return "", ""
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _linux_ipv6_by_iface():
    # type: () -> Dict[str, List[str]]
    mapping = {}  # type: Dict[str, List[str]]
    for line in _read_text_limited("/proc/net/if_inet6").splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        raw, _idx, prefix, _scope, _flags, iface = parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
        if iface == "lo":
            continue
        try:
            groups = [raw[i:i + 4] for i in range(0, 32, 4)]
            addr = ":".join(groups)
            compressed = socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, addr))
            item = compressed
        except (OSError, ValueError):
            continue
        mapping.setdefault(iface, []).append(item)
    return mapping


def _collect_network_linux():
    # type: () -> Dict[str, str]
    ipv4s = []  # type: List[str]
    ipv6s = []  # type: List[str]
    macs = []  # type: List[str]
    masks = []  # type: List[str]
    net_root = Path("/sys/class/net")
    ipv6_map = _linux_ipv6_by_iface()
    if net_root.exists():
        try:
            ifaces = sorted(net_root.iterdir())
        except OSError:
            ifaces = []
        for iface in ifaces[:64]:
            name = iface.name
            if name == "lo" or name.startswith("veth") or name.startswith("cali"):
                continue
            mac = _read_text_limited(iface / "address", 64).strip()
            if mac and mac != "00:00:00:00:00:00":
                macs.append(mac)
            ip, mask = _iface_ipv4_mask(name)
            if ip:
                ipv4s.append(ip)
            if mask:
                masks.append(mask)
            for addr in ipv6_map.get(name, []):
                ipv6s.append(addr.split("/")[0])
    return {
        "IPv4地址": _join_ips(ipv4s, limit=12),
        "IPv6地址": _join_ips(ipv6s, limit=12),
        "MAC地址": _join_lines(macs, limit=12),
        "子网掩码": _join_ips(masks, limit=12),
        "默认网关": _linux_gateway(),
        "DNS服务器": _linux_dns(),
    }


def _collect_network_posix():
    # type: () -> Dict[str, str]
    ipv4s = []  # type: List[str]
    masks = []  # type: List[str]
    macs = []  # type: List[str]
    raw = run_cmd("ifconfig -a", timeout=4)
    current = ""
    for line in raw.splitlines():
        if line and not line.startswith("\t") and not line.startswith(" ") and ":" in line:
            current = line.split(":", 1)[0].strip()
            continue
        if current in ("lo", "lo0") or current.startswith("veth"):
            continue
        stripped = line.strip()
        if stripped.startswith("ether ") or stripped.startswith("lladdr "):
            mac = stripped.split()[1]
            if mac:
                macs.append(mac)
        elif stripped.startswith("inet ") and "inet6" not in stripped:
            parts = stripped.split()
            if len(parts) >= 2:
                ip = parts[1]
                if ip and not ip.startswith("127."):
                    ipv4s.append(ip)
            if "netmask" in parts:
                try:
                    idx = parts.index("netmask")
                    hexmask = parts[idx + 1]
                    if hexmask.startswith("0x"):
                        value = int(hexmask, 16)
                        mask = socket.inet_ntoa(struct.pack("!I", value))
                        masks.append(mask)
                except (ValueError, IndexError, OSError, struct.error):
                    pass
    if hasattr(socket, "if_nameindex") and not ipv4s:
        try:
            for _idx, name in socket.if_nameindex():
                if name in ("lo", "lo0"):
                    continue
                ip, mask = _iface_ipv4_mask(name)
                if ip:
                    ipv4s.append(ip)
                if mask:
                    masks.append(mask)
        except OSError:
            pass
    gw = run_cmd("route -n get default 2>/dev/null | awk '/gateway:/{print $2; exit}'", timeout=3)
    return {
        "IPv4地址": _join_ips(ipv4s, limit=12),
        "IPv6地址": "",
        "MAC地址": _join_lines(macs, limit=12),
        "子网掩码": _join_ips(masks, limit=12),
        "默认网关": _clip(gw),
        "DNS服务器": _linux_dns(),
    }


def _wmic_value_map(raw):
    # type: (str) -> Dict[str, str]
    values = {}  # type: Dict[str, str]
    for line in raw.splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            values[key.strip()] = val.strip()
    return values


def _collect_network_windows():
    # type: () -> Dict[str, str]
    raw = run_cmd(
        "wmic nicconfig where IPEnabled=true get MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder /value",
        timeout=5,
    )
    ipv4s = []  # type: List[str]
    ipv6s = []  # type: List[str]
    macs = []  # type: List[str]
    masks = []  # type: List[str]
    gws = []  # type: List[str]
    dns = []  # type: List[str]
    current = {}  # type: Dict[str, str]
    blocks = []  # type: List[Dict[str, str]]
    for line in raw.splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            current[key.strip()] = val.strip()
    if current:
        blocks.append(current)
    for block in blocks[:16]:
        mac = block.get("MACAddress", "")
        if mac:
            macs.append(mac)
        for field, bucket in (
            ("IPAddress", None),
            ("IPSubnet", masks),
            ("DefaultIPGateway", gws),
            ("DNSServerSearchOrder", dns),
        ):
            val = block.get(field, "").strip("{}")
            for item in val.replace("{", "").replace("}", "").split(","):
                item = item.strip().strip('"')
                if not item:
                    continue
                if field == "IPAddress":
                    if ":" in item:
                        ipv6s.append(item)
                    else:
                        ipv4s.append(item)
                elif bucket is not None:
                    bucket.append(item)
    return {
        "IPv4地址": _join_ips(ipv4s),
        "IPv6地址": _join_ips(ipv6s),
        "MAC地址": _join_lines(macs),
        "子网掩码": _join_ips(masks),
        "默认网关": _join_unique(gws, limit=8),
        "DNS服务器": _join_ips(dns, limit=8),
    }


_HOST_CACHE = {}  # type: Dict[str, str]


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


def collect_host_inventory():
    # type: () -> Dict[str, str]
    if _HOST_CACHE:
        return _HOST_CACHE

    hostname = ""
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = platform.node()

    arch = platform.machine() or ""
    hardware_arch = arch
    kernel = platform.release() or ""
    try:
        os_name = get_os_info()
    except Exception:
        os_name = platform.platform()
    cpu = ""
    memory = ""
    uuid = ""
    net = {
        "IPv4地址": "",
        "IPv6地址": "",
        "MAC地址": "",
        "子网掩码": "",
        "默认网关": "",
        "DNS服务器": "",
    }  # type: Dict[str, str]

    try:
        if sys.platform == "win32":
            cpu_meta = _wmic_value_map(run_cmd("wmic cpu get Name,Architecture /value", timeout=4))
            cpu = cpu_meta.get('Name', '')
            hardware_arch = {'0': 'x86', '5': 'arm', '6': 'ia64', '9': 'amd64', '12': 'arm64'}.get(cpu_meta.get('Architecture'), '') or os.environ.get('PROCESSOR_ARCHITEW6432') or os.environ.get('PROCESSOR_ARCHITECTURE') or hardware_arch
            mem_raw = _wmic_value_map(run_cmd("wmic computersystem get TotalPhysicalMemory /value", timeout=4)).get(
                "TotalPhysicalMemory", ""
            )
            if mem_raw.isdigit():
                memory = "{:.1f} GB".format(int(mem_raw) / (1024.0 ** 3))
            uuid = _wmic_value_map(run_cmd("wmic csproduct get UUID /value", timeout=4)).get("UUID", "")
            net = _collect_network_windows()
            arch = _wmic_value_map(run_cmd("wmic os get OSArchitecture /value", timeout=4)).get("OSArchitecture", "") or arch
        elif sys.platform == "linux":
            cpu = _linux_cpu_model()
            memory = _linux_memory()
            uuid = _linux_uuid()
            net = _collect_network_linux()
            if not kernel:
                kernel = run_cmd("uname -r", timeout=2)
        else:
            if sys.platform == 'darwin' and run_cmd('sysctl -n hw.optional.arm64', timeout=2).strip() == '1':
                hardware_arch = 'arm64'
            cpu = run_cmd("sysctl -n machdep.cpu.brand_string", timeout=2) or platform.processor()
            mem_raw = run_cmd("sysctl -n hw.memsize", timeout=2)
            if mem_raw.isdigit():
                memory = "{:.1f} GB".format(int(mem_raw) / (1024.0 ** 3))
            uuid = run_cmd("sysctl -n kern.uuid", timeout=2)
            net = _collect_network_posix()
            if not kernel:
                kernel = run_cmd("uname -r", timeout=2)
    except Exception:
        pass

    host_kind = "硬件物理机"
    try:
        host_kind = detect_host_kind() or host_kind
    except Exception:
        pass

    primary_ip = ""
    ipv4_field = net.get("IPv4地址", "")
    if ipv4_field:
        first = _first_addr(ipv4_field)
        if "=" in first:
            first = first.split("=", 1)[-1]
        primary_ip = first
    if not primary_ip:
        pass
    if primary_ip and not net.get("IPv4地址"):
        net["IPv4地址"] = primary_ip

    _HOST_CACHE.update({
        "本机IP": _clip(primary_ip),
        "操作系统": _clip(os_name),
        "主机名": _clip(hostname),
        "UUID": _clip(uuid),
        "系统架构": normalize_architecture(hardware_arch or arch),
        "内核版本": _clip(kernel),
        "CPU型号": _clip(cpu),
        "内存容量": _clip(memory),
        "IPv4地址": _clip(net.get("IPv4地址", ""), keep_newlines=True),
        "IPv6地址": _clip(net.get("IPv6地址", ""), keep_newlines=True),
        "MAC地址": _clip(net.get("MAC地址", ""), keep_newlines=True),
        "子网掩码": _clip(net.get("子网掩码", ""), keep_newlines=True),
        "默认网关": _clip(net.get("默认网关", "")),
        "DNS服务器": _clip(net.get("DNS服务器", ""), keep_newlines=True),
        "主机类型": host_kind,
    })
    return _HOST_CACHE


# ---------------------------------------------------------------------------
# Docker 与容器运行环境探测及 Namespace 穿透
# ---------------------------------------------------------------------------

_CONTAINER_CGROUP_PATTERNS = [
    re.compile(r'/(?:docker|cri-containerd|crio|libpod)-([0-9a-fA-F]{12,64})\.scope'),
    re.compile(r'/(?:docker|containers|libpod|podman)/([0-9a-fA-F]{12,64})'),
    re.compile(r'/kubepods/[^/\n]+/pod[^/\n]+/([0-9a-fA-F]{12,64})'),
    re.compile(r'/kubepods\.slice/[^/\n]+/cri-containerd-([0-9a-fA-F]{12,64})\.scope'),
    re.compile(r'[^0-9a-fA-F]([0-9a-fA-F]{64})\b'),
]

_PROCESS_BY_PID = {}  # type: Dict[str, Dict[str, Any]]
_PROC_CONTAINER_CACHE = {}  # type: Dict[str, Dict[str, Any]]
_CONTAINER_NET_INODES_CACHE = {}  # type: Dict[str, Dict[str, int]]


class ContainerInfo(object):
    """Docker / OCI 容器元数据结构"""
    def __init__(self, container_id, name="", image="", created="", status="", state="",
                 host_pid="", command="", ports=None, labels=None):
        self.id = container_id or ""
        self.short_id = self.id[:12] if len(self.id) >= 12 else self.id
        self.name = (name or "").lstrip("/")
        self.image = image or ""
        self.created = created or ""
        self.status = status or ""
        self.state = state or ""
        self.host_pid = str(host_pid or "")
        self.command = command or ""
        self.ports = ports or []
        self.labels = labels or {}
        self.port_mappings = {}  # type: Dict[int, int]
        self.internal_ports = set()  # type: Set[int]
        self.host_ports = set()  # type: Set[int]
        self.formatted_ports = ""


def _version_from_container_image(image_str):
    # type: (str) -> str
    """从容器镜像 tag 中提取语义版本号（如 redis:7.2.4-alpine -> 7.2.4）。"""
    if not image_str or ":" not in image_str:
        return ""
    tag = image_str.split(":")[-1].split("@")[0].strip()
    if not tag or tag.lower() in ("latest", "main", "master", "dev", "test"):
        return ""
    m = re.search(r"v?([0-9]+(?:\.[0-9]+)+[\w.-]*)", tag)
    if m:
        v = m.group(1).rstrip("._-")
        v = re.sub(r"-(?:alpine|bullseye|bookworm|buster|debian|slim|management|jammy|focal)[\w.-]*$", "", v, flags=re.I)
        return v
    return tag


def _extract_container_id_from_cgroup(cgroup_text):
    # type: (str) -> str
    """从 /proc/<pid>/cgroup 解析容器 ID (支持 cgroup v1 与 v2，涵盖 docker, containerd, k8s, podman)。"""
    if not cgroup_text:
        return ""
    for pat in _CONTAINER_CGROUP_PATTERNS:
        m = pat.search(cgroup_text)
        if m:
            return m.group(1)
    return ""


def _extract_nspid_from_status(status_text):
    # type: (str) -> str
    """从 /proc/<pid>/status 的 NSpid 提取容器内部 PID。"""
    if not status_text:
        return ""
    for line in status_text.splitlines():
        if line.startswith("NSpid:"):
            parts = line.split()[1:]
            if len(parts) > 1:
                return parts[-1].strip()
    return ""


def _query_docker_socket(sock_path, path="/containers/json", timeout=1.5):
    # type: (str, str, float) -> Optional[Any]
    """通过 Unix Domain Socket 使用标准库直连 Docker Engine API。"""
    if not hasattr(socket, "AF_UNIX") or not os.path.exists(sock_path):
        return None
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(sock_path)
        req = ("GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").encode("latin1")
        s.sendall(req)
        buf = b""
        while True:
            chunk = s.recv(8192)
            if not chunk:
                break
            buf += chunk
        s.close()
        if not buf:
            return None
        parts = buf.split(b"\r\n\r\n", 1)
        header_raw = parts[0].decode("latin1", errors="replace")
        body_raw = parts[1] if len(parts) > 1 else b""
        headers = header_raw.splitlines()
        status_line = headers[0] if headers else ""
        if " 200 " not in status_line:
            return None
        is_chunked = any("chunked" in h.lower() for h in headers)
        if is_chunked:
            data = b""
            offset = 0
            while offset < len(body_raw):
                nl = body_raw.find(b"\r\n", offset)
                if nl < 0:
                    break
                hex_len = body_raw[offset:nl].strip()
                if not hex_len:
                    break
                try:
                    c_len = int(hex_len, 16)
                except ValueError:
                    break
                if c_len == 0:
                    break
                start = nl + 2
                data += body_raw[start:start + c_len]
                offset = start + c_len + 2
            body_raw = data
        return json.loads(body_raw.decode("utf-8", errors="replace"))
    except Exception:
        return None


class DockerManager(object):
    """Docker 容器管理器：负责探测容器元数据与非 Linux 容器内进程发现。"""
    def __init__(self):
        self.containers = {}  # type: Dict[str, ContainerInfo]
        self.containers_by_name = {}  # type: Dict[str, ContainerInfo]
        self.containers_by_pid = {}  # type: Dict[str, ContainerInfo]
        self.discovered = False
        self.socket_path = ""
        self.method = "none"

    def get_container(self, cid_or_name):
        # type: (str) -> Optional[ContainerInfo]
        if not cid_or_name:
            return None
        if cid_or_name in self.containers:
            return self.containers[cid_or_name]
        short = cid_or_name[:12]
        if short in self.containers:
            return self.containers[short]
        if cid_or_name in self.containers_by_name:
            return self.containers_by_name[cid_or_name]
        return None

    def discover(self):
        # type: () -> bool
        if self.discovered:
            return bool(self.containers)
        self.discovered = True

        candidates = [
            "/var/run/docker.sock",
            "/run/docker.sock",
            str(Path.home() / ".docker" / "run" / "docker.sock"),
        ]
        for sock_path in candidates:
            if os.path.exists(sock_path):
                raw = _query_docker_socket(sock_path, "/containers/json", timeout=2.0)
                if isinstance(raw, list):
                    self.socket_path = sock_path
                    self.method = "socket"
                    self._parse_socket_containers(raw)
                    return bool(self.containers)

        # 命令行降级：docker ps
        cli_items = self._query_cli_containers()
        if cli_items:
            self.method = "cli"
            self._parse_cli_containers(cli_items)
            return bool(self.containers)

        return False

    def _parse_socket_containers(self, raw_items):
        for item in raw_items:
            cid = item.get("Id", "")
            names = item.get("Names") or []
            cname = names[0].lstrip("/") if names else cid[:12]
            image = item.get("Image", "")
            created_ts = item.get("Created")
            created = ""
            if created_ts:
                try:
                    created = datetime.fromtimestamp(int(created_ts)).strftime("%Y-%m-%d %H:%M:%S")
                except (ValueError, OSError, OverflowError):
                    created = str(created_ts)
            status = item.get("Status", "")
            state = item.get("State", "")
            command = item.get("Command", "")
            cinfo = ContainerInfo(
                container_id=cid,
                name=cname,
                image=image,
                created=created,
                status=status,
                state=state,
                command=command,
                ports=item.get("Ports") or [],
                labels=item.get("Labels") or {},
            )
            port_strs = []
            for p in cinfo.ports:
                priv = p.get("PrivatePort")
                pub = p.get("PublicPort")
                if priv:
                    cinfo.internal_ports.add(priv)
                if pub:
                    cinfo.host_ports.add(pub)
                    if priv:
                        cinfo.port_mappings[priv] = pub
                        port_strs.append(str(pub))
                        port_strs.append(str(priv))
                elif priv:
                    port_strs.append(str(priv))
            dedup_ports = []
            for p_num in port_strs:
                if p_num not in dedup_ports:
                    dedup_ports.append(p_num)
            cinfo.formatted_ports = ",".join(dedup_ports)

            if len(self.containers) < 30 and self.socket_path:
                inspect_raw = _query_docker_socket(self.socket_path, "/containers/{}/json".format(cid), timeout=1.0)
                if isinstance(inspect_raw, dict):
                    st = inspect_raw.get("State") or {}
                    pid = str(st.get("Pid", ""))
                    if pid and pid != "0":
                        cinfo.host_pid = pid
                        self.containers_by_pid[pid] = cinfo

            self.containers[cid] = cinfo
            self.containers[cinfo.short_id] = cinfo
            if cname:
                self.containers_by_name[cname] = cinfo

    def _query_cli_containers(self):
        output = run_cmd("docker ps --no-trunc --format '{{json .}}'", timeout=3)
        if not output:
            return []
        items = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except (ValueError, TypeError):
                continue
        return items

    def _parse_cli_containers(self, cli_items):
        for item in cli_items:
            cid = item.get("ID", "")
            cname = (item.get("Names") or "").lstrip("/") or cid[:12]
            image = item.get("Image", "")
            created = item.get("CreatedAt", "")
            status = item.get("Status", "")
            state = item.get("State", "")
            command = item.get("Command", "")
            raw_ports = item.get("Ports", "")
            cinfo = ContainerInfo(
                container_id=cid,
                name=cname,
                image=image,
                created=created,
                status=status,
                state=state,
                command=command,
            )
            port_strs = []
            for part in raw_ports.split(","):
                part = part.strip()
                m = re.search(r"(?:(\d+)->)?(\d+)/(?:tcp|udp)", part)
                if m:
                    host_p = int(m.group(1)) if m.group(1) else None
                    int_p = int(m.group(2))
                    cinfo.internal_ports.add(int_p)
                    if host_p:
                        cinfo.host_ports.add(host_p)
                        cinfo.port_mappings[int_p] = host_p
                        port_strs.append(str(host_p))
                        port_strs.append(str(int_p))
                    else:
                        port_strs.append(str(int_p))
            dedup_ports = []
            for p_num in port_strs:
                if p_num not in dedup_ports:
                    dedup_ports.append(p_num)
            cinfo.formatted_ports = ",".join(dedup_ports)

            self.containers[cid] = cinfo
            self.containers[cinfo.short_id] = cinfo
            if cname:
                self.containers_by_name[cname] = cinfo

    def get_container_top(self, cid):
        # type: (str) -> List[Dict[str, str]]
        """在无法直接读宿主 /proc 时（如 macOS Docker Desktop），通过 API/CLI 发现容器内进程。"""
        results = []
        if self.socket_path:
            top_raw = _query_docker_socket(self.socket_path, "/containers/{}/top".format(cid), timeout=1.5)
            if isinstance(top_raw, dict):
                titles = [t.upper() for t in (top_raw.get("Titles") or [])]
                procs = top_raw.get("Processes") or []
                pid_idx = titles.index("PID") if "PID" in titles else 1
                cmd_idx = titles.index("CMD") if "CMD" in titles else (titles.index("COMMAND") if "COMMAND" in titles else -1)
                for p in procs:
                    if len(p) > pid_idx:
                        pid = p[pid_idx].strip()
                        cmd = p[cmd_idx].strip() if cmd_idx >= 0 and len(p) > cmd_idx else ""
                        results.append({"pid": pid, "cmdline": cmd, "container_pid": "1"})
                return results

        out = run_cmd("docker top {}".format(cid), timeout=2)
        lines = out.splitlines()
        if len(lines) > 1:
            header = lines[0].upper().split()
            pid_idx = header.index("PID") if "PID" in header else 1
            cmd_idx = header.index("CMD") if "CMD" in header else (header.index("COMMAND") if "COMMAND" in header else -1)
            for line in lines[1:]:
                parts = line.split(None, len(header) - 1)
                if len(parts) > pid_idx:
                    pid = parts[pid_idx].strip()
                    cmd = parts[cmd_idx].strip() if cmd_idx >= 0 and len(parts) > cmd_idx else ""
                    results.append({"pid": pid, "cmdline": cmd, "container_pid": "1"})
        return results


def _get_container_listen_inodes(pid):
    # type: (str) -> Dict[str, int]
    """读取指定容器进程所在的网络命名空间套接字监听表 (/proc/<pid>/net/tcp 及 tcp6)。"""
    if not pid or sys.platform != "linux":
        return {}
    if pid in _CONTAINER_NET_INODES_CACHE:
        return _CONTAINER_NET_INODES_CACHE[pid]

    inode_ports = {}  # type: Dict[str, int]
    for tcp_file in ("/proc/{}/net/tcp".format(pid), "/proc/{}/net/tcp6".format(pid)):
        p = Path(tcp_file)
        if not p.exists():
            continue
        try:
            text = _read_text_limited(p, 256 * 1024)
            for line in text.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 10:
                    continue
                if parts[3] != "0A":
                    continue
                local_addr = parts[1]
                inode = parts[9]
                if ":" not in local_addr:
                    continue
                port_hex = local_addr.split(":")[1]
                inode_ports[inode] = _hex_port_to_int(port_hex)
        except (OSError, IOError, ValueError):
            continue
    _CONTAINER_NET_INODES_CACHE[pid] = inode_ports
    return inode_ports


def enrich_processes_with_containers(processes, docker_mgr=None):
    # type: (List[Dict[str, Any]], Optional[DockerManager]) -> None
    """结合 cgroup 与 DockerManager，为进程附加容器属性；在 macOS 等环境下补充容器内进程。"""
    global _PROCESS_BY_PID
    if sys.platform == "linux":
        for proc in processes:
            pid = proc.get("pid", "")
            if not pid or not pid.isdigit():
                continue
            if pid in _PROC_CONTAINER_CACHE:
                proc.update(_PROC_CONTAINER_CACHE[pid])
                continue

            cgroup_path = Path("/proc/{}/cgroup".format(pid))
            if not cgroup_path.exists():
                continue
            cgroup_text = _read_text_limited(cgroup_path, 2048)
            cid = _extract_container_id_from_cgroup(cgroup_text)
            if not cid:
                _PROC_CONTAINER_CACHE[pid] = {"is_container": False}
                continue

            status_path = Path("/proc/{}/status".format(pid))
            status_text = _read_text_limited(status_path, 2048) if status_path.exists() else ""
            cpid = _extract_nspid_from_status(status_text)

            cinfo = docker_mgr.get_container(cid) if docker_mgr else None
            cname = cinfo.name if cinfo else ("container:" + cid[:12])
            cimage = cinfo.image if cinfo else ""

            cont_dict = {
                "is_container": True,
                "container_id": cid,
                "container_name": cname,
                "container_image": cimage,
                "container_pid": cpid,
                "container_obj": cinfo,
            }
            proc.update(cont_dict)
            _PROC_CONTAINER_CACHE[pid] = cont_dict

    elif docker_mgr and docker_mgr.containers:
        existing_pids = set(p.get("pid") for p in processes if p.get("pid"))
        for cid, cinfo in docker_mgr.containers.items():
            if len(cid) < 12:
                continue
            top_procs = docker_mgr.get_container_top(cinfo.id or cid)
            for tp in top_procs:
                tp_pid = tp.get("pid", "")
                if tp_pid and tp_pid not in existing_pids:
                    proc_dict = {
                        "pid": tp_pid,
                        "cmdline": tp.get("cmdline", ""),
                        "is_container": True,
                        "container_id": cinfo.id,
                        "container_name": cinfo.name,
                        "container_image": cinfo.image,
                        "container_pid": tp.get("container_pid", "1"),
                        "container_obj": cinfo,
                    }
                    processes.append(proc_dict)
                    existing_pids.add(tp_pid)

    _PROCESS_BY_PID = {p["pid"]: p for p in processes if p.get("pid")}


def get_process_list_from_proc():
    # type: () -> List[Dict[str, str]]
    """通过 /proc 采集进程列表，Linux 上比 ps 更完整可靠。"""
    processes = []  # type: List[Dict[str, str]]
    proc_root = Path("/proc")
    if not proc_root.exists():
        return processes

    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return processes

    scanned = 0
    for entry in entries:
        if scanned >= MAX_PROCESSES:
            break
        if not entry.name.isdigit():
            continue
        scanned += 1
        if scanned % 400 == 0:
            time.sleep(0)
        pid = entry.name
        cmdline_path = entry / "cmdline"
        try:
            raw = b""
            with open(str(cmdline_path), "rb") as handle:
                raw = handle.read(8192)
            cmdline = raw.replace(b"\0", b" ").decode("utf-8", errors="replace").strip()
            if not cmdline:
                cmdline = _read_text_limited(entry / "comm", 256).strip()
            if cmdline:
                processes.append({"pid": pid, "cmdline": cmdline})
        except (OSError, IOError, UnicodeDecodeError):
            continue
    return processes


def _win_query_image_path(pid):
    # type: (str) -> str
    if sys.platform != "win32":
        return ""
    try:
        import ctypes
        from ctypes import wintypes
        pid_i = int(pid)
    except (ImportError, TypeError, ValueError):
        return ""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid_i)
        if not handle:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buf))
            ok = kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size))
            if ok:
                return buf.value
        finally:
            kernel32.CloseHandle(handle)
    except (OSError, AttributeError, TypeError):
        return ""
    return ""


def _get_windows_process_list():
    # type: () -> List[Dict[str, str]]
    processes = []  # type: List[Dict[str, str]]
    output = run_cmd(
        "wmic process get ProcessId,CommandLine,ExecutablePath /format:csv",
        timeout=8,
        max_output=MAX_PS_OUTPUT,
    )
    text = (output or "").lstrip("\ufeff")
    if text:
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            if len(processes) >= MAX_PROCESSES:
                break
            mapped = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            pid = mapped.get("processid") or mapped.get("process id") or ""
            if not pid.isdigit():
                continue
            exe = mapped.get("executablepath") or mapped.get("executable path") or ""
            cmdline = mapped.get("commandline") or mapped.get("command line") or exe
            if exe:
                _PROCESS_EXE_CACHE[pid] = exe
            processes.append({"pid": pid, "cmdline": cmdline, "exe": exe})
    if not processes:
        output = run_cmd("wmic process get ProcessId,CommandLine /format:csv", timeout=6)
        for line in output.splitlines()[1:]:
            parts = line.rsplit(",", 2)
            if len(parts) >= 2:
                pid = parts[-1].strip()
                processes.append({"cmdline": parts[-2], "pid": pid, "exe": ""})
            if len(processes) >= MAX_PROCESSES:
                break
    for proc in processes:
        if proc.get("exe"):
            continue
        exe = _win_query_image_path(proc.get("pid", ""))
        if exe:
            proc["exe"] = exe
            _PROCESS_EXE_CACHE[proc["pid"]] = exe
    return processes


def get_process_list(docker_mgr=None):
    # type: (Optional[DockerManager]) -> List[Dict[str, Any]]
    processes = []  # type: List[Dict[str, Any]]
    if sys.platform == "win32":
        processes = _get_windows_process_list()
    elif sys.platform == "linux":
        processes = get_process_list_from_proc()
        if not processes:
            output = run_cmd("ps -eo pid=,args=", timeout=6, max_output=MAX_PS_OUTPUT)
            if not output:
                output = run_cmd("ps aux", timeout=6, max_output=MAX_PS_OUTPUT)
            for line in output.splitlines():
                line = line.strip()
                if not line or line.lower().startswith("pid"):
                    continue
                parts = line.split(None, 1)
                pid = parts[0] if parts else ""
                if not pid.isdigit():
                    continue
                cmdline = parts[1] if len(parts) > 1 else ""
                processes.append({"pid": pid, "cmdline": cmdline})
                if len(processes) >= MAX_PROCESSES:
                    break
    else:
        output = run_cmd("ps -eo pid=,args=", timeout=6, max_output=MAX_PS_OUTPUT)
        if not output:
            output = run_cmd("ps aux", timeout=6, max_output=MAX_PS_OUTPUT)
        for line in output.splitlines():
            line = line.strip()
            if not line or line.lower().startswith("pid"):
                continue
            parts = line.split(None, 1)
            pid = parts[0] if parts else ""
            if not pid.isdigit():
                continue
            cmdline = parts[1] if len(parts) > 1 else ""
            processes.append({"pid": pid, "cmdline": cmdline})
            if len(processes) >= MAX_PROCESSES:
                break

    enrich_processes_with_containers(processes, docker_mgr)
    return processes


def _add_pid_port(pid_ports, pid, port):
    # type: (Dict[str, List[int]], str, int) -> None
    if not pid or port <= 0:
        return
    ports = pid_ports.setdefault(pid, [])
    if port not in ports:
        ports.append(port)


def _hex_port_to_int(hex_port):
    # type: (str) -> int
    return int(hex_port, 16)


def _get_listen_inodes():
    # type: () -> Dict[str, int]
    """只读 /proc/net/tcp(6) 的 LISTEN 表，不扫进程 fd。"""
    inode_ports = {}  # type: Dict[str, int]
    for tcp_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        tcp_path = Path(tcp_file)
        if not tcp_path.exists():
            continue
        try:
            for line in _read_text_limited(tcp_path, 256 * 1024).splitlines()[1:]:
                parts = line.split()
                if len(parts) < 10:
                    continue
                if parts[3] != "0A":
                    continue
                local_addr = parts[1]
                inode = parts[9]
                if ":" not in local_addr:
                    continue
                port_hex = local_addr.split(":")[1]
                inode_ports[inode] = _hex_port_to_int(port_hex)
        except (OSError, IOError, ValueError):
            continue
    return inode_ports


_LISTEN_INODES = None  # type: Optional[Dict[str, int]]
_FD_READS_USED = 0


def ports_for_pids(pids):
    # type: (List[str]) -> Dict[str, List[int]]
    """仅对规则命中的 PID 做 readlink，避免扫全机 fd。支持穿透容器网络命名空间。"""
    global _LISTEN_INODES, _FD_READS_USED, _PROCESS_BY_PID
    pid_ports = {}  # type: Dict[str, List[int]]
    if sys.platform == "win32" or not pids:
        return pid_ports
    if _LISTEN_INODES is None:
        _LISTEN_INODES = _get_listen_inodes()
    host_inodes = _LISTEN_INODES or {}

    for pid in pids:
        if not pid or _FD_READS_USED >= MAX_FD_TOTAL:
            break
        proc_obj = _PROCESS_BY_PID.get(pid)
        is_container = bool(proc_obj and proc_obj.get("is_container"))
        cinfo = proc_obj.get("container_obj") if proc_obj else None

        if is_container:
            curr_inode_ports = _get_container_listen_inodes(pid)
        else:
            curr_inode_ports = host_inodes

        fd_dir = Path("/proc/{}/fd".format(pid))
        if fd_dir.exists():
            try:
                fds = list(fd_dir.iterdir())
            except OSError:
                fds = []
            for fd in fds[:MAX_FD_PER_PROC]:
                if _FD_READS_USED >= MAX_FD_TOTAL:
                    break
                _FD_READS_USED += 1
                try:
                    link = os.readlink(str(fd))
                except OSError:
                    continue
                if not link.startswith("socket:["):
                    continue
                inode = link[8:-1]
                port = curr_inode_ports.get(inode)
                if port is not None:
                    if cinfo and cinfo.port_mappings.get(port):
                        _add_pid_port(pid_ports, pid, cinfo.port_mappings[port])
                    _add_pid_port(pid_ports, pid, port)

        # 容器端口兜底：若只读 fd 未扫出，使用容器元数据已映射/暴露的端口
        if is_container and pid not in pid_ports and cinfo:
            for p in cinfo.host_ports:
                _add_pid_port(pid_ports, pid, p)
            for p in cinfo.internal_ports:
                _add_pid_port(pid_ports, pid, p)

    return pid_ports


def _get_listening_ports_from_proc():
    # type: () -> Dict[str, List[int]]
    return {}


def _parse_ss_or_netstat_output(output):
    # type: (str) -> Dict[str, List[int]]
    pid_ports = {}  # type: Dict[str, List[int]]
    for line in output.splitlines():
        if "LISTEN" not in line.upper():
            continue

        port = None
        port_m = re.search(r":(\d+)(?:\s|$)", line)
        if port_m:
            port = int(port_m.group(1))

        pids = re.findall(r"pid=(\d+)", line)
        if not pids:
            pids = re.findall(r"LISTEN\s+(\d+)/", line, re.I)
        if not pids:
            pids = re.findall(r"/(\d+)/", line)

        if port is not None:
            for pid in pids:
                _add_pid_port(pid_ports, pid, port)
    return pid_ports


def get_listening_ports():
    # type: () -> Dict[str, List[int]]
    pid_ports = {}  # type: Dict[str, List[int]]

    if sys.platform == "win32":
        output = run_cmd("netstat -ano")
        for line in output.splitlines():
            m = re.search(r"TCP\s+\S+:(\d+)\s+\S+\s+LISTENING\s+(\d+)", line, re.I)
            if m:
                _add_pid_port(pid_ports, m.group(2), int(m.group(1)))
        return pid_ports

    if sys.platform == "darwin":
        output = run_cmd("lsof -nP -iTCP -sTCP:LISTEN")
        for line in output.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 9:
                continue
            pid = parts[1]
            name_addr = parts[8]
            port_m = re.search(r":(\d+)$", name_addr)
            if port_m:
                _add_pid_port(pid_ports, pid, int(port_m.group(1)))
        return pid_ports

    # Linux：不执行 ss/netstat。端口只在YAML命中的PID上通过fd只读关联。
    if sys.platform == "linux":
        return pid_ports

    output = run_cmd("ss -tlnp 2>/dev/null")
    if output:
        pid_ports = _parse_ss_or_netstat_output(output)

    if not pid_ports:
        output = run_cmd("netstat -tlnp 2>/dev/null")
        if output:
            pid_ports = _parse_ss_or_netstat_output(output)

    return pid_ports


def resolve_binary_path(name, pid=""):
    # type: (str, str) -> str
    """解析二进制路径。

    注意: 仅当 /proc/<pid>/exe 的基名与请求名同类时才采用，
    避免对 catalina.sh 等请求误返回 java 宿主路径。
    """
    want = Path(name).name.lower() if name else ""
    if want.endswith(".sh"):
        want_base = want[:-3]
    else:
        want_base = want

    if pid and sys.platform != "win32":
        exe_path = get_process_exe_path(pid)
        if exe_path:
            exe_name = Path(exe_path).name.lower()
            if exe_name == want or exe_name == want_base or want_base in _service_name_variants(exe_name):
                return exe_path

    found = _safe_which(name)
    if found:
        return found

    return ""


_SAFE_BIN_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]+$")


def _preferred_bin_dirs():
    # type: () -> List[str]
    """Homebrew / 用户 bin。IDE 启动时 PATH 经常不含这些目录。"""
    home = os.path.expanduser("~")
    dirs = [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/opt/homebrew/sbin",
        "/usr/local/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/local/go/bin",
        "/usr/lib/golang/bin",
        "/usr/share/dotnet",
    ]
    if home and home not in (".", "/"):
        dirs.extend([
            os.path.join(home, ".local", "bin"),
            os.path.join(home, ".npm-global", "bin"),
        ])
        if sys.platform == "win32":
            dirs.extend([
                os.path.join(home, "AppData", "Roaming", "npm"),
                os.path.join(home, "AppData", "Local", "Programs", "Git", "cmd"),
            ])
    if sys.platform == "win32":
        dirs.extend([
            r"C:\Program Files\Git\cmd",
            r"C:\Program Files\nodejs",
            r"C:\Program Files\Go\bin",
            r"C:\Program Files\dotnet",
            r"C:\php",
            r"C:\Program Files\PHP",
        ])
    seen = set()  # type: Set[str]
    out = []  # type: List[str]
    for raw in dirs:
        if not raw or raw in seen or not os.path.isdir(raw):
            continue
        if ".app/" in raw.replace("\\", "/"):
            continue
        seen.add(raw)
        out.append(raw)
    return out


def _safe_which(name):
    # type: (str) -> str
    """用 shutil.which，禁止把进程名拼进 shell。PATH 未含 Homebrew 时补常见目录。"""
    base = Path(name).name if name else ""
    if not base or not _SAFE_BIN_NAME_RE.match(base):
        return ""
    try:
        found = shutil.which(base)
    except Exception:
        found = None
    if found and os.path.isfile(found):
        return found
    for directory in _preferred_bin_dirs():
        cand = os.path.join(directory, base)
        if os.path.isfile(cand):
            return cand
        if sys.platform == "win32":
            for ext in (".exe", ".cmd", ".bat"):
                win = cand + ext
                if os.path.isfile(win):
                    return win
    return ""


def _clean_version_output(output):
    # type: (str) -> str
    """去掉 WARN/日志噪声行，保留有效版本输出。"""
    lines = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        upper = stripped.upper()
        if upper.startswith("WARN") or upper.startswith("INFO") or upper.startswith("DEBU"):
            continue
        lines.append(stripped)
    return "\n".join(lines)


def _match_version(pattern, text):
    # type: (str, str) -> str
    """用正则提取版本，兼容多捕获组（取第一个非空分组）。"""
    if not pattern or not text:
        return ""
    m = re.search(pattern, text, re.I)
    if not m:
        return ""
    # 模式含捕获组时只返回分组内容；可选分组未命中则视为无版本
    if m.groups():
        for value in m.groups():
            if value:
                version = value.strip()
                if version and not re.match(r"^[.]+$", version):
                    return version
        return ""
    # 无捕获组时，返回整段匹配
    if m.group(0):
        version = m.group(0).strip()
        if version and not re.match(r"^[.]+$", version):
            return version
    return ""


def _parse_version_output(rule, output):
    # type: (Dict[str, Any], str) -> str
    """解析版本输出。

    说明:
    - sshd -V 会先打印 unknown option，再打印 OpenSSH_x.x
    - containerd --version 可能带 WARN 行
    因此优先用 version_pattern 提取，不能因提示信息直接整段丢弃。
    """
    if not output:
        return ""

    cleaned = _clean_version_output(output)
    if not cleaned:
        cleaned = output

    pattern = rule.get("version_pattern", "")
    if pattern:
        version = _match_version(pattern, cleaned)
        if not version:
            version = _match_version(pattern, output)
        return version

    lowered = cleaned.lower()
    hard_fail = (
        "command not found" in lowered
        or "no such file" in lowered
        or "permission denied" in lowered
    )
    if hard_fail:
        return ""

    # 无 pattern 时，跳过明显的选项提示行，取首行有效内容
    for line in cleaned.splitlines():
        low = line.lower()
        if "invalid option" in low or "unknown option" in low:
            continue
        if line.strip():
            return line.strip()[:80]
    return ""


def extract_version(rule, process_cmdline=""):
    # type: (Dict[str, Any], str) -> str
    pattern = rule.get("version_pattern", "")
    if pattern and process_cmdline:
        return _match_version(pattern, process_cmdline)
    return ""


def _grab_http_response(host, port, timeout=3):
    # type: (str, int, float) -> str
    return ""


def _parse_http_headers(response):
    # type: (str) -> Dict[str, str]
    headers = {}  # type: Dict[str, str]
    if not response:
        return headers
    header_block = response.split("\r\n\r\n", 1)[0]
    # 兼容仅使用 \n 换行的响应
    if "\r\n" not in header_block and "\n" in header_block:
        lines = header_block.split("\n")
    else:
        lines = header_block.split("\r\n")
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        headers[key.strip().lower()] = val.strip().rstrip("\r")
    return headers


def _parse_ports_str(ports_str):
    # type: (str) -> List[int]
    ports = []  # type: List[int]
    if not ports_str:
        return ports
    for part in str(ports_str).split(","):
        part = part.strip()
        if part.isdigit():
            port = int(part)
            if port > 0 and port not in ports:
                ports.append(port)
    return ports


def extract_version_from_http(rule, ports_str, timeout=3):
    # type: (Dict[str, Any], str, float) -> str
    """已禁用：内网只读采集，不向业务端口发探测。"""
    return ""


def _run_version_commands_from_install(rule, install_path):
    # type: (Dict[str, Any], str) -> str
    return ""


def _read_exe_head(path):
    # type: (str) -> str
    if not path:
        return ""
    fd = _open_regular_readonly(path)
    if fd < 0:
        return ""
    try:
        data = os.read(fd, MAX_EXE_HEAD)
        return data.decode("latin-1", errors="replace")
    except OSError:
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_fd_slice(fd, offset, size):
    # type: (int, int, int) -> bytes
    if fd < 0 or size <= 0 or offset < 0:
        return b""
    try:
        os.lseek(fd, offset, os.SEEK_SET)
        return os.read(fd, size)
    except OSError:
        return b""


_PROCESS_EXE_CACHE = {}  # type: Dict[str, str]
_OS_PKG_CACHE = {}  # type: Dict[str, Dict[str, str]]
_DPKG_PACKAGES = None  # type: Optional[Dict[str, Dict[str, str]]]
_DPKG_FILE_INDEX = None  # type: Optional[Dict[str, str]]
_RPM_FILE_CACHE = {}  # type: Dict[str, Dict[str, str]]
_RPM_AVAILABLE = None  # type: Optional[bool]
_WIN_UNINSTALL = None  # type: Optional[List[Dict[str, str]]]
_BIN_META_CACHE = {}  # type: Dict[str, str]

# 进程名 → 二进制里常见的产品锚点（用于 ELF .comment / .rodata，避免把 GCC 版本当产品版本）
_BIN_VERSION_ALIASES = {
    "nginx": ["nginx"],
    "httpd": ["Apache", "httpd"],
    "apache2": ["Apache", "apache2"],
    "sshd": ["OpenSSH"],
    "ssh": ["OpenSSH"],
    "redis-server": ["Redis"],
    "redis": ["Redis"],
    "mysqld": ["MySQL", "MariaDB"],
    "mariadbd": ["MariaDB"],
    "postgres": ["PostgreSQL"],
    "mongod": ["db version v", "mongod"],
    "memcached": ["memcached"],
    "haproxy": ["HAProxy"],
    "etcd": ["etcd"],
    "dockerd": ["Docker", "docker"],
    "containerd": ["containerd"],
    "kubelet": ["Kubernetes", "kubelet"],
    "java": ["Java"],
    "php-fpm": ["PHP"],
    "php": ["PHP"],
    "node": ["node.js/", "Node.js"],
    "python": ["Python"],
    "python3": ["Python"],
    "python2": ["Python"],
    "tomcat": ["Apache Tomcat"],
    "clickhouse": ["ClickHouse"],
    "vault": ["Vault"],
    "consul": ["Consul"],
    "nats-server": ["nats-server"],
    "rabbitmq-server": ["RabbitMQ"],
    "named": ["BIND"],
    "vsftpd": ["vsFTPd", "vsftpd: version"],
    "dovecot": ["Dovecot"],
    "dmdbms": ["DM Database Server", "DMDBMS"],
    "dmserver": ["DM Database Server", "DMDBMS"],
    "kingbase": ["KingbaseES", "Kingbase"],
}


def _clean_pkg_version(raw):
    # type: (str) -> str
    text = (raw or "").strip().strip('"').strip("'")
    if not text:
        return ""
    # rpm 未设置 epoch 时写成 (none):8.2p1-...；麒麟等会把该前缀嵌进 VERSION
    for _ in range(3):
        nxt = re.sub(r"^\(none\)\s*[:：]\s*", "", text, flags=re.I).strip()
        nxt = re.sub(r"^（none）\s*[:：]\s*", "", nxt, flags=re.I).strip()
        if nxt == text:
            break
        text = nxt
    if text.lower() in ("unknown", "none", "(none)"):
        return ""
    if text.lower().startswith("epoch:"):
        text = text.split(":", 1)[-1]
    # 1:1.18.0-1 → 1.18.0-1（保留 Debian/RPM release，便于对漏洞库）
    if re.match(r"^\d+:", text):
        text = text.split(":", 1)[1]
    return text[:80]


def _dpkg_parse_status(text):
    # type: (str) -> Dict[str, Dict[str, str]]
    packages = {}  # type: Dict[str, Dict[str, str]]
    current = {}  # type: Dict[str, str]

    def _commit():
        name = current.get("package", "")
        status = current.get("status", "")
        version = _clean_pkg_version(current.get("version", ""))
        if name and version and "ok installed" in status:
            packages[name] = {
                "name": name,
                "version": version,
                "publisher": current.get("maintainer", "").strip()[:160],
            }

    for line in text.splitlines():
        if not line.strip():
            _commit()
            current = {}
            continue
        if ":" not in line or line.startswith(" "):
            continue
        key, val = line.split(":", 1)
        current[key.strip().lower()] = val.strip()
    _commit()
    return packages


def _dpkg_load_packages():
    # type: () -> Dict[str, Dict[str, str]]
    global _DPKG_PACKAGES
    if _DPKG_PACKAGES is not None:
        return _DPKG_PACKAGES
    text = _read_text_limited("/var/lib/dpkg/status", MAX_DPKG_STATUS_BYTES)
    _DPKG_PACKAGES = _dpkg_parse_status(text) if text else {}
    return _DPKG_PACKAGES


def _dpkg_list_contains(pkg_name, path):
    # type: (str, str) -> bool
    if not pkg_name or not path:
        return False
    info = Path("/var/lib/dpkg/info")
    candidates = [info / (pkg_name + ".list")]
    try:
        for extra in info.glob(pkg_name + ":*.list"):
            candidates.append(extra)
            break
    except OSError:
        pass
    for list_path in candidates:
        text = _read_text_limited(list_path, 256 * 1024)
        if not text:
            continue
        target = path.rstrip("/")
        for line in text.splitlines():
            if line.rstrip("/") == target:
                return True
    return False


def _dpkg_build_file_index():
    # type: () -> Dict[str, str]
    global _DPKG_FILE_INDEX
    if _DPKG_FILE_INDEX is not None:
        return _DPKG_FILE_INDEX
    index = {}  # type: Dict[str, str]
    info = Path("/var/lib/dpkg/info")
    if not info.is_dir():
        _DPKG_FILE_INDEX = index
        return index
    scanned = 0
    try:
        entries = list(info.iterdir())
    except OSError:
        _DPKG_FILE_INDEX = index
        return index
    for entry in entries:
        if scanned >= MAX_DPKG_LIST_FILES:
            break
        if not entry.name.endswith(".list"):
            continue
        scanned += 1
        pkg = entry.name[:-5]
        if ":" in pkg:
            pkg = pkg.split(":", 1)[0]
        text = _read_text_limited(entry, 128 * 1024)
        for line in text.splitlines():
            if line.startswith("/") and line.count("/") <= 8:
                index[line.rstrip("/")] = pkg
    _DPKG_FILE_INDEX = index
    return index


def _dpkg_lookup_path(path):
    # type: (str) -> Dict[str, str]
    path = _realpath_path(path)
    if not path or not path.startswith("/"):
        return {}
    packages = _dpkg_load_packages()
    if not packages:
        return {}
    base = Path(path).name.lower()
    guesses = [base]
    if base.endswith("d") and len(base) > 2:
        guesses.append(base[:-1])
    aliases = {
        "sshd": ["openssh-server", "openssh"],
        "nginx": ["nginx", "nginx-core", "nginx-full", "nginx-light"],
        "httpd": ["httpd", "apache2", "httpd24"],
        "apache2": ["apache2"],
        "mysqld": ["mysql-server", "mysql-server-core", "mariadb-server"],
        "postgres": ["postgresql", "postgresql-common"],
        "redis-server": ["redis-server", "redis"],
        "dockerd": ["docker-ce", "docker.io", "moby-engine"],
        "containerd": ["containerd", "containerd.io"],
        "php-fpm": ["php-fpm", "php8.0-fpm", "php7.4-fpm"],
        "java": ["openjdk-11-jre-headless", "openjdk-8-jre-headless", "openjdk-17-jre-headless"],
        "named": ["bind9", "bind"],
        "vsftpd": ["vsftpd"],
        "dovecot": ["dovecot-core", "dovecot"],
        "rpc.mountd": ["nfs-kernel-server", "nfs-common", "nfs-utils"],
        "rpc.nfsd": ["nfs-kernel-server", "nfs-common", "nfs-utils"],
    }
    guesses.extend(aliases.get(base, []))
    for parent in Path(path).parents:
        name = parent.name.lower()
        if name in packages:
            guesses.append(name)
        if name.startswith("java-") or name.startswith("jdk") or name.startswith("jre"):
            for pkg in packages:
                if pkg.startswith("openjdk") or pkg.startswith("java-"):
                    guesses.append(pkg)
            break
        if str(parent) in ("/", "/usr", "/opt", "/usr/local"):
            break
    seen = set()  # type: Set[str]
    for name in guesses:
        if not name or name in seen:
            continue
        seen.add(name)
        meta = packages.get(name)
        if not meta:
            continue
        if _dpkg_list_contains(name, path):
            return meta
        if name == base and (
            path.startswith("/usr/bin/")
            or path.startswith("/usr/sbin/")
            or path.startswith("/bin/")
            or path.startswith("/sbin/")
            or path.startswith("/usr/lib/")
            or path.startswith("/lib/")
        ):
            return meta
    indexed = _dpkg_build_file_index().get(path.rstrip("/"))
    if indexed and indexed in packages:
        return packages[indexed]
    return {}


def _rpm_lookup_path(path):
    # type: (str) -> Dict[str, str]
    path = _realpath_path(path)
    if not path or not path.startswith("/"):
        return {}
    cached = _RPM_FILE_CACHE.get(path)
    if cached is not None:
        return cached
    if len(_RPM_FILE_CACHE) >= MAX_RPM_FILE_QUERIES:
        return {}
    global _RPM_AVAILABLE
    if _RPM_AVAILABLE is None:
        _RPM_AVAILABLE = bool(shutil.which("rpm"))
    if not _RPM_AVAILABLE:
        _RPM_FILE_CACHE[path] = {}
        return {}
    output = run_cmd_argv(
        [
            "rpm", "-qf", "--nosignature", "--nodigest",
            "--queryformat", "%{NAME}\t%{VERSION}\t%{VENDOR}\t%{INSTALLTIME}\n",
            path,
        ],
        timeout=2,
        max_output=4096,
    )
    if not output or "not owned" in output.lower() or "not installed" in output.lower():
        _RPM_FILE_CACHE[path] = {}
        return {}
    line = output.splitlines()[0]
    parts = line.split("\t")
    name = parts[0].strip() if parts else ""
    version = _clean_pkg_version(parts[1] if len(parts) > 1 else "")
    publisher = parts[2].strip() if len(parts) > 2 else ""
    install_time = _format_install_time(parts[3] if len(parts) > 3 else "")
    if not name or not version:
        _RPM_FILE_CACHE[path] = {}
        return {}
    meta = {"name": name, "version": version, "publisher": publisher[:160], "install_time": install_time}
    _RPM_FILE_CACHE[path] = meta
    return meta


_RPM_NAME_CACHE = None  # type: Optional[Dict[str, Dict[str, str]]]


def _rpm_query_names(names):
    # type: (List[str]) -> Dict[str, Dict[str, str]]
    """一次 rpm -q 多个包名，不扫全库。"""
    global _RPM_NAME_CACHE, _RPM_AVAILABLE
    wanted = [n for n in names if n]
    if not wanted:
        return {}
    if _RPM_NAME_CACHE is None:
        _RPM_NAME_CACHE = {}
        if _RPM_AVAILABLE is None:
            _RPM_AVAILABLE = bool(shutil.which("rpm"))
        if _RPM_AVAILABLE:
            argv = [
                "rpm", "-q", "--nosignature", "--nodigest",
                "--queryformat", "%{NAME}\t%{VERSION}\t%{VENDOR}\t%{INSTALLTIME}\n",
            ]
            argv.extend(sorted(set(wanted)))
            output = run_cmd_argv(argv, timeout=4, max_output=64 * 1024)
            for line in output.splitlines():
                low = line.lower()
                if "not installed" in low or "not owned" in low or "\t" not in line:
                    continue
                parts = line.split("\t")
                pkg = parts[0].strip()
                version = _clean_pkg_version(parts[1] if len(parts) > 1 else "")
                publisher = parts[2].strip() if len(parts) > 2 else ""
                install_time = _format_install_time(parts[3] if len(parts) > 3 else "")
                if pkg and version:
                    _RPM_NAME_CACHE[pkg] = {
                        "name": pkg,
                        "version": version,
                        "publisher": publisher[:160],
                        "install_time": install_time,
                    }
    found = {}  # type: Dict[str, Dict[str, str]]
    for name in wanted:
        meta = (_RPM_NAME_CACHE or {}).get(name)
        if meta:
            found[name] = meta
    return found


def _libssh2_install_version(path):
    # libssh2.so.1.0.1 is an ABI filename, not libssh2 release 1.0.1.
    match = re.search(r'/Cellar/libssh2/(\d+\.\d+(?:\.\d+)?)/', path.replace('\\', '/'))
    if match:
        return match.group(1)
    parent = Path(path).parent
    for pc in (parent / 'pkgconfig' / 'libssh2.pc', parent.parent / 'pkgconfig' / 'libssh2.pc'):
        text = _read_text_limited(pc, 8192)
        match = re.search(r'^Version:\s*(\d+\.\d+(?:\.\d+)?)\s*$', text, re.M)
        if match:
            return match.group(1)
    return ''


def _version_from_so_hints(rule):
    # type: (Dict[str, Any]) -> Tuple[str, str]
    pattern = rule.get("version_pattern") or ""
    name = rule.get("name") or ""
    for hint in rule.get("so_hints") or []:
        if not hint:
            continue
        try:
            if not os.path.exists(hint):
                continue
        except OSError:
            continue
        real = _realpath_path(hint)
        version = _libssh2_install_version(real) if name == "libssh2" else _version_from_exe_path(real)
        if not version and pattern:
            version = _match_version(pattern, real)
        if not version:
            version = _version_from_binary_metadata(real, name)
        if not version and pattern:
            version = _match_version(pattern, _read_exe_head(real))
        if version:
            return version, real
        if name == 'libssh2' and os.path.isfile(real):
            return '', real
    return "", ""


def collect_package_detected_components(rules):
    # type: (Optional[Dict[str, Any]]) -> List[ServiceInfo]
    """已安装的高危库（glibc / openssl 等）。不依赖进程，只读 dpkg/rpm 或 .so。"""
    if not rules or not rules.get("categories"):
        return []
    jobs = []  # type: List[Tuple[str, str, Dict[str, Any]]]
    pkg_names = []  # type: List[str]
    for category_id, category in rules.get("categories", {}).items():
        category_name = category.get("name", category_id)
        for rule in category.get("services", []):
            if not rule.get("package_detect"):
                continue
            if not _rule_is_enterprise(category_id, category, rule):
                continue
            jobs.append((category_id, category_name, rule))
            pkg_names.extend(rule.get("package_names") or [])

    dpkg = _dpkg_load_packages() if sys.platform == "linux" else {}
    rpm_map = _rpm_query_names(pkg_names) if sys.platform == "linux" else {}

    components = []  # type: List[ServiceInfo]
    seen = set()  # type: Set[str]
    for category_id, category_name, rule in jobs:
        name = rule.get("name") or ""
        if not name or name.lower() in seen:
            continue
        version = ""
        publisher = ""
        install_path = ""
        install_time = ""
        for pkg in rule.get("package_names") or []:
            meta = dpkg.get(pkg) or rpm_map.get(pkg)
            if meta and meta.get("version"):
                version = meta["version"]
                publisher = meta.get("publisher", "")
                install_path = "/var/lib/dpkg" if pkg in dpkg else "/var/lib/rpm"
                install_time = "" if pkg in dpkg else meta.get("install_time", "")
                break
        if not version:
            version, install_path = _version_from_so_hints(rule)
        if not version and not (name == 'libssh2' and install_path):
            continue
        seen.add(name.lower())
        components.append(ServiceInfo(
            name=name,
            category_id=category_id,
            category_name=category_name,
            version=_clip(_clean_pkg_version(version), 80),
            install_path=_clip(install_path, 240),
            pid="null",
            publisher=_clip(publisher, 160),
            install_time=_clip(install_time, 40),
            runtime_path=_clip(install_path, 240),
        ))
    return components


_SAFE_NPM_PKG_RE = re.compile(r"^@?[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)?$")
_SAFE_APP_NAME_RE = re.compile(r"^[A-Za-z0-9._+ -]+$")
MAX_INSTALL_DETECT = 40


def _homebrew_cellar_binary(formula, binary):
    # type: (str, str) -> str
    if not _SAFE_BIN_NAME_RE.match(formula or "") or not _SAFE_BIN_NAME_RE.match(binary or ""):
        return ""
    best = ""
    best_ver = ()  # type: Tuple[int, ...]
    for prefix in ("/opt/homebrew", "/usr/local"):
        cellar_root = os.path.join(prefix, "Cellar")
        formula_dirs = [os.path.join(cellar_root, formula)]
        if os.path.isdir(cellar_root):
            try:
                for name in os.listdir(cellar_root)[:40]:
                    if name == formula or name.startswith(formula + "@"):
                        formula_dirs.append(os.path.join(cellar_root, name))
            except OSError:
                pass
        seen_dirs = set()  # type: Set[str]
        for cellar in formula_dirs:
            if not cellar or cellar in seen_dirs or not os.path.isdir(cellar):
                continue
            seen_dirs.add(cellar)
            try:
                versions = os.listdir(cellar)[:20]
            except OSError:
                continue
            for ver in versions:
                cand = os.path.join(cellar, ver, "bin", binary)
                if not os.path.isfile(cand):
                    continue
                parts = [int(p) for p in re.split(r"[^0-9]+", ver) if p.isdigit()]
                tup = tuple(parts) if parts else (0,)
                if tup >= best_ver:
                    best_ver = tup
                    best = cand
    return _realpath_path(best)


def _nvm_node_binary():
    # type: () -> str
    home = os.path.expanduser("~")
    if not home or home in (".", "/"):
        return ""
    base = os.path.join(home, ".nvm", "versions", "node")
    if not os.path.isdir(base):
        return ""
    best = ""
    best_ver = ()  # type: Tuple[int, ...]
    try:
        names = os.listdir(base)[:16]
    except OSError:
        return ""
    for name in names:
        cand = os.path.join(base, name, "bin", "node")
        if not os.path.isfile(cand):
            continue
        parts = [int(p) for p in re.split(r"[^0-9]+", name) if p.isdigit()]
        tup = tuple(parts) if parts else (0,)
        if tup >= best_ver:
            best_ver = tup
            best = cand
    return _realpath_path(best)


def _find_jvm_java():
    # type: () -> str
    roots = ["/usr/lib/jvm", "/usr/java"]
    if sys.platform == "win32":
        roots = [
            r"C:\Program Files\Java",
            r"C:\Program Files\Eclipse Adoptium",
            r"C:\Program Files\Microsoft",
            r"C:\Program Files\Amazon Corretto",
        ]
    for root in roots:
        if not os.path.isdir(root):
            continue
        try:
            names = os.listdir(root)[:24]
        except OSError:
            continue
        for name in names:
            for sub in ("bin/java", "bin/java.exe", "jre/bin/java", "jre/bin/java.exe"):
                cand = os.path.join(root, name, sub.replace("/", os.sep))
                if os.path.isfile(cand):
                    return _realpath_path(cand)
            if sys.platform != "win32":
                cand = os.path.join(root, name, "bin", "java")
                if os.path.isfile(cand):
                    return _realpath_path(cand)
    return ""


def _find_installed_binary(name):
    # type: (str) -> str
    base = Path(name).name if name else ""
    if not base or not _SAFE_BIN_NAME_RE.match(base):
        return ""
    cellar_formula = "php" if base.startswith("php") else base.split("@")[0]
    cellar_bin = "php-fpm" if base.startswith("php-fpm") else ("php" if base.startswith("php") else base)
    cellar = _homebrew_cellar_binary(cellar_formula, cellar_bin)
    if cellar:
        return cellar
    if base == "node":
        nvm = _nvm_node_binary()
        if nvm:
            return nvm
    found = _safe_which(base)
    if found:
        return _realpath_path(found)
    if base == "java":
        jvm = _find_jvm_java()
        if jvm:
            return jvm
    return ""


def _npm_global_roots():
    # type: () -> List[str]
    home = os.path.expanduser("~")
    roots = [
        "/opt/homebrew/lib/node_modules",
        "/usr/local/lib/node_modules",
        "/usr/lib/node_modules",
    ]
    if home and home not in (".", "/"):
        roots.extend([
            os.path.join(home, ".npm-global", "lib", "node_modules"),
            os.path.join(home, ".npm-global", "node_modules"),
        ])
    return [r for r in roots if os.path.isdir(r)]


def _npm_package_meta(pkg):
    # type: (str) -> Dict[str, str]
    if not pkg or not _SAFE_NPM_PKG_RE.match(pkg):
        return {}
    for root in _npm_global_roots():
        pkg_dir = os.path.join(root, pkg)
        text = _read_text_limited(os.path.join(pkg_dir, "package.json"), 8192)
        if not text:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        version = str(data.get("version") or "").strip()
        if not version:
            continue
        bin_path = ""
        bind = data.get("bin")
        if isinstance(bind, str):
            bin_path = os.path.join(pkg_dir, bind)
        elif isinstance(bind, dict):
            for key in (Path(pkg).name, next(iter(bind), "")):
                rel = bind.get(key)
                if rel:
                    bin_path = os.path.join(pkg_dir, str(rel))
                    break
        if bin_path and not os.path.isfile(bin_path):
            bin_path = ""
        author = data.get("author")
        publisher = ""
        if isinstance(author, str):
            publisher = author.split("<")[0].strip()
        elif isinstance(author, dict):
            publisher = str(author.get("name") or "").strip()
        return {
            "version": version,
            "path": _realpath_path(bin_path) or pkg_dir,
            "publisher": publisher[:160],
        }
    return {}


def _nearby_npm_version(path):
    # type: (str) -> str
    if not path or "node_modules" not in path.replace("\\", "/"):
        return ""
    current = Path(path)
    for _ in range(6):
        current = current.parent
        key = str(current)
        if not key or key in (".", "/", current.anchor):
            break
        text = _read_text_limited(current / "package.json", 8192)
        if not text:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("version"):
            return str(data.get("version")).strip()
    return ""


def _read_plist_dict(path):
    # type: (str) -> Dict[str, Any]
    fd = _open_regular_readonly(path)
    if fd < 0:
        return {}
    try:
        data = os.read(fd, 128 * 1024)
    except OSError:
        data = b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not data:
        return {}
    try:
        import plistlib
        parsed = plistlib.loads(data)
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _macos_app_info(rule):
    # type: (Dict[str, Any]) -> Dict[str, str]
    if sys.platform != "darwin":
        return {}
    names = list(rule.get("app_names") or [])
    bundle_ids = set(str(x).lower() for x in (rule.get("app_bundle_ids") or []) if x)
    if not names and not bundle_ids:
        return {}
    dirs = ["/Applications"]
    home = os.path.expanduser("~")
    if home and home not in (".", "/"):
        dirs.append(os.path.join(home, "Applications"))
    for directory in dirs:
        if not os.path.isdir(directory):
            continue
        for raw_name in names:
            name = (raw_name or "").strip()
            if not name or not _SAFE_APP_NAME_RE.match(name):
                continue
            if not name.endswith(".app"):
                name = name + ".app"
            app_path = os.path.join(directory, name)
            if not os.path.isdir(app_path):
                continue
            info = _read_plist_dict(os.path.join(app_path, "Contents", "Info.plist"))
            ident = str(info.get("CFBundleIdentifier") or "").lower()
            if bundle_ids and ident not in bundle_ids:
                continue
            version = str(
                info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or ""
            ).strip()
            publisher = ""
            if ident.startswith("com.openai."):
                publisher = "OpenAI"
            elif ident.startswith("com.anthropic."):
                publisher = "Anthropic"
            return {
                "version": version,
                "path": app_path,
                "publisher": publisher,
            }
    return {}


def _expand_hint_path(raw):
    # type: (str) -> str
    text = (raw or "").strip()
    if not text or ".." in text.split(os.sep):
        return ""
    if text.startswith("~"):
        text = os.path.expanduser(text)
    return text


def _path_has_excludes(path, rule):
    # type: (str, Dict[str, Any]) -> bool
    low = (path or "").replace("\\", "/").lower()
    for kw in rule.get("path_exclude_keywords") or []:
        if kw and str(kw).lower() in low:
            return True
    return False


def _publisher_from_path(path, rule):
    # type: (str, Dict[str, Any]) -> str
    explicit = str(rule.get("publisher") or "").strip()
    if explicit:
        return explicit
    low = (path or "").replace("\\", "/").lower()
    if "/cellar/" in low or "/opt/homebrew/" in low:
        return "Homebrew"
    if "anaconda" in low or "miniconda" in low:
        return "Anaconda"
    if "corretto" in low:
        return "Amazon"
    if "dragonwell" in low:
        return "Alibaba"
    if "temurin" in low or "adoptium" in low:
        return "Eclipse Adoptium"
    if "zulu" in low:
        return "Azul"
    if "graalvm" in low:
        return "Oracle"
    if "node_modules/@anthropic-ai" in low:
        return "Anthropic"
    if "chatgpt.app" in low or "com.openai" in low or "/.codex/" in low:
        return "OpenAI"
    name = str((rule or {}).get("name") or "").lower()
    return _DEFAULT_PUBLISHERS.get(name, "")


_DEFAULT_PUBLISHERS = {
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


def _version_from_installed_binary(rule, exe_path):
    # type: (Dict[str, Any], str) -> str
    name = (rule.get("name") or "").lower()
    pattern = rule.get("version_pattern") or ""
    if not exe_path:
        return ""
    version = _version_from_os_inventory(exe_path, name)
    if version:
        return version
    version = _version_from_exe_path(exe_path)
    if name == "node":
        version = _node_version_from_exe(exe_path) or version
        return _format_node_version(version)
    if name == "go":
        return _go_version_from_exe(exe_path) or version
    if name in ("python", "python3", "python2"):
        return _python_version_from_exe(exe_path) or version
    if name in ("java", "jdk", "jre"):
        return _java_version_from_exe(exe_path) or version
    if name in ("php", "php-fpm"):
        return _php_version_from_exe(exe_path) or version
    if name == 'perl':
        named = re.search(r'(?:^|[/\\])perl([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.exe)?$', exe_path, re.I)
        return named.group(1) if named else _version_from_binary_metadata(exe_path, name)
    if version:
        return version
    nearby = _nearby_npm_version(exe_path)
    if nearby:
        return nearby
    if _pattern_is_specific(pattern):
        version = _match_version(pattern, exe_path)
        if version:
            return version
        version = _scan_exe_for_pattern(exe_path, pattern, budget=512 * 1024)
        if version:
            return version
    return _version_from_binary_metadata(exe_path, name)


_SAFE_REG_KEY_RE = re.compile(r"^[A-Za-z0-9 _./\\-]+$")
_SAFE_REG_VAL_RE = re.compile(r"^[A-Za-z0-9 _.-]+$")
_SAFE_SQL_INSTANCE_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _winreg_views():
    # type: () -> List[int]
    if winreg is None:
        return []
    views = []  # type: List[int]
    base = winreg.KEY_READ
    if hasattr(winreg, "KEY_WOW64_64KEY"):
        views.append(base | winreg.KEY_WOW64_64KEY)
    if hasattr(winreg, "KEY_WOW64_32KEY"):
        views.append(base | winreg.KEY_WOW64_32KEY)
    views.append(base)
    return views


def _winreg_query(key_path, value_name):
    # type: (str, str) -> str
    if winreg is None or sys.platform != "win32":
        return ""
    if not key_path or not _SAFE_REG_KEY_RE.match(key_path):
        return ""
    if not value_name or not _SAFE_REG_VAL_RE.match(value_name):
        return ""
    for access in _winreg_views():
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, access)
        except OSError:
            continue
        try:
            val, _typ = winreg.QueryValueEx(key, value_name)
        except OSError:
            val = ""
        finally:
            try:
                winreg.CloseKey(key)
            except OSError:
                pass
        if val is None or val == "":
            continue
        if isinstance(val, bytes):
            return val.decode("utf-8", errors="replace").strip()
        return str(val).strip()
    return ""


def _winreg_enum_values(key_path, limit=32):
    # type: (str, int) -> Dict[str, str]
    result = {}  # type: Dict[str, str]
    if winreg is None or sys.platform != "win32":
        return result
    if not key_path or not _SAFE_REG_KEY_RE.match(key_path):
        return result
    for access in _winreg_views():
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, access)
        except OSError:
            continue
        try:
            for index in range(limit):
                try:
                    name, val, _typ = winreg.EnumValue(key, index)
                except OSError:
                    break
                if val is None:
                    continue
                result[str(name)] = str(val).strip()
        finally:
            try:
                winreg.CloseKey(key)
            except OSError:
                pass
        if result:
            break
    return result


def _normalize_win_version(text):
    # type: (str) -> str
    text = (text or "").strip()
    if not text:
        return ""
    m = re.search(r"(\d+\.\d+(?:\.\d+){0,3})", text)
    if m:
        return m.group(1)
    return ""


def _win_iis_info():
    # type: () -> Dict[str, str]
    key = r"SOFTWARE\Microsoft\InetStp"
    raw = _winreg_query(key, "VersionString")
    if not raw:
        major = _winreg_query(key, "MajorVersion")
        minor = _winreg_query(key, "MinorVersion")
        raw = "{}.{}".format(major, minor) if major else ""
    version = _normalize_win_version(raw)
    if not version:
        return {}
    return {
        "version": version,
        "path": _winreg_query(key, "InstallPath") or r"C:\Windows\System32\inetsrv",
        "publisher": "Microsoft",
    }


def _win_dotnet_framework_info():
    # type: () -> Dict[str, str]
    keys = (
        r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full",
        r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client",
        r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5",
    )
    for key in keys:
        version = _normalize_win_version(_winreg_query(key, "Version"))
        if not version:
            continue
        return {
            "version": version,
            "path": _winreg_query(key, "InstallPath") or r"C:\Windows\Microsoft.NET\Framework",
            "publisher": "Microsoft",
        }
    return {}


def _win_sqlserver_info():
    # type: () -> Dict[str, str]
    instances = _winreg_enum_values(r"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL")
    for _name, inst_id in instances.items():
        if not inst_id or not _SAFE_SQL_INSTANCE_RE.match(inst_id):
            continue
        ver_key = r"SOFTWARE\Microsoft\Microsoft SQL Server\{}\MSSQLServer\CurrentVersion".format(inst_id)
        setup_key = r"SOFTWARE\Microsoft\Microsoft SQL Server\{}\Setup".format(inst_id)
        version = _normalize_win_version(_winreg_query(ver_key, "CurrentVersion"))
        if not version:
            continue
        path = (
            _winreg_query(setup_key, "SQLPath")
            or _winreg_query(setup_key, "SQLBinRoot")
            or _winreg_query(setup_key, "InstallDir")
        )
        return {"version": version, "path": path, "publisher": "Microsoft"}
    return {}


def _win_registry_lookups(rule):
    # type: (Dict[str, Any]) -> Dict[str, str]
    if sys.platform != "win32":
        return {}
    for item in rule.get("registry_lookups") or []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        version = _normalize_win_version(_winreg_query(key, str(item.get("version_value") or "DisplayVersion")))
        if not version:
            continue
        path = ""
        path_value = str(item.get("path_value") or "").strip()
        if path_value:
            path = _winreg_query(key, path_value)
        return {
            "version": version,
            "path": path,
            "publisher": str(item.get("publisher") or rule.get("publisher") or "").strip(),
        }
    return {}


def _win_registry_rule_info(rule):
    # type: (Dict[str, Any]) -> Dict[str, str]
    if sys.platform != "win32" or not rule:
        return {}
    preset = str(rule.get("registry_preset") or "").strip().lower()
    if preset in ("iis",):
        return _win_iis_info()
    if preset in ("dotnet-framework", "dotnet_framework"):
        return _win_dotnet_framework_info()
    if preset in ("sqlserver", "sql-server", "sql server"):
        return _win_sqlserver_info()
    return _win_registry_lookups(rule)


def _fs_marker_info(rule):
    # type: (Dict[str, Any]) -> Dict[str, str]
    for raw in rule.get("fs_markers") or []:
        path = _expand_hint_path(raw)
        if not path or ".." in path.replace("\\", "/"):
            continue
        try:
            if os.path.isfile(path):
                text = _read_text_limited(path, 256).strip()
                version = text.splitlines()[0].strip() if text else "enabled"
                return {"path": path, "version": version[:80]}
            if os.path.isdir(path):
                return {"path": path, "version": "enabled"}
        except OSError:
            continue
    return {}


# Bounded discovery: no recursive disk walk and no execution of discovered programs.
MAX_INSTALL_CANDIDATES = 128
MAX_INSTALL_ENTRIES = 4096


def _bounded_install_glob(raw):
    import fnmatch
    # Unset variables must not turn an installation root into /bin or /lib.
    variables = re.findall(r'\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z_0-9]*)', raw)
    if any(not os.environ.get(a or b) for a, b in variables):
        return []
    path = os.path.normpath(_expand_hint_path(os.path.expandvars(raw)))
    if not path or not os.path.isabs(path):
        return []
    drive, tail = os.path.splitdrive(path)
    roots = [drive + os.sep]
    budget = MAX_INSTALL_ENTRIES
    for part in tail.strip(os.sep).split(os.sep):
        following = []
        for root in roots:
            if any(c in part for c in '*?['):
                try:
                    with os.scandir(root) as entries:
                        for entry in entries:
                            budget -= 1
                            if budget < 0:
                                break
                            if fnmatch.fnmatchcase(os.path.normcase(entry.name), os.path.normcase(part)):
                                following.append(entry.path)
                except OSError:
                    pass
            else:
                following.append(os.path.join(root, part))
        roots = sorted(set(following))[:MAX_INSTALL_CANDIDATES]
        if not roots:
            break
    return [p for p in roots if os.path.isfile(p)]


MAX_INSTALL_ROOTS = 16


def _with_install_roots(rules):
    """Expand only product-specific relative paths, at most two directories below each root."""
    if not rules or not rules.get('categories'):
        return rules
    roots = []
    for raw in (rules.get('installation_scan') or {}).get('roots') or []:
        if not isinstance(raw, str) or not raw.strip():
            continue
        variables = re.findall(r'\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z_0-9]*)', raw)
        if any(not os.environ.get(a or b) for a, b in variables):
            continue
        expanded = _expand_hint_path(os.path.expandvars(raw))
        if not expanded:
            continue
        root = os.path.abspath(expanded)
        if os.path.dirname(root) == root or root in roots:
            continue
        roots.append(root)
        if len(roots) >= MAX_INSTALL_ROOTS:
            break
    result = dict(rules)
    result['categories'] = {}
    for cid, cat in rules['categories'].items():
        category = dict(cat)
        category['services'] = []
        for original in cat.get('services', []):
            rule = dict(original)
            if rule.get('install_detect'):
                for relative_key, target in [('install_relative_patterns', 'install_binary_patterns'),
                                             ('install_relative_artifacts', 'install_artifact_patterns')]:
                    patterns = list(rule.get(target) or [])
                    for root in roots:
                        for relative in rule.get(relative_key) or []:
                            relative = relative.replace('\\', os.sep).replace('/', os.sep)
                            if os.path.isabs(relative) or '..' in relative.split(os.sep) or '**' in relative:
                                continue
                            for prefix in ('', '*', os.path.join('*', '*')):
                                patterns.append(os.path.join(root, prefix, relative))
                    if patterns:
                        rule[target] = list(dict.fromkeys(patterns))
            category['services'].append(rule)
        result['categories'][cid] = category
    return result


_DISCOVERY_SKIP_DIRS = {'proc', 'sys', 'dev', '.git', '.svn', 'node_modules', '__pycache__', 'logs', 'log', 'cache', '.cache', 'tmp', 'data'}
_DISCOVERY_ENV_RE = re.compile(r'(?:_HOME|_ROOT)$')


def _argument_file_paths(command):
    try:
        tokens = shlex.split(command or '', posix=sys.platform != 'win32')
    except ValueError:
        tokens = (command or '').split()
    found = []
    for token in tokens[:128]:
        token = token.strip('"\x27')
        if token.startswith('-') and '=' in token:
            token = token.split('=', 1)[1].strip('"\x27')
        for path in token.split(os.pathsep):
            if os.path.isabs(path) and os.path.isfile(path):
                found.append(_realpath_path(path))
    return list(dict.fromkeys(found))[:64]


def _service_install_hints(config):
    roots, files = [], []
    budget, entries_budget = 256, 2048
    for raw in config.get('service_definition_dirs') or []:
        directory = _expand_hint_path(os.path.expandvars(raw))
        try:
            with os.scandir(directory) as iterator:
                entries = []
                for entry in iterator:
                    entries_budget -= 1
                    if budget <= 0 or entries_budget < 0:
                        break
                    if entry.name.endswith(('.service', '.plist')):
                        entries.append(entry.path)
                        budget -= 1
        except OSError:
            continue
        for path in sorted(entries):
            if path.endswith('.plist'):
                doc = _read_plist_dict(path)
                values = [doc.get('Program', ''), doc.get('WorkingDirectory', '')] + (doc.get('ProgramArguments') or [])
            else:
                text = _read_text_limited(path, 16384).replace('\\\n', ' ')
                values = []
                for line in text.splitlines():
                    if line.startswith(('ExecStart=', 'WorkingDirectory=')):
                        value = line.split('=', 1)[1].lstrip('-+!:@').strip()
                        try:
                            values.extend(shlex.split(value))
                        except ValueError:
                            pass
            for value in values[:64]:
                if not isinstance(value, str):
                    continue
                value = value.strip('"\x27')
                if os.path.isabs(value) and os.path.isfile(value):
                    files.append(_realpath_path(value))
                    parent = os.path.dirname(value)
                    roots.append(os.path.dirname(parent) if os.path.basename(parent) in ('bin', 'sbin') else parent)
                elif os.path.isabs(value) and os.path.isdir(value):
                    roots.append(value)
    return roots[:64], list(dict.fromkeys(files))[:256]


def _automatic_install_index(rules):
    config = rules.get('installation_scan') or {}
    if config.get('automatic', True) is False:
        return [], {'automatic': False}
    hinted_roots, hinted_files = _service_install_hints(config)
    roots = list(config.get('roots') or []) + hinted_roots
    for key, value in sorted(os.environ.items()):
        if config.get('environment_hints', True) and (_DISCOVERY_ENV_RE.search(key) or key in ('GOROOT', 'CONDA_PREFIX', 'VIRTUAL_ENV')) and value:
            roots.append(value)
    roots.extend(config.get('automatic_roots', ['/opt', '/opt/homebrew/Cellar', '/usr/local', '/data', '/apps', '/software', '/srv', '/app', '/www/server',
                  '/usr/lib/jvm', '/usr/java', '~/.local', '~/.jdks', '~/Applications',
                  '${ProgramFiles}', '${ProgramW6432}', '${LOCALAPPDATA}/Programs']))
    if sys.platform == 'win32':
        roots.extend(item.get('location', '') for item in _load_win_uninstall())
    seen_roots, queue = set(), []
    for raw in roots:
        if not isinstance(raw, str) or not raw or '$' in os.path.expandvars(raw):
            continue
        path = os.path.abspath(_expand_hint_path(os.path.expandvars(raw)) or '.')
        if os.path.dirname(path) == path or not os.path.isdir(path) or path in seen_roots:
            continue
        seen_roots.add(path)
        queue.append((path, 0))
        if len(queue) >= 64:
            break
    exact = set()
    wildcards = []
    for cid, cat in rules.get('categories', {}).items():
        for rule in cat.get('services', []):
            if not rule.get('install_detect') or not _rule_is_enterprise(cid, cat, rule):
                continue
            for name in rule.get('install_binary_names') or rule.get('binary_names') or []:
                if any(ch in name for ch in '*?['):
                    wildcards.append(re.compile(__import__('fnmatch').translate(name), re.I))
                else:
                    exact.add(name.lower())
                    exact.add(re.sub(r'\.exe$', '', name.lower()))
                    exact.add(name.lower() + '.exe')
            for group in rule.get('install_file_groups') or []:
                if group:
                    exact.add(os.path.basename(group[0]).lower())
    max_depth = min(max(int(config.get('max_depth', 4)), 0), 6)
    max_dirs = min(max(int(config.get('max_directories', 512)), 1), 2048)
    max_entries = min(max(int(config.get('max_entries', 20000)), 1), 100000)
    seconds = min(max(float(config.get('max_seconds', 4)), 0.05), 10)
    deadline = time.monotonic() + seconds
    result = list(hinted_files)
    entries_seen, directories, offset = 0, 0, 0
    seen_dirs = set()
    while offset < len(queue) and directories < max_dirs and entries_seen < max_entries and time.monotonic() < deadline:
        directory, depth = queue[offset]
        offset += 1
        real = _realpath_path(directory)
        if real in seen_dirs:
            continue
        seen_dirs.add(real)
        directories += 1
        try:
            with os.scandir(directory) as iterator:
                children = []
                for entry in iterator:
                    entries_seen += 1
                    if entries_seen > max_entries or time.monotonic() >= deadline:
                        break
                    if entry.is_dir(follow_symlinks=False):
                        if depth < max_depth and entry.name.lower() not in _DISCOVERY_SKIP_DIRS and len(queue) < max_dirs * 2:
                            children.append((entry.path, depth + 1))
                    elif (entry.name.lower() in exact or entry.name.lower().endswith(('.jar', '.war')) or
                          any(pattern.fullmatch(entry.name) for pattern in wildcards)) and entry.is_file():
                        result.append(_realpath_path(entry.path))
                queue.extend(sorted(children))
        except OSError:
            pass
    limited = offset < len(queue) or entries_seen >= max_entries or time.monotonic() >= deadline
    return list(dict.fromkeys(result))[:4096], {'automatic': True, 'directories': directories, 'entries': entries_seen, 'limited': limited, 'roots': len(seen_roots)}


def _installation_scope_ok(path, rule, artifact=False):
    base = os.path.basename(path).lower()
    scoped = rule.get('install_scoped_artifacts' if artifact else 'install_scoped_binaries') or []
    if base not in [name.lower() for name in scoped]:
        return True
    if any(keyword.lower() in path.lower() for keyword in rule.get('install_identity_keywords') or []):
        return True
    owner = _os_package_for_path(path, rule.get('name', '')).get('name', '')
    return bool(owner and any(re.fullmatch(pattern, owner) for pattern in rule.get('install_package_patterns') or []))


def _prepare_installation_rules(rules):
    if not rules:
        return rules
    prepared = _with_install_roots(rules)
    files, stats = _automatic_install_index(prepared)
    prepared['_discovery_stats'] = stats
    import fnmatch
    boot_archives = {}
    for path in [p for p in files if p.lower().endswith(('.jar', '.war'))][:MAX_JAVA_ARCHIVES]:
        manifest = _archive_manifest_fields(path)
        if manifest.get('spring-boot-version') and manifest.get('main-class', '').startswith('org.springframework.boot.loader.'):
            boot_archives[path] = manifest['spring-boot-version']
    for cid, cat in prepared.get('categories', {}).items():
        for rule in cat.get('services', []):
            if not rule.get('install_detect') or not _rule_is_enterprise(cid, cat, rule):
                continue
            names = rule.get('install_binary_names') or rule.get('binary_names') or []
            binaries, artifacts = list(rule.get('install_binary_patterns') or []), list(rule.get('install_artifact_patterns') or [])
            for path in files:
                base = os.path.basename(path).lower()
                if not rule.get('install_binary_disabled') and any(fnmatch.fnmatchcase(base, name.lower()) or fnmatch.fnmatchcase(base, name.lower() + '.exe') for name in names):
                    if _installation_scope_ok(path, rule):
                        binaries.append(path)
                if any(fnmatch.fnmatchcase(base, pattern.lower()) for pattern in rule.get('install_artifact_names') or []):
                    if _installation_scope_ok(path, rule, artifact=True):
                        artifacts.append(path)
            if rule.get('name') == 'spring-boot':
                artifacts.extend(boot_archives)
                rule['_artifact_versions'] = boot_archives
            rule['install_binary_patterns'] = list(dict.fromkeys(binaries))
            rule['install_artifact_patterns'] = list(dict.fromkeys(artifacts))
            rule['_discovered_files'] = files if rule.get('install_file_groups') else []
    return prepared


def _file_group_installations(rule, cid, category):
    rows = []
    for group in rule.get('install_file_groups') or []:
        if not group or any(os.path.isabs(part) or '..' in part.replace('\\', '/').split('/') for part in group):
            continue
        suffix = group[0].replace('\\', '/')
        for path in rule.get('_discovered_files') or []:
            normalized = path.replace('\\', '/')
            if not normalized.lower().endswith('/' + suffix.lower()):
                continue
            root = path[:-len(group[0])].rstrip('/\\')
            if not all(os.path.isfile(os.path.join(root, rel)) for rel in group):
                continue
            version = _match_version(rule.get('install_file_version_pattern') or '', _read_text_limited(path, 32768))
            if not version and os.path.basename(group[-1]) == 'VERSION':
                version = _match_version(r'([0-9]+\.[0-9]+(?:\.[0-9]+)?)', _read_text_limited(os.path.join(root, group[-1]), 256))
            rows.append(ServiceInfo(rule['name'], cid, category, version=version, install_path=root, runtime_path=path, pid='null'))
    return rows[:MAX_INSTALL_CANDIDATES]


def _registry_installations(rule, cid, category, existing):
    if sys.platform != 'win32':
        return []
    rows = []
    for entry in _load_win_uninstall():
        if not any(re.fullmatch(pattern, entry.get('name', '')) for pattern in rule.get('install_registry_patterns') or []):
            continue
        location = entry.get('location') or ('registry:' + entry['name'])
        if any(row.version == entry.get('version') and row.runtime_path.startswith(location.rstrip('/\\') + os.sep) for row in existing):
            continue
        rows.append(ServiceInfo(rule['name'], cid, category, version=entry.get('version', ''), install_path=location,
                                runtime_path=location, publisher=entry.get('publisher', ''),
                                install_time=entry.get('install_time', ''), pid='null'))
    return rows[:MAX_INSTALL_CANDIDATES]


def _installed_binary_candidates(rule):
    if rule.get('install_binary_disabled'):
        return []
    try:
        binary_re = re.compile(rule.get('install_binary_regex') or r'.+', re.I)
    except re.error:
        return []
    patterns = list(rule.get('install_binary_patterns') or [])
    binary_patterns = rule.get('install_binary_names') or rule.get('binary_names') or []
    dirs = os.environ.get('PATH', '').split(os.pathsep) + _preferred_bin_dirs()
    for directory in dict.fromkeys(dirs):
        if directory and os.path.isabs(directory):
            patterns.extend(os.path.join(directory, b) for b in binary_patterns)
            if sys.platform == 'win32':
                patterns.extend(os.path.join(directory, b + '.exe') for b in binary_patterns if not b.lower().endswith('.exe'))
    patterns.extend(rule.get('install_path_hints') or [])
    candidates = []
    seen = set()
    for pattern in patterns:
        for path in _bounded_install_glob(pattern):
            if not binary_re.fullmatch(os.path.basename(path)):
                continue
            path = _realpath_path(path)
            if sys.platform == 'darwin' and rule.get('name') == 'java' and path == '/usr/bin/java':
                continue  # macOS launcher is not proof that a JVM is installed.
            key = os.path.normcase(path)
            if path and key not in seen and not _path_has_excludes(path, rule) and _installation_scope_ok(path, rule):
                seen.add(key)
                candidates.append(path)
                if len(candidates) >= MAX_INSTALL_CANDIDATES:
                    return candidates
    return candidates


_INSTALL_PACKAGES = None


def _installed_runtime_packages():
    global _INSTALL_PACKAGES
    if _INSTALL_PACKAGES is not None:
        return _INSTALL_PACKAGES
    _INSTALL_PACKAGES = []
    if sys.platform != 'linux':
        return _INSTALL_PACKAGES
    for name, meta in sorted(_dpkg_load_packages().items()):
        item = dict(meta)
        item['path'] = 'package:dpkg:' + name
        _INSTALL_PACKAGES.append(item)
    if shutil.which('rpm'):
        output = run_cmd_argv(['rpm', '-qa', '--nosignature', '--nodigest',
                               '--queryformat', '%{NAME}\t%{VERSION}\t%{VENDOR}\t%{INSTALLTIME}\n'],
                              timeout=3, max_output=MAX_DPKG_STATUS_BYTES)
        for line in output.splitlines()[:20000]:
            parts = line.split('\t')
            if len(parts) >= 3 and _SAFE_BIN_NAME_RE.match(parts[0]):
                _INSTALL_PACKAGES.append({'name': parts[0], 'version': _clean_pkg_version(parts[1]),
                                          'publisher': parts[2], 'install_time': _format_install_time(parts[3] if len(parts) > 3 else ''),
                                          'path': 'package:rpm:' + parts[0]})
    return _INSTALL_PACKAGES


_PKG_SUB_SUFFIXES = (
    "-headless", "-minimal", "-jdk", "-jre", "-devel", "-dev",
    "-core", "-common", "-base", "-bin", "-libs", "-cli", "-server", "-utils",
)


def _version_base_keys(version):
    # type: (str) -> Set[str]
    cleaned = _clean_pkg_version(version).lower()
    if not cleaned:
        return set()
    keys = {cleaned}
    upstream = re.split(r"[-+~]", cleaned, 1)[0]
    if upstream:
        keys.add(upstream)
        m = re.match(r"^(\d+\.\d+\.\d+)\.\d+$", upstream)
        if m:
            keys.add(m.group(1))
    return keys


def _package_family_name(pkg_name):
    # type: (str) -> str
    name = (pkg_name or "").strip().lower()
    if not name:
        return ""
    changed = True
    while changed:
        changed = False
        for suffix in _PKG_SUB_SUFFIXES:
            if name.endswith(suffix) and len(name) > len(suffix):
                name = name[:-len(suffix)]
                changed = True
                break
    if re.match(r"^python(?:[23](?:\.\d+)*)?$", name):
        return "python"
    return name


def _package_manager_of(path):
    # type: (str) -> str
    if not path or not path.startswith("package:"):
        return ""
    parts = path.split(":", 2)
    return parts[1].lower() if len(parts) >= 2 else ""


def _collect_runtime_installations(rule, category_id, category_name, packages):
    rows = []
    owned = set()
    owned_families = set()
    covered_versions = set()
    for exe in _installed_binary_candidates(rule):
        meta = _os_package_for_path(exe, rule['name'])
        if meta.get('name'):
            owned.add(meta['name'])
            fam = _package_family_name(meta['name'])
            if fam:
                owned_families.add(fam)
        ver = _clean_pkg_version(_version_from_installed_binary(rule, exe))
        covered_versions.update(_version_base_keys(ver))
        covered_versions.update(_version_base_keys(meta.get('version', '')))
        rows.append(ServiceInfo(name=rule['name'], category_id=category_id,
                                category_name=category_name,
                                version=ver,
                                install_path=str(Path(exe).parent), runtime_path=exe,
                                publisher=meta.get('publisher') or _publisher_from_path(exe, rule),
                                install_time=meta.get('install_time', ''),
                                config_path=extract_config_path(rule, None, str(Path(exe).parent)), pid='null'))
    for artifact in _dependency_paths(rule.get('install_artifact_patterns') or [], MAX_INSTALL_CANDIDATES):
        version = _archive_product_version(artifact)
        if version is None:
            continue
        meta = _os_package_for_path(artifact, rule['name'])
        if os.path.basename(artifact).lower() in [name.lower() for name in rule.get('install_artifact_versionless_names') or []]:
            version = ''
            if not any(re.fullmatch(pattern, meta.get('name', '')) for pattern in rule.get('install_package_patterns') or []):
                meta = {}
        version = (rule.get('_artifact_versions') or {}).get(artifact, meta.get('version') or version)
        if meta.get('name'):
            owned.add(meta['name'])
            fam = _package_family_name(meta['name'])
            if fam:
                owned_families.add(fam)
        covered_versions.update(_version_base_keys(version))
        rows.append(ServiceInfo(rule['name'], category_id, category_name,
                                version=_clip(version, 80),
                                install_path=str(Path(artifact).parent), runtime_path=artifact,
                                publisher=meta.get('publisher') or rule.get('publisher', ''),
                                install_time=meta.get('install_time', ''),
                                config_path=extract_config_path(rule, None, str(Path(artifact).parent)), pid='null'))
        if len(rows) >= MAX_INSTALL_CANDIDATES:
            break
    patterns = []
    for pattern in rule.get('install_package_patterns') or []:
        try:
            patterns.append(re.compile(pattern))
        except re.error:
            continue
    seen_pkg_keys = set()
    for meta in packages[:20000]:
        if len(rows) >= MAX_INSTALL_CANDIDATES:
            break
        pkg_name = meta.get('name', '')
        if pkg_name in owned:
            continue
        if not any(p.fullmatch(pkg_name) for p in patterns):
            continue
        pkg_ver = meta.get('version', '')
        pkg_keys = _version_base_keys(pkg_ver)
        pkg_family = _package_family_name(pkg_name)
        pkg_mgr = _package_manager_of(meta.get('path', ''))
        if pkg_keys and (pkg_keys & covered_versions):
            continue
        if not pkg_keys and pkg_family and pkg_family in owned_families:
            continue
        dedup_fam = pkg_family or pkg_name.lower()
        dedup_keys = {(pkg_mgr, dedup_fam, k) for k in pkg_keys} if pkg_keys else {(pkg_mgr, dedup_fam, "")}
        if dedup_keys & seen_pkg_keys:
            continue
        seen_pkg_keys.update(dedup_keys)
        rows.append(ServiceInfo(name=rule['name'], category_id=category_id,
                                category_name=category_name, version=pkg_ver,
                                install_path=meta['path'], runtime_path=meta['path'],
                                publisher=meta.get('publisher', '') or rule.get('publisher', ''),
                                install_time=meta.get('install_time', ''),
                                config_path=extract_config_path(rule, None, ''), pid='null'))
    rows.extend(_file_group_installations(rule, category_id, category_name))
    rows.extend(_registry_installations(rule, category_id, category_name, rows))
    return rows[:MAX_INSTALL_CANDIDATES]


def _installation_root(path):
    if not path or path.startswith(('package:', 'registry:', '[')):
        return ''
    normalized = _realpath_path(path).replace('\\', '/').rstrip('/')
    for marker in ('/bin/', '/sbin/', '/lib/', '/lib64/', '/libs/', '/target/', '/modules/', '/wp-includes/'):
        if marker in normalized:
            normalized = normalized.split(marker, 1)[0]
            break
    else:
        if normalized.endswith(('/bin', '/sbin', '/lib', '/libs', '/target')):
            normalized = normalized.rsplit('/', 1)[0]
        elif os.path.isfile(path) or normalized.endswith(('.jar', '.war', '.php', '.exe')):
            normalized = normalized.rsplit('/', 1)[0]
    if normalized.lower() in ('', '/', '/usr', '/usr/local', '/opt', '/data', '/srv', '/app', '/www/server', '/etc', 'c:/program files', 'c:/windows/system32'):
        return ''
    return os.path.normcase(normalized)


def _same_installation(left, right):
    if left.name.lower() != right.name.lower():
        return False
    a, b = left.runtime_path, right.runtime_path
    # Namespace-decorated container paths never merge with host installations.
    if a.startswith('[') != b.startswith('['):
        return False
    if a and b:
        if os.path.normcase(_realpath_path(a)) == os.path.normcase(_realpath_path(b)):
            return True
        if a.startswith('package:') or b.startswith('package:'):
            package, other = (a, b) if a.startswith('package:') else (b, a)
            if other.startswith(('[', 'package:', 'registry:')):
                return False
            pkg_name = package.split(':', 2)[-1]
            other_pkg = _os_package_for_path(other, left.name).get('name', '')
            if pkg_name and pkg_name == other_pkg:
                return True
            left_keys, right_keys = _version_base_keys(left.version), _version_base_keys(right.version)
            if left_keys and right_keys and (left_keys & right_keys):
                return True
            if pkg_name and other_pkg and _package_family_name(pkg_name) == _package_family_name(other_pkg) and not (left_keys and right_keys):
                return True
            return False
    for installed, running in ((left, right), (right, left)):
        if not _has_live_pid(running):
            continue
        evidence = getattr(running, 'evidence_paths', [])
        if installed.runtime_path and any(os.path.normcase(_realpath_path(installed.runtime_path)) == os.path.normcase(_realpath_path(path)) for path in evidence):
            return True
        root = _installation_root(installed.install_path or installed.runtime_path)
        targets = [running.install_path] + evidence
        if root and any(root == _installation_root(path) for path in targets if path):
            return True
    return bool(left.install_path and right.install_path and
                os.path.normcase(_realpath_path(left.install_path)) == os.path.normcase(_realpath_path(right.install_path)) and not (a and b))


def _merge_installed_components(existing, installed):
    result = list(existing)
    for item in installed:
        matched = [old for old in result if _same_installation(item, old)]
        if matched:
            for old in matched:
                if not old.version:
                    old.version = item.version
                if not old.publisher:
                    old.publisher = item.publisher
                if not old.install_time:
                    old.install_time = item.install_time
        else:
            result.append(item)
    return result


def _bind_metadata_runtime(metadata, running):
    for item in metadata:
        matched = [row for row in running if _has_live_pid(row) and _same_installation(item, row)]
        if matched:
            item.pid = ','.join(sorted(set(pid for row in matched for pid in row.pid.split(',') if pid)))
            item.port = ','.join(sorted(set(port for row in matched for port in row.port.split(',') if port)))
    return metadata


def _attach_installed_processes(installed, processes, pid_ports):
    """Attach runtime state only when an installed file is direct process evidence."""
    by_path = {}  # type: Dict[str, Set[str]]
    for process in processes:
        pid = str(process.get('pid') or '').strip()
        if not pid or pid == str(os.getpid()) or process.get('is_container'):
            continue
        paths = []
        exe = _resolve_process_exe(process, {})
        if exe and os.path.isfile(exe):
            paths.append(exe)
        paths.extend(_argument_file_paths(process.get('cmdline', '')))
        for path in paths:
            if not os.path.isfile(path):
                continue
            key = os.path.normcase(_realpath_path(path))
            by_path.setdefault(key, set()).add(pid)

    attached = []
    for item in installed:
        if _has_live_pid(item) or not item.runtime_path or item.runtime_path.startswith(('package:', 'registry:', '[')):
            attached.append(item)
            continue
        key = os.path.normcase(_realpath_path(item.runtime_path))
        pids = sorted(by_path.get(key, set()), key=lambda value: int(value) if value.isdigit() else value)
        if pids:
            item.pid = _clip(','.join(pids), 120)
            item.port = _clip(find_ports_for_pids(pids, pid_ports) or
                              find_ports_for_pids(pids, ports_for_pids(pids)), 80)
            item.evidence_paths = [item.runtime_path]
        attached.append(item)
    return attached


# Dependency readers never import packages or extract archives onto disk.
MAX_DEPENDENCY_FILES = 200
MAX_JAVA_ARCHIVES = 32
MAX_JAVA_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_JAVA_ENTRIES = 4096
MAX_JAVA_CENTRAL_BYTES = 2 * 1024 * 1024
MAX_JAVA_NESTED_BYTES = 8 * 1024 * 1024
MAX_JAVA_EXPANDED_BYTES = 32 * 1024 * 1024
MAX_DEP_METADATA_BYTES = 64 * 1024


def _dependency_paths(patterns, limit=MAX_DEPENDENCY_FILES):
    seen = set()
    for pattern in patterns:
        for path in _bounded_install_glob(pattern):
            path = _realpath_path(path)
            if path in seen:
                continue
            seen.add(path)
            yield path
            if len(seen) >= limit:
                return


def _metadata_fields(text, separator=':'):
    values = {}
    for line in text.splitlines():
        if not line.strip() and separator == ':':
            break  # RFC822 header section only, not the package description.
        if separator in line and not line.startswith((' ', '\t', '#', '!')):
            key, value = line.split(separator, 1)
            values[key.strip().lower()] = value.strip()
    return values


def collect_python_metadata_components(rules, installed):
    if not rules:
        return []
    wanted = {}
    normalize = lambda s: re.sub(r'[-_.]+', '-', s).lower()
    for cid, cat in rules.get('categories', {}).items():
        for rule in cat.get('services', []):
            if _rule_is_enterprise(cid, cat, rule):
                for package in rule.get('python_package_names') or []:
                    wanted[normalize(package)] = rule['name']
    patterns = list((rules.get('dependency_scan') or {}).get('python_metadata_patterns') or [])
    # Read only selected package identities, including environments discovered via PATH.
    for comp in installed:
        if comp.name == 'python' and not comp.runtime_path.startswith('package:'):
            prefix = str(Path(comp.runtime_path).parent.parent)
            patterns.extend([prefix + '/lib/python*/site-packages/*.dist-info/METADATA',
                             prefix + '/Lib/site-packages/*.dist-info/METADATA'])
    selected_patterns = []
    for pattern in patterns:
        if '*.dist-info' in pattern:
            for package in sorted(wanted):
                package_glob = ''.join('[' + ch.lower() + ch.upper() + ']' if ch.isalpha() else '[-_.]' if ch == '-' else ch for ch in package)
                selected_patterns.append(pattern.replace('*.dist-info', package_glob + '-*.dist-info'))
        else:
            selected_patterns.append(pattern)
    rows = []
    for path in _dependency_paths(selected_patterns):
        meta = _metadata_fields(_read_text_limited(path, MAX_DEP_METADATA_BYTES))
        name = wanted.get(normalize(meta.get('name', '')))
        version = meta.get('version', '')
        if name and version:
            rows.append(ServiceInfo(name, 'app_component', '应用组件', version=_clip(version, 80),
                                    install_path=str(Path(path).parent), runtime_path=path, pid='null'))
    return rows


def _bounded_zip(source):
    # Inspect EOCD before zipfile allocates the central directory; reject ZIP64/multi-disk.
    source.seek(0, 2)
    size = source.tell()
    if size > MAX_JAVA_ARCHIVE_BYTES or size < 22:
        return None
    source.seek(max(0, size - 65557))
    tail = source.read(65557)
    pos = tail.rfind(b'PK\x05\x06')
    if pos < 0 or len(tail) - pos < 22:
        return None
    disk, central_disk, disk_entries, entries, central_size = struct.unpack_from('<HHHHI', tail, pos + 4)
    comment_size = struct.unpack_from('<H', tail, pos + 20)[0]
    if (disk or central_disk or disk_entries != entries or entries > MAX_JAVA_ENTRIES or
            entries == 65535 or central_size > MAX_JAVA_CENTRAL_BYTES or
            pos + 22 + comment_size != len(tail)):
        return None
    source.seek(0)
    try:
        archive = zipfile.ZipFile(source)
        if len(archive.infolist()) > MAX_JAVA_ENTRIES:
            archive.close()
            return None
        return archive
    except (OSError, ValueError, zipfile.BadZipFile):
        return None


def _zip_read_entry(archive, entry, limit, budget):
    if entry.file_size > limit or entry.file_size > budget[0] or entry.flag_bits & 1:
        return b''
    # Prevent an under-reported size from causing an unbounded decompression.
    try:
        with archive.open(entry) as handle:
            data = handle.read(min(limit, budget[0]) + 1)
        if len(data) > limit or len(data) > budget[0]:
            return b''
        budget[0] -= len(data)
        return data
    except (OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error, zipfile.BadZipFile):
        return b''


def _java_archive_components(source, label, budget, depth=0):
    archive = _bounded_zip(source)
    if archive is None:
        return []
    found = []
    with archive:
        name, version = _jar_sca_match(label.rsplit('!/', 1)[-1])
        own = (name, version) if name else None
        pom = []
        manifest = {}
        for entry in archive.infolist():
            path = entry.filename.replace('\\', '/')
            if path == 'META-INF/MANIFEST.MF':
                manifest = _metadata_fields(_zip_read_entry(archive, entry, MAX_DEP_METADATA_BYTES, budget).decode('utf-8', 'replace'))
            elif path.startswith('META-INF/maven/') and path.endswith('/pom.properties'):
                props = _metadata_fields(_zip_read_entry(archive, entry, MAX_DEP_METADATA_BYTES, budget).decode('utf-8', 'replace'), '=')
                artifact, ver = props.get('artifactid', ''), props.get('version', '')
                comp, parsed = _jar_sca_match(artifact + '-' + ver + '.jar')
                if comp and parsed:
                    pom.append((comp, parsed))
        # Metadata is authoritative for renamed or versionless JARs.
        unique = set(pom)
        manifest_version = manifest.get('implementation-version') or manifest.get('bundle-version') or ''
        for title in (manifest.get('implementation-title', ''), manifest.get('bundle-name', '')):
            comp, parsed = _jar_sca_match(title + '-' + manifest_version + '.jar')
            if comp and parsed:
                unique.add((comp, parsed))
        if own and not any(n == own[0] for n, _ in unique):
            own_ver = manifest.get('implementation-version') or manifest.get('bundle-version') or own[1]
            unique.add((own[0], own_ver))
        for name, ver in sorted(unique):
            found.append((name, ver, label))
        if depth < 2:
            for entry in archive.infolist():
                path = entry.filename.replace('\\', '/')
                if ((path.startswith('BOOT-INF/lib/') or path.startswith('WEB-INF/lib/')) and
                        path.lower().endswith('.jar') and len(found) < MAX_SCA_COMPONENTS):
                    data = _zip_read_entry(archive, entry, MAX_JAVA_NESTED_BYTES, budget)
                    if data:
                        found.extend(_java_archive_components(io.BytesIO(data), label + '!/' + path, budget, depth + 1))
        return found[:MAX_SCA_COMPONENTS]


def _scan_java_archive(path, budget):
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_JAVA_ARCHIVE_BYTES:
            return []
        with open(path, 'rb') as source:
            return _java_archive_components(source, path, budget)
    except (OSError, ValueError, zipfile.BadZipFile):
        return []


def _archive_manifest_fields(path):
    try:
        if not os.path.isfile(path) or os.stat(path).st_size > MAX_JAVA_ARCHIVE_BYTES:
            return {}
        with open(path, 'rb') as source:
            archive = _bounded_zip(source)
            if archive is None:
                return {}
            with archive:
                for entry in archive.infolist():
                    if entry.filename == 'META-INF/MANIFEST.MF':
                        return _metadata_fields(_zip_read_entry(archive, entry, MAX_DEP_METADATA_BYTES, [MAX_DEP_METADATA_BYTES]).decode('utf-8', 'replace'))
    except (OSError, ValueError, zipfile.BadZipFile):
        pass
    return {}


def _archive_product_version(path):
    try:
        with open(path, 'rb') as source:
            archive = _bounded_zip(source)
            if archive is None:
                return None  # Not an archive: no product installation evidence.
            with archive:
                for entry in archive.infolist():
                    if entry.filename == 'META-INF/MANIFEST.MF':
                        fields = _metadata_fields(_zip_read_entry(archive, entry, MAX_DEP_METADATA_BYTES,
                                                                 [MAX_DEP_METADATA_BYTES]).decode('utf-8', 'replace'))
                        return fields.get('implementation-version') or fields.get('bundle-version') or ''
                return ''
    except (OSError, ValueError, zipfile.BadZipFile):
        return None


def _java_archive_candidates(processes, rules):
    # Associate only archives read from the process' actual arguments with its PID.
    candidates = {}
    for proc in processes:
        if not _is_jvm_process(proc):
            continue
        paths = list(_iter_mapped_jars(proc.get('pid', '')))
        cmdline = proc.get('cmdline', '') or ''
        paths.extend(_parse_classpath_tokens(cmdline))
        for match in re.finditer(r'(?:^|\s)-jar\s+(?:"([^"]+)"|\x27([^\x27]+)\x27|(\S+))', cmdline):
            paths.append(next(v for v in match.groups() if v))
        for raw in paths:
            if not os.path.isabs(raw):
                cwd = get_process_cwd(proc.get('pid', ''))
                if not cwd:
                    continue
                raw = os.path.join(cwd, raw)
            resolved = _bounded_install_glob(raw + '.jar' if raw.endswith('*') else raw) if any(ch in raw for ch in '*?[') else [raw]
            for item in resolved:
                if not item.lower().endswith(('.jar', '.war')):
                    continue
                path = _realpath_path(item)
                candidates.setdefault(path, set())
                if proc.get('pid'):
                    candidates[path].add(proc['pid'])
                if len(candidates) >= MAX_JAVA_ARCHIVES:
                    return candidates
    config = (rules or {}).get('dependency_scan') or {}
    patterns = list(config.get('java_archive_patterns') or [])
    for cat in (rules or {}).get('categories', {}).values():
        for rule in cat.get('services', []):
            if rule.get('enterprise') is not False and cat.get('enterprise') is not False:
                patterns.extend(rule.get('install_artifact_patterns') or [])
    for path in _dependency_paths(patterns, MAX_JAVA_ARCHIVES):
        if len(candidates) >= MAX_JAVA_ARCHIVES:
            break
        candidates.setdefault(path, set())
    return candidates


def collect_install_detected_components(rules):
    # type: (Optional[Dict[str, Any]]) -> List[ServiceInfo]
    """白名单已安装开发工具：PATH / Homebrew / npm / App，不要求进程在跑。"""
    if not rules or not rules.get("categories"):
        return []
    components = []  # type: List[ServiceInfo]
    seen = set()  # type: Set[str]
    count = 0
    for category_id, category in rules.get("categories", {}).items():
        category_name = category.get("name", category_id)
        for rule in category.get("services", []):
            if not rule.get("install_detect"):
                continue
            if not _rule_is_enterprise(category_id, category, rule):
                continue
            if rule.get('install_package_patterns') or rule.get("install_binary_patterns") or rule.get("install_artifact_patterns") or rule.get('install_file_groups') or rule.get('install_registry_patterns'):
                components.extend(_collect_runtime_installations(rule, category_id, category_name, _installed_runtime_packages()))
                if not any(rule.get(field) for field in ('registry_preset', 'registry_lookups', 'npm_packages', 'app_names', 'app_bundle_ids', 'fs_markers')):
                    continue
            name = rule.get("name") or ""
            if not name or name.lower() in seen:
                continue
            if count >= MAX_INSTALL_DETECT:
                break
            version = ""
            install_path = ""
            publisher = ""

            app = _macos_app_info(rule)
            if app.get("path"):
                version = app.get("version") or ""
                install_path = app.get("path") or ""
                publisher = app.get("publisher") or ""

            if not version:
                for pkg in rule.get("npm_packages") or []:
                    meta = _npm_package_meta(pkg)
                    if meta.get("version"):
                        version = meta["version"]
                        install_path = meta.get("path") or ""
                        publisher = meta.get("publisher") or ""
                        break

            if not version:
                reg = _win_registry_rule_info(rule)
                if reg.get("version"):
                    version = reg.get("version") or ""
                    install_path = install_path or (reg.get("path") or "")
                    publisher = publisher or (reg.get("publisher") or "")

            exe_path = ""
            for binary in rule.get("binary_names") or []:
                cand = _find_installed_binary(binary)
                if cand and not _path_has_excludes(cand, rule):
                    exe_path = cand
                    break
            if exe_path and not install_path:
                install_path = str(Path(exe_path).parent)
            if exe_path and not version:
                version = _version_from_installed_binary(rule, exe_path)

            if not install_path:
                for hint in rule.get("install_path_hints") or []:
                    expanded = _expand_hint_path(hint)
                    if not expanded or _path_has_excludes(expanded, rule):
                        continue
                    try:
                        is_file = os.path.isfile(expanded)
                        is_dir = os.path.isdir(expanded)
                    except OSError:
                        continue
                    if is_file:
                        install_path = expanded
                        if not exe_path:
                            exe_path = expanded
                        if not version:
                            version = _version_from_installed_binary(rule, expanded)
                        break
                    if is_dir:
                        install_path = expanded
                        break

            if not version or not install_path:
                marker = _fs_marker_info(rule)
                if marker.get("path"):
                    install_path = install_path or marker.get("path") or ""
                    version = version or marker.get("version") or ""

            if not install_path and not version:
                continue
            if not version and not exe_path:
                continue
            seen.add(name.lower())
            count += 1
            if not publisher:
                publisher = _publisher_from_path(exe_path or install_path, rule)
            components.append(ServiceInfo(
                name=name,
                category_id=category_id,
                category_name=category_name,
                version=_clip(_clean_pkg_version(version), 80),
                install_path=_clip(install_path, 240),
                pid="null",
                publisher=_clip(publisher, 160),
                runtime_path=_clip(exe_path or install_path, 240),
            ))
        if count >= MAX_INSTALL_DETECT:
            break
    return components


def _load_win_uninstall():
    # type: () -> List[Dict[str, str]]
    global _WIN_UNINSTALL
    if _WIN_UNINSTALL is not None:
        return _WIN_UNINSTALL
    entries = []  # type: List[Dict[str, str]]
    if winreg is None or sys.platform != "win32":
        _WIN_UNINSTALL = entries
        return entries
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, subkey in roots:
        try:
            key = winreg.OpenKey(hive, subkey)
        except OSError:
            continue
        try:
            count = min(winreg.QueryInfoKey(key)[0], 2000)
            for index in range(count):
                try:
                    child_name = winreg.EnumKey(key, index)
                    child = winreg.OpenKey(key, child_name)
                except OSError:
                    continue
                try:
                    def _reg_str(name):
                        try:
                            value, _typ = winreg.QueryValueEx(child, name)
                            return str(value or "").strip()
                        except OSError:
                            return ""

                    display = _reg_str("DisplayName")
                    version = _clean_pkg_version(_reg_str("DisplayVersion"))
                    if not display or not version:
                        continue
                    entries.append({
                        "name": display,
                        "version": version,
                        "publisher": _reg_str("Publisher")[:160],
                        "location": _reg_str("InstallLocation"),
                        "icon": _reg_str("DisplayIcon"),
                        "install_time": _format_windows_install_date(_reg_str("InstallDate")),
                    })
                finally:
                    try:
                        winreg.CloseKey(child)
                    except OSError:
                        pass
        finally:
            try:
                winreg.CloseKey(key)
            except OSError:
                pass
    _WIN_UNINSTALL = entries
    return entries


def _win_uninstall_lookup(path, name=""):
    # type: (str, str) -> Dict[str, str]
    if sys.platform != "win32":
        return {}
    path_n = os.path.normpath(path or "").lower()
    name_l = (name or Path(path_n).stem).lower() if (name or path_n) else ""
    best = {}  # type: Dict[str, str]
    best_score = 0
    for item in _load_win_uninstall():
        loc = os.path.normpath(item.get("location") or "").lower()
        icon = os.path.normpath((item.get("icon") or "").split(",")[0]).lower()
        display = (item.get("name") or "").lower()
        score = 0
        if path_n and loc and (path_n.startswith(loc.rstrip("\\") + "\\") or path_n.startswith(loc)):
            score += 3
        if path_n and icon and (path_n == icon or path_n.startswith(os.path.dirname(icon))):
            score += 2
        if name_l and name_l in display:
            score += 1
        if score > best_score:
            best_score = score
            best = item
    if best_score < 2:
        return {}
    return {
        "name": best.get("name", ""),
        "version": best.get("version", ""),
        "publisher": best.get("publisher", ""),
        "install_time": best.get("install_time", ""),
    }


def _os_package_for_path(path, name=""):
    # type: (str, str) -> Dict[str, str]
    path = _realpath_path(path)
    if not path:
        return {}
    cached = _OS_PKG_CACHE.get(path)
    if cached is not None:
        return cached
    meta = {}  # type: Dict[str, str]
    if sys.platform == "win32":
        meta = _win_uninstall_lookup(path, name)
    elif sys.platform == "linux":
        meta = _dpkg_lookup_path(path)
        if not meta.get("version"):
            meta = _rpm_lookup_path(path)
    _OS_PKG_CACHE[path] = meta
    return meta


def _utf16le_cstring(data, offset, limit=256):
    # type: (bytes, int, int) -> str
    end = min(len(data), offset + limit)
    parts = []
    pos = offset
    while pos + 1 < end:
        unit = data[pos:pos + 2]
        if unit == b"\x00\x00":
            break
        parts.append(unit)
        pos += 2
    if not parts:
        return ""
    try:
        return b"".join(parts).decode("utf-16-le", errors="ignore").strip()
    except UnicodeError:
        return ""


def _pe_version_from_vs_blob(blob):
    # type: (bytes) -> str
    if not blob or len(blob) < 40:
        return ""
    keys = ("ProductVersion", "FileVersion")
    for key in keys:
        needle = (key + "\x00").encode("utf-16-le")
        idx = blob.find(needle)
        if idx < 0:
            continue
        pos = idx + len(needle)
        while pos + 1 < len(blob) and blob[pos:pos + 2] == b"\x00\x00":
            pos += 2
        value = _utf16le_cstring(blob, pos, 128)
        value = value.replace(",", ".").replace(" ", "")
        value = _clean_pkg_version(value)
        if value and re.search(r"\d", value):
            return value
    sig_at = blob.find(b"\xbd\x04\xef\xfe")
    if sig_at >= 0 and sig_at + 28 <= len(blob):
        ms = struct.unpack_from("<I", blob, sig_at + 8)[0]
        ls = struct.unpack_from("<I", blob, sig_at + 12)[0]
        version = "{}.{}.{}.{}".format(ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
        if version != "0.0.0.0":
            return version
    return ""


def _pe_rva_to_offset(sections, rva):
    # type: (List[Tuple[int, int, int]], int) -> int
    for va, size, raw in sections:
        if va <= rva < va + max(size, 1):
            return raw + (rva - va)
    return -1


def _parse_pe_versioninfo(path):
    # type: (str) -> str
    """解析 PE 资源目录中的 RT_VERSION / VS_VERSIONINFO。"""
    fd = _open_regular_readonly(path)
    if fd < 0:
        return ""
    try:
        dos = _read_fd_slice(fd, 0, 64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            return ""
        e_lfanew = struct.unpack_from("<I", dos, 60)[0]
        if e_lfanew < 64 or e_lfanew > 1024 * 1024:
            return ""
        pe = _read_fd_slice(fd, e_lfanew, 256)
        if len(pe) < 24 or pe[:4] != b"PE\x00\x00":
            return ""
        machine_off = 4
        nsec = struct.unpack_from("<H", pe, machine_off + 2)[0]
        opt_size = struct.unpack_from("<H", pe, machine_off + 16)[0]
        opt_off = 24
        if opt_off + 2 > len(pe):
            return ""
        magic = struct.unpack_from("<H", pe, opt_off)[0]
        if magic == 0x20B:
            dd_off = opt_off + 112
        elif magic == 0x10B:
            dd_off = opt_off + 96
        else:
            return ""
        if dd_off + 24 > len(pe):
            pe = _read_fd_slice(fd, e_lfanew, opt_off + opt_size + 8)
            if dd_off + 24 > len(pe):
                return ""
        res_rva = struct.unpack_from("<I", pe, dd_off + 16)[0]
        res_size = struct.unpack_from("<I", pe, dd_off + 20)[0]
        if not res_rva or not res_size:
            return _pe_version_utf16_scan(fd)
        sec_off = e_lfanew + 24 + opt_size
        sections = []  # type: List[Tuple[int, int, int]]
        sec_blob = _read_fd_slice(fd, sec_off, min(nsec, 32) * 40)
        for i in range(min(nsec, 32)):
            rec = sec_blob[i * 40:(i + 1) * 40]
            if len(rec) < 40:
                break
            va = struct.unpack_from("<I", rec, 12)[0]
            raw_size = struct.unpack_from("<I", rec, 16)[0]
            raw_ptr = struct.unpack_from("<I", rec, 20)[0]
            sections.append((va, raw_size, raw_ptr))
        root_off = _pe_rva_to_offset(sections, res_rva)
        if root_off < 0:
            return _pe_version_utf16_scan(fd)
        blob = _pe_find_version_resource(fd, sections, root_off, res_rva)
        version = _pe_version_from_vs_blob(blob)
        if version:
            return version
        return _pe_version_utf16_scan(fd)
    except (OSError, struct.error, ValueError):
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _pe_find_version_resource(fd, sections, root_off, root_rva):
    # type: (int, List[Tuple[int, int, int]], int, int) -> bytes
    """三层资源目录：Type=16(RT_VERSION) → Name → Language → Data。"""
    stack = [(root_off, 0, None)]  # type: List[Tuple[int, int, Optional[int]]]
    seen = 0
    while stack and seen < MAX_PE_RESOURCE_WALK:
        dir_off, depth, want = stack.pop()
        seen += 1
        header = _read_fd_slice(fd, dir_off, 16)
        if len(header) < 16:
            continue
        named = struct.unpack_from("<H", header, 12)[0]
        ids = struct.unpack_from("<H", header, 14)[0]
        total = min(named + ids, 48)
        entries = _read_fd_slice(fd, dir_off + 16, total * 8)
        for i in range(total):
            if i * 8 + 8 > len(entries):
                break
            name_or_id = struct.unpack_from("<I", entries, i * 8)[0]
            data_or_dir = struct.unpack_from("<I", entries, i * 8 + 4)[0]
            entry_id = name_or_id & 0x7FFFFFFF
            if depth == 0 and not (name_or_id & 0x80000000) and entry_id != 16:
                continue
            if data_or_dir & 0x80000000:
                child_off = root_off + (data_or_dir & 0x7FFFFFFF)
                stack.append((child_off, depth + 1, entry_id))
                continue
            data_off = root_off + (data_or_dir & 0x7FFFFFFF)
            data_ent = _read_fd_slice(fd, data_off, 16)
            if len(data_ent) < 8:
                continue
            data_rva = struct.unpack_from("<I", data_ent, 0)[0]
            data_size = struct.unpack_from("<I", data_ent, 4)[0]
            if data_size <= 0 or data_size > 16 * 1024:
                continue
            file_off = _pe_rva_to_offset(sections, data_rva)
            if file_off < 0:
                continue
            return _read_fd_slice(fd, file_off, data_size)
    return b""


def _pe_version_utf16_scan(fd):
    # type: (int) -> str
    try:
        size = os.fstat(fd).st_size
    except OSError:
        return ""
    budget = min(size, 2 * 1024 * 1024)
    data = _read_fd_slice(fd, 0, budget)
    return _pe_version_from_vs_blob(data)


def _elf_is_header(data):
    # type: (bytes) -> bool
    return len(data) >= 16 and data[:4] == b"\x7fELF"


def _elf_named_version(path, names):
    # type: (str, List[str]) -> str
    """读 ELF 节区 .comment / .rodata，只匹配带产品名的版本串。"""
    fd = _open_regular_readonly(path)
    if fd < 0:
        return ""
    try:
        ident = _read_fd_slice(fd, 0, 64)
        if not _elf_is_header(ident):
            return ""
        ei_class = ident[4]
        ei_data = ident[5]
        le = ei_data != 2
        end = "<" if le else ">"
        if ei_class == 2:
            if len(ident) < 64:
                return ""
            shoff = struct.unpack_from(end + "Q", ident, 40)[0]
            shentsize = struct.unpack_from(end + "H", ident, 58)[0]
            shnum = struct.unpack_from(end + "H", ident, 60)[0]
            shstrndx = struct.unpack_from(end + "H", ident, 62)[0]
            sh_name_off, sh_offset_off, sh_size_off = 0, 24, 32
            sh_size_fmt = end + "Q"
            offset_fmt = end + "Q"
        elif ei_class == 1:
            shoff = struct.unpack_from(end + "I", ident, 32)[0]
            shentsize = struct.unpack_from(end + "H", ident, 46)[0]
            shnum = struct.unpack_from(end + "H", ident, 48)[0]
            shstrndx = struct.unpack_from(end + "H", ident, 50)[0]
            sh_name_off, sh_offset_off, sh_size_off = 0, 16, 20
            sh_size_fmt = end + "I"
            offset_fmt = end + "I"
        else:
            return ""
        if shentsize < 32 or shnum <= 0 or shnum > 128 or shoff <= 0:
            return ""
        sh_table = _read_fd_slice(fd, shoff, min(shnum, 80) * shentsize)
        if shstrndx >= shnum:
            return ""
        str_hdr = sh_table[shstrndx * shentsize:(shstrndx + 1) * shentsize]
        if len(str_hdr) < shentsize:
            return ""
        str_off = struct.unpack_from(offset_fmt, str_hdr, sh_offset_off)[0]
        str_size = struct.unpack_from(sh_size_fmt, str_hdr, sh_size_off)[0]
        shstr = _read_fd_slice(fd, str_off, min(int(str_size), 4096))
        blobs = []  # type: List[bytes]
        for i in range(min(shnum, 80)):
            rec = sh_table[i * shentsize:(i + 1) * shentsize]
            if len(rec) < shentsize:
                break
            name_off = struct.unpack_from(end + "I", rec, sh_name_off)[0]
            name = shstr[name_off:shstr.find(b"\x00", name_off)] if name_off < len(shstr) else b""
            if name not in (b".comment", b".rodata", b".data"):
                continue
            sec_off = struct.unpack_from(offset_fmt, rec, sh_offset_off)[0]
            sec_size = struct.unpack_from(sh_size_fmt, rec, sh_size_off)[0]
            limit = 4096 if name == b".comment" else MAX_ELF_RODATA
            blobs.append(_read_fd_slice(fd, int(sec_off), min(int(sec_size), limit)))
        if not blobs:
            blobs.append(_read_fd_slice(fd, 0, min(256 * 1024, MAX_EXE_HEAD * 8)))
        text = b"\x00".join(blobs).decode("latin-1", errors="replace")
        return _match_named_versions(text, names)
    except (OSError, struct.error, ValueError):
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return ""


def _match_named_versions(text, names):
    # type: (str, List[str]) -> str
    if not text:
        return ""
    needles = []  # type: List[str]
    for name in names:
        name = (name or "").strip()
        if len(name) < 2:
            continue
        needles.extend(_BIN_VERSION_ALIASES.get(name.lower(), []))
    for name in names:
        name = (name or "").strip()
        if len(name) < 2:
            continue
        needles.append(name)
    seen = set()  # type: Set[str]
    for needle in needles:
        key = needle.lower()
        if not key or key in seen:
            continue
        seen.add(key)
        escaped = re.escape(needle)
        patterns = (
            escaped + r"[/ ]v?(\d+\.\d+(?:\.\d+)?(?:[-+.][\w]+)*)",
            escaped + r"[_ ](\d+\.\d+(?:\.\d+)?[p\d]*)",
            escaped + r" version[: ]+v?(\d+\.\d+(?:\.\d+)*)",
        )
        for pattern in patterns:
            version = _match_version(pattern, text)
            if version and re.search(r"\d", version) and "gcc" not in version.lower():
                return version
    return ""


def _version_from_binary_metadata(path, name=""):
    # type: (str, str) -> str
    path = _realpath_path(path)
    if not path:
        return ""
    cached = _BIN_META_CACHE.get(path)
    if cached is not None:
        return cached
    version = ""
    fd = _open_regular_readonly(path)
    if fd < 0:
        _BIN_META_CACHE[path] = ""
        return ""
    try:
        head = os.read(fd, 8)
    except OSError:
        head = b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if head[:2] == b"MZ":
        version = _parse_pe_versioninfo(path)
    elif head[:4] == b"\x7fELF":
        names = [name, Path(path).name]
        if names[1].lower().endswith(".exe"):
            names[1] = names[1][:-4]
        version = _elf_named_version(path, [n for n in names if n])
    _BIN_META_CACHE[path] = version or ""
    return version


def _version_from_os_inventory(path, name=""):
    # type: (str, str) -> str
    meta = _os_package_for_path(path, name)
    return meta.get("version", "")


def _looks_unpacked_install(path):
    # type: (str) -> bool
    """tar.gz 解压到 /opt、Tomcat/WebLogic 等才值得爬旁路版本文件。"""
    low = (path or "").replace("\\", "/").lower()
    if not low:
        return False
    markers = (
        "/opt/", "/usr/local/", "tomcat", "weblogic", "middleware",
        "/var/www/", "jdk", "jre", "node_modules",
    )
    return any(marker in low for marker in markers)


def _read_version_sidecars(install_path, exe_path, pattern, rule_name=""):
    # type: (str, str, str, str) -> str
    rule_low = (rule_name or "").lower()
    roots = []  # type: List[Path]
    for raw in (install_path, exe_path):
        if not raw:
            continue
        p = Path(raw)
        for _ in range(5):
            roots.append(p)
            parent = p.parent
            if str(parent) == str(p):
                break
            p = parent
    seen = set()  # type: Set[str]
    names = (
        "release", "RELEASE", "VERSION", "version.txt", ".version", "version",
        "RELEASE-NOTES", "RELEASE-NOTES.txt", "version.json",
        "META-INF/MANIFEST.MF", "MANIFEST.MF",
    )
    for root in roots:
        key = str(root)
        if key in seen:
            continue
        seen.add(key)
        low = key.replace("\\", "/").lower()
        # 不要爬到 Homebrew 前缀去读别的软件的头文件
        if low.endswith("/opt/homebrew") or low.endswith("/usr/local") or low.endswith("/usr"):
            continue
        for name in names:
            text = _read_text_limited(root / name, 4096)
            if not text:
                continue
            version = _match_version(pattern, text) if (pattern and _pattern_is_specific(pattern)) else ""
            if not version and (rule_low in ("java", "jdk", "jre") or "java_version" in (pattern or "").lower()):
                m = re.search(r'JAVA_VERSION="([^"]+)"', text)
                if m:
                    version = m.group(1)
            if not version and rule_low == "go":
                m = re.search(r"^go(\d+\.\d+(?:\.\d+)?)\b", text, re.I | re.M)
                if m:
                    version = m.group(1)
            if not version and name in ("META-INF/MANIFEST.MF", "MANIFEST.MF"):
                for key in ("Implementation-Version", "Specification-Version", "Bundle-Version"):
                    m = re.search(r"^{}:\s*(\S+)".format(key), text, re.I | re.M)
                    if m:
                        version = m.group(1).strip()
                        break
            if not version and name == "version.json":
                m = re.search(r'"(?:version|Version)"\s*:\s*"([^"]+)"', text)
                if m:
                    version = m.group(1).strip()
            if not version and rule_low in ("", "tomcat"):
                m = re.search(r"Apache Tomcat Version\s+([\d.]+)", text, re.I)
                if m:
                    version = m.group(1)
            if version:
                return version
        if len(seen) >= 10:
            break
    return ""


def _parse_node_version_h(text):
    # type: (str) -> str
    if not text:
        return ""
    parts = []
    for key in ("NODE_MAJOR_VERSION", "NODE_MINOR_VERSION", "NODE_PATCH_VERSION"):
        m = re.search(r"#define\s+" + key + r"\s+(\d+)", text)
        if not m:
            return ""
        parts.append(m.group(1))
    return ".".join(parts)


def _realpath_path(path):
    # type: (str) -> str
    if not path:
        return ""
    try:
        return os.path.realpath(path)
    except OSError:
        return path


def _resolve_process_exe(proc, rule=None):
    # type: (Dict[str, str], Optional[Dict[str, Any]]) -> str
    pid = proc.get("pid", "")
    exe_path = proc.get("exe") or get_process_exe_path(pid)
    if exe_path:
        return _realpath_path(exe_path)
    cmdline = proc.get("cmdline", "") or ""
    tokens = cmdline.split()
    if tokens:
        cand = tokens[0].strip('"').strip("'")
        if cand.startswith("/") or (os.path.sep in cand and not cand.startswith("-")):
            return _realpath_path(cand)
        resolved = resolve_binary_path(cand, pid)
        if resolved:
            return _realpath_path(resolved)
    for binary in (rule or {}).get("binary_names", []) or []:
        resolved = resolve_binary_path(binary, pid)
        if resolved:
            return _realpath_path(resolved)
    return ""


def _scan_exe_for_node_version(path):
    # type: (str) -> str
    """在 node 二进制里找 node.js/vX.Y.Z。"""
    if not path:
        return ""
    fd = _open_regular_readonly(path)
    if fd < 0:
        return ""
    try:
        size = os.fstat(fd).st_size
        if size <= 0:
            return ""
        chunk = 256 * 1024
        overlap = 64
        budget = min(size, MAX_EXE_SCAN)
        pos = 0
        prev = b""
        while pos < budget:
            data = os.read(fd, min(chunk, budget - pos))
            if not data:
                break
            blob = prev + data
            m = _NODE_BIN_VER_RE.search(blob)
            if m:
                return m.group(1).decode("ascii", errors="ignore")
            pos += len(data)
            prev = blob[-overlap:]
    except OSError:
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return ""


def _is_app_bundle_path(text):
    # type: (str) -> bool
    lowered = (text or "").replace("\\", "/").lower()
    return ".app/" in lowered or lowered.endswith(".app")


def _pattern_is_specific(pattern):
    # type: (str) -> bool
    """带文字锚点的版本正则才能拿去扫二进制/路径，避免 ([\d.]+) 误匹配。"""
    if not pattern:
        return False
    stripped = re.sub(r"\(\?[imsxauL-]+:?", "", pattern)
    stripped = re.sub(r"\\[A-Za-z]", "", stripped)
    return bool(re.findall(r"[A-Za-z]{2,}", stripped))


def _scan_exe_for_pattern(path, pattern, budget=MAX_EXE_PATTERN_SCAN):
    # type: (str, str, int) -> str
    if not path or not pattern or not _pattern_is_specific(pattern):
        return ""
    fd = _open_regular_readonly(path)
    if fd < 0:
        return ""
    try:
        size = os.fstat(fd).st_size
        if size <= 0:
            return ""
        chunk = 256 * 1024
        overlap = max(128, min(4096, len(pattern) * 8))
        limit = min(size, budget)
        pos = 0
        prev = b""
        while pos < limit:
            data = os.read(fd, min(chunk, limit - pos))
            if not data:
                break
            blob = prev + data
            version = _match_version(pattern, blob.decode("latin-1", errors="replace"))
            if version and re.search(r"\d+", version):
                return version
            pos += len(data)
            prev = blob[-overlap:]
    except OSError:
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return ""


def _format_node_version(version):
    # type: (str) -> str
    version = (version or "").strip()
    if not version:
        return ""
    if version.lower().startswith("v"):
        return "v" + version[1:] if version[1:] else version
    if re.match(r"^\d+\.\d+", version):
        return "v" + version
    return version


def _system_node_exe():
    # type: () -> str
    return _realpath_path(resolve_binary_path("node"))


def _node_version_from_exe(exe_path):
    # type: (str) -> str
    exe_path = _realpath_path(exe_path)
    if not exe_path:
        return ""
    text = exe_path.replace("\\", "/")
    m = _NODE_INSTALL_VER_RE.search(text)
    if m:
        for group in m.groups():
            if group:
                return group
    m = re.search(r"/v(\d+\.\d+\.\d+)/", text)
    if m:
        return m.group(1)
    if _is_app_bundle_path(exe_path):
        return ""
    p = Path(exe_path)
    for root in (p.parent, p.parent.parent, p.parent.parent.parent):
        header = _parse_node_version_h(
            _read_text_limited(root / "include" / "node" / "node_version.h", 4096)
        )
        if header:
            return header
    version = _read_version_sidecars(str(p.parent), exe_path, "")
    if version:
        return version
    return _scan_exe_for_node_version(exe_path)


def _parse_patchlevel_h(text):
    # type: (str) -> str
    if not text:
        return ""
    m = re.search(r'#define\s+PY_VERSION\s+"([^"]+)"', text)
    if m:
        return m.group(1).strip()
    return ""


def _python_version_from_exe(exe_path):
    # type: (str) -> str
    """只读提取 Python 版本：框架路径、python3.x 文件名、include/patchlevel.h。不执行解释器。"""
    exe_path = _realpath_path(exe_path)
    if not exe_path:
        return ""
    text = exe_path.replace("\\", "/")
    precise = re.search(r'(?:Cellar/python(?:@[0-9.]+)?/|cpython-)([0-9]+\.[0-9]+\.[0-9]+)', text, re.I)
    if precise:
        return precise.group(1)
    m = _PY_BIN_VER_RE.search(text)
    if m:
        return m.group(1)
    m = _PY_CELLAR_VER_RE.search(text)
    cellar = m.group(1) if m else ""
    m = _PY_FRAMEWORK_VER_RE.search(text)
    framework = m.group(1) if m else ""

    p = Path(exe_path)
    seen = set()  # type: Set[str]
    for _ in range(8):
        p = p.parent
        key = str(p)
        if not key or key in seen:
            break
        seen.add(key)
        include = p / "include"
        try:
            if include.is_dir():
                for child in include.iterdir():
                    name = child.name.lower()
                    if name.startswith("python") and child.is_dir():
                        version = _parse_patchlevel_h(_read_text_limited(child / "patchlevel.h", 4096))
                        if version:
                            return version
        except OSError:
            pass
        direct = _parse_patchlevel_h(_read_text_limited(p / "patchlevel.h", 4096))
        if direct:
            return direct
    return framework or cellar


def _java_version_from_exe(exe_path):
    # type: (str) -> str
    exe_path = _realpath_path(exe_path)
    if not exe_path:
        return ""
    version = _read_version_sidecars(str(Path(exe_path).parent), exe_path, 'JAVA_VERSION="([^"]+)"', "java")
    if version:
        return version
    text = exe_path.replace("\\", "/")
    m = re.search(r"(?:jdk-?|jre-?|temurin-?)(\d+(?:\.\d+){1,3})", text, re.I)
    if m:
        return m.group(1)
    m = re.search(r"java-(\d+)(?:-openjdk-(\d+\.\d+\.\d+))?", text, re.I)
    if m:
        return m.group(2) or m.group(1)
    return ""


def _php_version_from_exe(exe_path):
    # type: (str) -> str
    exe_path = _realpath_path(exe_path)
    if not exe_path:
        return ""
    text = exe_path.replace("\\", "/")
    m = re.search(r"(?:^|/)php(?:-|\.?@?)(\d+\.\d+(?:\.\d+)?)(?:/|$)", text, re.I)
    if m:
        return m.group(1)
    m = re.search(r"Cellar/php(?:@[\d.]+)?/(\d+\.\d+(?:\.\d+)?)", text, re.I)
    if m:
        return m.group(1)
    return _scan_exe_for_pattern(exe_path, r"PHP ([\d.]+)")


def _go_version_from_exe(exe_path):
    # type: (str) -> str
    exe_path = _realpath_path(exe_path)
    if not exe_path:
        return ""
    text = exe_path.replace("\\", "/")
    m = re.search(r"Cellar/go/(\d+\.\d+(?:\.\d+)?)", text, re.I)
    if m:
        return m.group(1)
    version = _read_version_sidecars(str(Path(exe_path).parent), exe_path, r"go([\d.]+)", "go")
    if version:
        return version
    return _scan_exe_for_pattern(exe_path, r"go(\d+\.\d+(?:\.\d+)?)")


def _node_runtime_processes(rule, matched):
    # type: (Dict[str, Any], List[Dict[str, str]]) -> List[Dict[str, str]]
    usable = []  # type: List[Dict[str, str]]
    for proc in matched:
        if not proc.get("pid"):
            continue
        exe = _resolve_process_exe(proc, rule)
        if _is_app_bundle_path(exe) or _is_app_bundle_path(proc.get("cmdline", "")):
            continue
        usable.append(proc)
    return usable


_SCRIPT_LAUNCHERS = {
    "sh", "bash", "dash", "zsh", "ksh", "csh", "env",
    "python", "python2", "python3", "perl", "ruby",
}
_SCRIPT_RUNTIME_RULES = {
    "python", "python2", "python3", "perl", "ruby",
    "bash", "sh", "zsh", "dash", "node", "php", "php-fpm",
}


def _is_foreign_launcher(exe_path, rule):
    # type: (str, Dict[str, Any]) -> bool
    if not exe_path:
        return False
    exe_name = Path(exe_path).name.lower()
    rule_name = (rule.get("name") or "").lower()
    if not _rule_allows_jvm_install_path(rule):
        if _is_jvm_launcher_name(exe_name) or _is_jvm_home_path(exe_path):
            return True
    if rule_name not in _SCRIPT_RUNTIME_RULES:
        if exe_name in _SCRIPT_LAUNCHERS or re.match(r"^python[23](?:\.\d+)?$", exe_name):
            return True
    return False


def _is_system_install_path(path):
    # type: (str) -> bool
    if not path:
        return True
    norm = _realpath_path(path).replace("\\", "/").rstrip("/")
    if not norm:
        return True
    for prefix in ("/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/lib", "/usr/libexec", "/lib", "/proc/fs/nfsd"):
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    return False


def _version_from_rule_packages(rule, install, own_exe):
    # type: (Dict[str, Any], str, str) -> str
    if sys.platform != "linux":
        return ""
    raw_patterns = rule.get("install_package_patterns") or []
    if not raw_patterns:
        return ""
    if not (_is_system_install_path(own_exe) and _is_system_install_path(install)):
        return ""
    compiled = []
    for pat in raw_patterns:
        try:
            compiled.append(re.compile(pat))
        except re.error:
            continue
    if not compiled:
        return ""
    for meta in _installed_runtime_packages()[:20000]:
        pkg_name = meta.get("name", "")
        pkg_ver = meta.get("version", "")
        if pkg_name and pkg_ver and any(p.fullmatch(pkg_name) for p in compiled):
            return pkg_ver
    return ""


def _version_from_tomcat_jar(jar_path):
    # type: (str) -> str
    fd = _open_regular_readonly(jar_path)
    if fd < 0:
        return ""
    try:
        with os.fdopen(fd, "rb") as handle:
            archive = _bounded_zip(handle)
            if not archive:
                return ""
            try:
                budget = [32 * 1024]
                for entry in archive.infolist()[:512]:
                    if entry.filename.endswith("ServerInfo.properties"):
                        raw = _zip_read_entry(archive, entry, 8192, budget)
                        if not raw:
                            continue
                        text = raw.decode("utf-8", errors="replace")
                        m = re.search(r"server\.info\s*=\s*Apache Tomcat/([\d.]+)", text, re.I)
                        if m:
                            return m.group(1)
                        m = re.search(r"server\.number\s*=\s*([\d.]+)", text, re.I)
                        if m:
                            return m.group(1)
            finally:
                try:
                    archive.close()
                except Exception:
                    pass
    except Exception:
        return ""
    return ""


def _version_from_install_artifacts(rule, install_path):
    # type: (Dict[str, Any], str) -> str
    if not install_path:
        return ""
    root = Path(install_path)
    if root.is_file():
        root = root.parent
    if not root.is_dir():
        return ""
    low_root = str(root).replace("\\", "/").rstrip("/").lower()
    if low_root in ("", "/", "/usr", "/usr/bin", "/usr/sbin", "/opt", "/data", "/var", "/etc"):
        return ""
    pattern = rule.get("version_pattern", "")
    rule_name = (rule.get("name") or "").lower()
    rel_patterns = list(rule.get("install_relative_artifacts") or [])
    for art_name in rule.get("install_artifact_names") or []:
        rel_patterns.extend([art_name, "lib/" + art_name, "libs/" + art_name])
    checked = 0
    seen = set()  # type: Set[str]
    for rel in rel_patterns:
        if checked >= 12:
            break
        try:
            matches = sorted(root.glob(rel))
        except OSError:
            continue
        for cand in matches:
            if checked >= 12:
                break
            cpath = str(cand)
            if cpath in seen or not cand.is_file():
                continue
            seen.add(cpath)
            checked += 1
            if _pattern_is_specific(pattern):
                ver = _match_version(pattern, cpath)
                if ver and re.search(r"\d+", ver):
                    return ver
            if rule_name == "tomcat" and cand.name.lower() == "catalina.jar":
                ver = _version_from_tomcat_jar(cpath)
                if ver:
                    return ver
            ver = _archive_product_version(cpath)
            if ver and re.search(r"\d", ver):
                return ver
    return ""


def extract_version_from_process(rule, proc):
    # type: (Dict[str, Any], Dict[str, str]) -> str
    """只读提取版本，不执行业务二进制 --version。

    顺序：包数据库/卸载注册表 → PE VERSIONINFO / ELF 产品串 → 语言专用
    → 带锚点的 version_pattern → 旁路文件 / 安装制品 → 二进制特征串 → 路径版本号 → 系统包回退。
    """
    cmdline = proc.get("cmdline", "")
    pattern = rule.get("version_pattern", "")
    install = find_install_path(rule, proc)
    exe_path = _resolve_process_exe(proc, rule)
    rule_name = (rule.get("name") or "").lower()
    foreign_launcher = _is_foreign_launcher(exe_path, rule)
    own_exe = "" if foreign_launcher else exe_path
    allow_jvm = _rule_allows_jvm_install_path(rule)
    safe_install = "" if (install and not allow_jvm and _is_jvm_home_path(install)) else install

    if sys.platform == "win32":
        reg = _win_registry_rule_info(rule)
        if reg.get("version"):
            return reg["version"]

    for candidate in (own_exe, safe_install):
        if not candidate:
            continue
        version = _version_from_os_inventory(candidate, rule_name)
        if version:
            return version

    if own_exe:
        version = _version_from_binary_metadata(own_exe, rule_name)
        if version:
            return version

    if rule_name == "node" and (rule.get("binary_names") or rule.get("process_keywords")):
        for candidate in (exe_path, install):
            version = _node_version_from_exe(candidate)
            if version:
                return _format_node_version(version)
        return ""

    if rule_name in ("python", "python3", "python2"):
        for candidate in (exe_path, install):
            version = _python_version_from_exe(candidate)
            if version:
                return version

    if rule_name in ("java", "jdk", "jre"):
        for candidate in (exe_path, install):
            version = _java_version_from_exe(candidate)
            if version:
                return version

    if rule_name in ("php", "php-fpm"):
        for candidate in (exe_path, install):
            version = _php_version_from_exe(candidate)
            if version:
                return version

    if rule_name == "go":
        for candidate in (exe_path, install):
            version = _go_version_from_exe(candidate)
            if version:
                return version

    path_texts = [own_exe, safe_install, cmdline]
    if _pattern_is_specific(pattern):
        for text in path_texts:
            version = _match_version(pattern, text or "")
            if version and re.search(r"\d+", version):
                return version

    look_sidecars = _pattern_is_specific(pattern) or _looks_unpacked_install(safe_install or own_exe) or foreign_launcher
    if look_sidecars:
        version = _read_version_sidecars(safe_install, own_exe, pattern, rule_name)
        if version:
            return version
    if safe_install and (foreign_launcher or rule.get("install_artifact_names") or rule.get("install_relative_artifacts")):
        version = _version_from_install_artifacts(rule, safe_install)
        if version:
            return version
    if _pattern_is_specific(pattern) and own_exe:
        version = _scan_exe_for_pattern(own_exe, pattern)
        if version:
            return version
        version = _match_version(pattern, _read_exe_head(own_exe))
        if version and re.search(r"\d+", version):
            return version

    for candidate in (own_exe, safe_install):
        version = _version_from_exe_path(candidate)
        if version:
            return version

    version = _version_from_rule_packages(rule, safe_install, own_exe)
    if version:
        return version

    if _pattern_is_specific(pattern):
        return extract_version(rule, cmdline)
    return ""


DEFAULT_EXCLUDE_EXE = {"grep", "runsv", "runsvdir", "bash", "sh", "systemd"}


def _service_name_variants(name):
    # type: (str) -> Set[str]
    name = name.lower()
    variants = {name}
    if any(c.isdigit() for c in name):
        return variants
    if name.endswith("d") and len(name) > 1:
        variants.add(name[:-1])
    else:
        variants.add(name + "d")
    return variants


def _get_exclude_keywords(rule):
    # type: (Dict[str, Any]) -> Set[str]
    excludes = set(DEFAULT_EXCLUDE_EXE)
    excludes.update(k.lower() for k in rule.get("process_exclude_keywords", []))
    for item in rule.get("process_keywords", []) + rule.get("binary_names", []):
        item = item.lower()
        excludes.discard(item)
        for variant in _service_name_variants(item):
            excludes.discard(variant)
    return excludes


def _executable_matches_names(exe_name, first_name, names_to_match):
    # type: (str, str, Set[str]) -> bool
    for candidate in (exe_name, first_name):
        if not candidate:
            continue
        if candidate in names_to_match:
            return True
        for kw in names_to_match:
            if candidate.startswith(kw) and len(candidate) > len(kw):
                next_char = candidate[len(kw)]
                if next_char in ".23" or next_char.isdigit():
                    return True
    return False


def get_process_exe_path(pid):
    # type: (str) -> str
    if not pid:
        return ""
    cached = _PROCESS_EXE_CACHE.get(str(pid), "")
    if cached:
        return cached
    if sys.platform == "win32":
        return ""
    if sys.platform == "darwin":
        return _darwin_proc_pidpath(pid)
    exe_link = Path("/proc/{}/exe".format(pid))
    try:
        # 即使 exists() 为 False（权限不足），readlink 仍可能成功
        exe_path = os.readlink(str(exe_link))
    except OSError:
        return ""
    # /proc/<pid>/exe 在二进制被替换后可能带 " (deleted)" 后缀
    if exe_path.endswith(" (deleted)"):
        exe_path = exe_path[:-10]
    if exe_path:
        _PROCESS_EXE_CACHE[str(pid)] = exe_path
    return exe_path


def _darwin_proc_pidpath(pid):
    # type: (str) -> str
    """macOS 没有 /proc/<pid>/exe，用 proc_pidpath 只读取可执行文件路径。"""
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return ""
    try:
        import ctypes
    except ImportError:
        return ""
    buf = ctypes.create_string_buffer(4096)
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    except OSError:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
        except OSError:
            return ""
    try:
        libc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        libc.proc_pidpath.restype = ctypes.c_int
        n = libc.proc_pidpath(pid_i, buf, ctypes.c_uint32(len(buf)))
    except (AttributeError, OSError, TypeError):
        return ""
    if n <= 0:
        return ""
    try:
        return buf.value.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        return ""


def get_process_exe_basename(pid):
    # type: (str) -> str
    exe_path = get_process_exe_path(pid)
    if not exe_path:
        return ""
    return Path(exe_path).name


def get_process_cwd(pid):
    # type: (str) -> str
    if not pid or sys.platform == "win32":
        return ""
    try:
        return os.readlink("/proc/{}/cwd".format(pid))
    except OSError:
        return ""


def get_process_environ_var(pid, key):
    # type: (str, str) -> str
    if not pid or not key or sys.platform == "win32":
        return ""
    env_path = Path("/proc/{}/environ".format(pid))
    try:
        with open(str(env_path), "rb") as handle:
            raw = handle.read(32 * 1024)
    except (OSError, IOError):
        return ""
    prefix = key.encode("utf-8") + b"="
    for item in raw.split(b"\0"):
        if item.startswith(prefix):
            try:
                return item[len(prefix):].decode("utf-8", errors="replace")
            except UnicodeDecodeError:
                return ""
    return ""


def _run_version_commands(rule, exe_path=""):
    # type: (Dict[str, Any], str) -> str
    """已禁用：禁止执行 java -version / nginx -v 等业务二进制。"""
    return ""


def _cmdline_executable_name(cmdline):
    # type: (str) -> str
    tokens = cmdline.split()
    if not tokens:
        return ""
    first = tokens[0]
    if first.startswith("/"):
        return Path(first).name.lower()
    return first.lower()


def _cmdline_contains_keyword(cmdline, keywords):
    # type: (str, List[str]) -> bool
    lowered = cmdline.lower()
    for kw in keywords:
        if kw and kw.lower() in lowered:
            return True
    return False


def _proc_text_blob(proc):
    # type: (Dict[str, str]) -> str
    pid = proc.get("pid", "")
    exe_path = get_process_exe_path(pid) or ""
    return "{} {}".format(exe_path, proc.get("cmdline", "")).lower()


def _text_has_any_keyword(text, keywords):
    # type: (str, List[str]) -> bool
    if not keywords:
        return False
    lowered = text.lower()
    for kw in keywords:
        if kw and kw.lower() in lowered:
            return True
    return False


def _is_jvm_launcher_name(name):
    # type: (str) -> bool
    name = (name or "").lower()
    return name in ("java", "javaw") or bool(re.match(r"^java\d+$", name))


def _is_jvm_home_path(path):
    # type: (str) -> bool
    """判断路径是否落在 JDK/JRE 目录，避免 Java 组件安装路径回退到 java 本体。"""
    if not path:
        return False
    low = path.replace("\\", "/").lower()
    name = Path(low).name
    if _is_jvm_launcher_name(name):
        return True
    markers = (
        "/jdk", "/jre", "/java/", "/java-", "/javahome",
        "/jvm/", "openjdk", "temurin", "zulu", "liberica",
    )
    return any(marker in low for marker in markers)


def _rule_allows_jvm_install_path(rule):
    # type: (Dict[str, Any]) -> bool
    """java/jdk/jre 规则本身应以 JVM 目录作为安装路径。"""
    if rule.get("allow_jvm_install_path"):
        return True
    name = (rule.get("name") or "").lower()
    return name in ("java", "jdk", "jre")


def _keyword_allows_cmdline_fallback(keyword):
    # type: (str) -> bool
    """主类名（含 .）、-D 服务参数或已知 Java 宿主关键字允许走 cmdline 匹配。"""
    item = (keyword or "").lower()
    if not item:
        return False
    # -Des.path.home= / -Dcatalina.home= 等 JVM 系统属性
    if item.startswith("-d") and "=" in item:
        return True
    if "." in item:
        return True
    # BT-Panel / aTrustAgent 等常作为 python/宿主的命令行参数
    if "-" in item and len(item) >= 6:
        return True
    if item in CMDLINE_FALLBACK_NAMES or item.rstrip("d") in CMDLINE_FALLBACK_NAMES:
        return True
    # kafka.Kafka / org.elasticsearch... 的末段
    tail = item.rsplit(".", 1)[-1]
    return tail in CMDLINE_FALLBACK_NAMES


# Java 宿主进程需靠命令行关键字识别
CMDLINE_FALLBACK_NAMES = {
    "tomcat", "catalina", "bootstrap",
    "tongweb", "thorbootstrap", "tw_",
    "baolande", "bes", "besserver",
    "weblogic", "wls_",
    "kafka", "rocketmq", "mqnamesrv", "mqbroker",
    "zookeeper", "quorumpeermain", "zookeeperservermain",
    "activemq", "shardingsphere", "mycat", "canal",
    "elasticsearch", "logstash", "skywalking", "oap",
    "xxl-job", "xxljob", "apisix", "harbor",
    "rabbitmq",
    "jenkins", "nacos", "cassandra", "wildfly", "jboss", "jetty",
    "spring", "pulsar", "solr", "nexus", "sonar",
    "consul", "vault", "haproxy", "keepalived", "mongod",
    "clickhouse", "tidb", "supervisord", "gunicorn", "minio",
    "flink", "spark", "hadoop", "hive", "trino", "presto",
    "websphere", "resin", "apusic", "seata", "apollo", "neo4j",
    "hbase", "sentinel", "eureka", "opensearch", "inforsuite",
}


def _process_matches_rule(proc, rule, match_keywords=True, match_binaries=False):
    # type: (Dict[str, str], Dict[str, Any], bool, bool) -> bool
    names_to_match = set()  # type: Set[str]
    raw_keywords = []  # type: List[str]
    if match_keywords:
        for item in rule.get("process_keywords", []):
            raw_keywords.append(item)
            names_to_match.update(_service_name_variants(item))
    if match_binaries:
        for item in rule.get("binary_names", []):
            names_to_match.update(_service_name_variants(item))

    if not names_to_match:
        return False

    excludes = _get_exclude_keywords(rule)
    pid = proc.get("pid", "")
    exe_name = get_process_exe_basename(pid).lower()
    if exe_name in excludes:
        return False

    cmdline = proc.get("cmdline", "")
    first_name = _cmdline_executable_name(cmdline)
    if first_name in excludes:
        return False

    matched = False
    if _executable_matches_names(exe_name, first_name, names_to_match):
        matched = True
    else:
        need_cmdline = any(_keyword_allows_cmdline_fallback(item) for item in raw_keywords)
        if need_cmdline and match_keywords and _cmdline_contains_keyword(cmdline, raw_keywords):
            matched = True

    if not matched:
        return False

    blob = _proc_text_blob(proc)
    if _text_has_any_keyword(blob, rule.get("path_exclude_keywords") or []):
        return False

    path_keywords = rule.get("path_keywords") or []
    if path_keywords and not _text_has_any_keyword(blob, path_keywords):
        return False

    return True


def _extract_install_path_from_cmdline(rule, cmdline):
    # type: (Dict[str, Any], str) -> str
    pattern = rule.get("install_path_pattern") or ""
    if not pattern or not cmdline:
        return ""
    m = re.search(pattern, cmdline, re.I)
    if not m:
        return ""
    for g in m.groups():
        if g:
            path = g.strip().strip('"').strip("'")
            if path:
                return path
    return ""


def _extract_java_bin_dir(proc):
    # type: (Dict[str, str]) -> str
    """提取 Java 可执行文件所在目录（安装路径）。"""
    pid = proc.get("pid", "")
    exe_path = get_process_exe_path(pid)
    if exe_path and _is_jvm_launcher_name(Path(exe_path).name):
        return str(Path(exe_path).parent)

    cmdline = proc.get("cmdline", "") or ""
    # 绝对路径形式: /.../bin/java
    m = re.search(r'(^|\s)([^\s]*?/bin/java(?:\d+)?)(?:\s|$)', cmdline)
    if m and m.group(2):
        return str(Path(m.group(2)).parent)

    tokens = cmdline.split()
    if tokens:
        first = tokens[0].strip('"').strip("'")
        if _is_jvm_launcher_name(Path(first).name):
            if first.startswith("/"):
                return str(Path(first).parent)
            resolved = resolve_binary_path(first, "")
            if resolved:
                return str(Path(resolved).parent)

    java_home = get_process_environ_var(pid, "JAVA_HOME")
    if java_home:
        bin_dir = Path(java_home) / "bin"
        if bin_dir.exists() or Path(java_home).exists():
            return str(bin_dir if (Path(java_home) / "bin" / "java").exists() or bin_dir.exists() else Path(java_home))

    # 最后回退到当前 PATH 中的 java
    which_java = resolve_binary_path("java", "")
    if which_java:
        return str(Path(which_java).parent)
    return ""


def _extract_tomcat_home(proc):
    # type: (Dict[str, str]) -> str
    """从 JVM 参数 / classpath / 环境变量 / cwd 提取 Tomcat 安装目录。"""
    pid = proc.get("pid", "")
    cmdline = proc.get("cmdline", "") or ""

    # 独立 Tomcat 才会有 bootstrap.jar / catalina.home；排除 spring-boot embed 路径
    if re.search(r'spring-boot-starter-tomcat|tomcat-embed-core', cmdline, re.I):
        if "org.apache.catalina.startup.Bootstrap" not in cmdline and not re.search(
            r'-Dcatalina\.(?:home|base)=', cmdline, re.I
        ):
            return ""

    patterns = [
        r'-Dcatalina\.(?:home|base)=("?)([^"\s]+)\1',
        r'((?:/[^:\s]+)/apache-tomcat-[^/:\s]+)/(?:bin|lib|conf|logs|webapps)',
        r'((?:/[^:\s]+))/(?:apache-)?tomcat(?:\d+)?(?:[-_][^/:\s]*)?/(?:bin|lib|conf|logs|webapps)',
        r'((?:/[^:\s]+))/bin/bootstrap\.jar',
        r'((?:/[^:\s]+))/bin/tomcat-juli\.jar',
    ]
    for pattern in patterns:
        m = re.search(pattern, cmdline, re.I)
        if not m:
            continue
        groups = m.groups()
        # 兼容带引号的 -Dcatalina.home="..."
        candidates = [g for g in groups if g and g not in ('"', "'")]
        for path in candidates:
            path = path.strip().strip('"').strip("'")
            if not path or path.startswith("-"):
                continue
            # bootstrap.jar 命中时 path 已是 home
            return path

    for key in ("CATALINA_HOME", "CATALINA_BASE", "TOMCAT_HOME"):
        value = get_process_environ_var(pid, key)
        if value:
            return value.strip().strip('"').strip("'")

    cwd = get_process_cwd(pid)
    if cwd:
        low = cwd.replace("\\", "/").lower()
        if "tomcat" in low or "catalina" in low:
            name = Path(cwd).name.lower()
            if name == "bin":
                return str(Path(cwd).parent)
            return cwd

        # 独立 Tomcat 常从 $CATALINA_HOME/bin 启动，cwd 即为 bin
        bootstrap = Path(cwd) / "bootstrap.jar"
        catalina = Path(cwd) / "catalina.sh"
        if bootstrap.exists() or catalina.exists():
            return str(Path(cwd).parent)
        parent_bootstrap = Path(cwd).parent / "bin" / "bootstrap.jar"
        if parent_bootstrap.exists():
            return str(Path(cwd).parent)
    return ""


def _get_instance_key(rule, proc):
    # type: (Dict[str, Any], Dict[str, Any]) -> str
    cid = proc.get("container_id", "")
    cname = proc.get("container_name", "") or (cid[:12] if cid else "")
    c_prefix = "container:" + cname + ":" if cname else ""

    # java 运行时按进程拆分；其它组件用安装路径聚合同实例
    if _rule_allows_jvm_install_path(rule) or rule.get("instance_by_pid"):
        pid = proc.get("pid", "")
        if pid:
            return c_prefix + "pid:{}".format(pid)

    install = find_install_path(rule, proc)
    if install and not _is_jvm_home_path(install):
        return c_prefix + install
    # Java 宿主组件若未能解析真实安装目录，按 PID 拆分，避免多进程端口合并
    pid = proc.get("pid", "")
    if pid:
        return c_prefix + "pid:{}".format(pid)
    return c_prefix + (install or proc.get("cmdline", ""))


def _extract_elasticsearch_home(proc):
    # type: (Dict[str, str]) -> str
    """从 -Des.path.home 等参数或路径提取 Elasticsearch 安装目录。"""
    pid = proc.get("pid", "")
    cmdline = proc.get("cmdline", "") or ""
    patterns = [
        r'-Des\.path\.home=([^\s]+)',
        r'-Des\.distribution\.home=([^\s]+)',
        r'-Des\.path\.conf=([^\s]+)/config',
        r'((?:/[^:\s]+)/elasticsearch(?:[_-][^/:\s]*)?)/(?:bin|lib|modules|config|logs)',
        r'((?:/[^:\s]+))/bin/elasticsearch(?:\s|$)',
    ]
    for pattern in patterns:
        m = re.search(pattern, cmdline, re.I)
        if not m:
            continue
        for g in m.groups():
            if g:
                return g.strip().strip('"').strip("'")

    for key in ("ES_HOME", "ES_PATH_HOME"):
        value = get_process_environ_var(pid, key)
        if value:
            return value.strip().strip('"').strip("'")

    cwd = get_process_cwd(pid)
    if cwd:
        low = cwd.replace("\\", "/").lower()
        if "elasticsearch" in low:
            name = Path(cwd).name.lower()
            if name in ("bin", "config", "logs", "lib", "modules"):
                return str(Path(cwd).parent)
            return cwd
    return ""


def find_install_path(rule, matched_process):
    # type: (Dict[str, Any], Optional[Dict[str, str]]) -> str
    allow_jvm = _rule_allows_jvm_install_path(rule)
    rule_name = (rule.get("name") or "").lower()

    def _accept(path):
        # type: (str) -> bool
        if not path:
            return False
        return allow_jvm or not _is_jvm_home_path(path)

    if matched_process:
        # 专用提取：java / tomcat / elasticsearch
        if allow_jvm:
            java_dir = _extract_java_bin_dir(matched_process)
            if java_dir:
                return java_dir
        if rule_name == "tomcat":
            tomcat_home = _extract_tomcat_home(matched_process)
            if tomcat_home and _accept(tomcat_home):
                return tomcat_home
        if rule_name == "elasticsearch":
            es_home = _extract_elasticsearch_home(matched_process)
            if es_home and _accept(es_home):
                return es_home

        cmdline = matched_process.get("cmdline", "")
        from_cmd = _extract_install_path_from_cmdline(rule, cmdline)
        if from_cmd and _accept(from_cmd):
            return from_cmd

        pid = matched_process.get("pid", "")
        exe_path = get_process_exe_path(pid)
        exe_name = Path(exe_path).name.lower() if exe_path else ""
        # java 规则：安装路径取 java 可执行文件所在目录
        if exe_path and _is_jvm_launcher_name(exe_name) and allow_jvm:
            return str(Path(exe_path).parent)
        if exe_path and not _is_jvm_launcher_name(exe_name) and _accept(exe_path):
            return str(Path(exe_path).parent)

        tokens = cmdline.split()
        if tokens:
            candidate = tokens[0].strip('"').strip("'")
            cand_name = Path(candidate).name.lower() if candidate else ""
            if candidate.startswith("/"):
                if _is_jvm_launcher_name(cand_name) and allow_jvm:
                    return str(Path(candidate).parent)
                if not _is_jvm_launcher_name(cand_name):
                    parent = str(Path(candidate).parent)
                    if _accept(parent):
                        return parent
            path = resolve_binary_path(candidate, pid if not _is_jvm_launcher_name(cand_name) else "")
            if path:
                path_name = Path(path).name.lower()
                if _is_jvm_launcher_name(path_name) and allow_jvm:
                    return str(Path(path).parent)
                if not _is_jvm_launcher_name(path_name) and _accept(path):
                    return str(Path(path).parent)

        for binary in rule.get("binary_names", []):
            path = resolve_binary_path(binary, pid)
            if path and _accept(path):
                return str(Path(path).parent)

    for binary in rule.get("binary_names", []):
        path = resolve_binary_path(binary)
        if path and _accept(path):
            return str(Path(path).parent)

    binaries = rule.get("binary_names", []) or []
    for hint in rule.get("install_path_hints", []):
        hint_path = Path(hint)
        if not hint_path.exists():
            continue
        if not binaries:
            return hint
        for binary in binaries:
            name = Path(binary).name
            for candidate in (hint_path / name, hint_path / "bin" / name):
                if candidate.exists():
                    return str(candidate.parent)

    # install_path_commands 已禁用：与 version_commands 一样不执行 YAML 里的 shell。
    if sys.platform == "win32":
        reg = _win_registry_rule_info(rule)
        if reg.get("path"):
            return reg["path"]
    return ""


def find_ports_for_pids(pids, pid_ports):
    # type: (List[str], Dict[str, List[int]]) -> str
    all_ports = []  # type: List[int]
    for pid in pids:
        for port in pid_ports.get(pid, []):
            if port not in all_ports:
                all_ports.append(port)
    return ",".join(str(p) for p in sorted(all_ports))


def match_processes_by_binary(rule, processes):
    # type: (Dict[str, Any], List[Dict[str, str]]) -> List[Dict[str, str]]
    matched = []  # type: List[Dict[str, str]]
    seen_pids = set()  # type: Set[str]
    for proc in processes:
        pid = proc.get("pid", "")
        if not pid or pid in seen_pids:
            continue
        if _is_self_collector(proc):
            continue
        if _process_matches_rule(proc, rule, match_keywords=False, match_binaries=True):
            matched.append(proc)
            if pid:
                seen_pids.add(pid)
    return matched


def match_processes(rule, processes):
    # type: (Dict[str, Any], List[Dict[str, str]]) -> List[Dict[str, str]]
    if not rule.get("process_keywords", []):
        return []

    matched = []  # type: List[Dict[str, str]]
    seen_pids = set()  # type: Set[str]
    for proc in processes:
        pid = proc.get("pid", "")
        if pid in seen_pids:
            continue
        if _is_self_collector(proc):
            continue
        if _process_matches_rule(proc, rule, match_keywords=True, match_binaries=False):
            matched.append(proc)
            if pid:
                seen_pids.add(pid)
    return matched


def _format_install_time(raw):
    # type: (str) -> str
    raw = (raw or "").strip()
    if raw.isdigit():
        try:
            return datetime.fromtimestamp(int(raw)).strftime("%Y-%m-%d %H:%M:%S")
        except (ValueError, OSError, OverflowError):
            return raw
    return raw


def _format_windows_install_date(raw):
    raw = (raw or "").strip()
    match = re.fullmatch(r"(\d{4})(\d{2})(\d{2})", raw)
    if match:
        return "{}-{}-{}".format(*match.groups())
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        return raw
    return ""


_PACKAGE_META_CACHE = {}  # type: Dict[str, Tuple[str, str]]


def get_package_meta(path):
    # type: (str) -> Tuple[str, str]
    """仅查询正在运行的二进制所属软件包，不扫全机 rpm -qa。"""
    if not path:
        return "", ""
    try:
        if os.path.exists(path):
            path = os.path.realpath(path)
    except OSError:
        pass
    cached = _PACKAGE_META_CACHE.get(path)
    if cached is not None:
        return cached

    publisher = ""
    pkg = _os_package_for_path(path, Path(path).name)
    if pkg.get("publisher"):
        publisher = pkg["publisher"]

    result = (_clip(publisher, 160), _clip(pkg.get("install_time", ""), 40))
    _PACKAGE_META_CACHE[path] = result
    return result


def extract_config_path(rule, proc, install_path):
    # type: (Dict[str, Any], Optional[Dict[str, str]], str) -> str
    cmdline = (proc or {}).get("cmdline", "") or ""
    patterns = [
        r'(?:^|\s)(?:-c|--config|--conf|-f)\s+("?)([^"\s]+)\1',
        r'(?:^|\s)--(?:defaults-file|config-file|conf-file)=("?)([^"\s]+)\1',
        r'(?:^|\s)((?:/[^:\s]+)+\.(?:conf|cnf|xml|yml|yaml|properties|ini))(?:\s|$)',
    ]
    for pattern in patterns:
        m = re.search(pattern, cmdline, re.I)
        if not m:
            continue
        path = (m.group(m.lastindex) or "").strip().strip('"').strip("'")
        if path.startswith("/") or (len(path) > 2 and path[1] == ":"):
            return _clip(path, 240)

    name = (rule.get("name") or "").lower()
    if name == "tomcat" and install_path:
        server_xml = Path(install_path) / "conf" / "server.xml"
        if server_xml.exists():
            return str(server_xml)
        conf_dir = Path(install_path) / "conf"
        if conf_dir.exists():
            return str(conf_dir)
    if name == "weblogic" and install_path:
        return _clip(install_path, 240)

    defaults = {
        "nginx": "/etc/nginx/nginx.conf",
        "openresty": "/usr/local/openresty/nginx/conf/nginx.conf",
        "httpd": "/etc/httpd/conf/httpd.conf",
        "mysqld": "/etc/my.cnf",
        "postgres": "/var/lib/pgsql/data/postgresql.conf",
        "redis-server": "/etc/redis/redis.conf",
        "sshd": "/etc/ssh/sshd_config",
        "php-fpm": "/etc/php-fpm.conf",
        "php": "/etc/php.ini",
    }
    hint = defaults.get(name, "")
    if hint:
        try:
            if Path(hint).exists():
                return hint
        except OSError:
            pass
    if install_path:
        for rel in ("conf/server.xml", "config/nginx.conf", "conf/nginx.conf", "my.cnf", "conf"):
            try:
                cand = Path(install_path) / rel
                if cand.exists():
                    return str(cand)
            except OSError:
                continue
    return ""


def _build_service_info(rule, category_id, category_name, processes, pid_ports):
    # type: (Dict[str, Any], str, str, List[Dict[str, Any]], Dict[str, List[int]]) -> ServiceInfo
    pids = [p["pid"] for p in processes if p.get("pid")]
    primary = processes[0]
    port = find_ports_for_pids(pids, pid_ports)
    if not port and category_id != "runtime_process":
        port = find_ports_for_pids(pids, ports_for_pids(pids))
    version = extract_version_from_process(rule, primary)
    install_path = find_install_path(rule, primary)
    runtime_path = _resolve_process_exe(primary, rule) or install_path
    publisher, install_time = get_package_meta(runtime_path or install_path)
    if not publisher:
        publisher = _publisher_from_path(runtime_path or install_path, rule)
    config_path = extract_config_path(rule, primary, install_path)

    # 容器环境元数据修饰
    is_container = bool(primary.get("is_container"))
    if is_container:
        cid = primary.get("container_id", "")
        cname = primary.get("container_name") or (cid[:12] if cid else "container")
        cimage = primary.get("container_image", "")
        cpid = primary.get("container_pid", "")

        # 版本兜底：若进程未提取出版本且有容器镜像，从镜像提取
        if not version and cimage:
            version = _version_from_container_image(cimage)

        # PID 标记容器上下文
        if cpid:
            pid_str = ",".join(pids) + " (容器内:{})".format(cpid)
        else:
            pid_str = ",".join(pids) + " (容器:{})".format(cname)

        # 路径与发布商标记
        if cimage:
            runtime_path = "[docker:{}|{}] {}".format(cname, cimage, runtime_path).strip()
        else:
            runtime_path = "[docker:{}] {}".format(cname, runtime_path).strip()

        if install_path:
            install_path = "[container:{}] {}".format(cname, install_path).strip()
        else:
            install_path = "[container:{}]".format(cname)

        if not publisher:
            publisher = "Docker: " + (cimage or cname)
    else:
        pid_str = ",".join(pids) if pids else "null"

    return ServiceInfo(
        name=rule["name"],
        category_id=category_id,
        category_name=category_name,
        version=_clip(_clean_pkg_version(version), 80),
        install_path=_clip(install_path, 240),
        port=_clip(port, 80),
        pid=_clip(pid_str, 120),
        publisher=publisher,
        install_time=install_time,
        config_path=_clip(config_path, 240),
        runtime_path=_clip(runtime_path, 240),
        evidence_paths=_argument_file_paths(primary.get('cmdline', '')) if not is_container else [],
    )


ENTERPRISE_CATEGORIES = {
    "runtime",
    "web_middleware",
    "cache_mq",
    "database",
    "observability",
    "cloud_native",
    "gateway_proxy",
    "distributed_storage",
    "devops",
    "devtools",
    "host_security",
    "remote_access",
    "system_libs",
}
ENTERPRISE_SERVICES = {
    "sshd", "keepalived", "named", "dnsmasq", "snmpd", "svn",
}


def _rule_is_enterprise(category_id, category, rule):
    # type: (str, Dict[str, Any], Dict[str, Any]) -> bool
    if rule.get("enterprise") is False:
        return False
    if rule.get("enterprise") is True:
        return True
    if category.get("enterprise") is False:
        return False
    if category.get("enterprise") is True:
        return True
    name = (rule.get("name") or "").lower()
    if name in ENTERPRISE_SERVICES:
        return True
    return category_id in ENTERPRISE_CATEGORIES


_JAVA_SCA_PATTERNS = (
    ("fastjson", re.compile(r"(?:^|/)fastjson2?-([0-9][\w.+-]*)\.jar$", re.I)),
    ("fastjson", re.compile(r"(?:^|/)fastjson2?\.jar$", re.I)),
    ("log4j-core", re.compile(r"(?:^|/)log4j-core-([0-9][\w.+-]*)\.jar$", re.I)),
    ("log4j-api", re.compile(r"(?:^|/)log4j-api-([0-9][\w.+-]*)\.jar$", re.I)),
    ("log4j", re.compile(r"(?:^|/)log4j-([0-9][\w.+-]*)\.jar$", re.I)),
    ("spring-core", re.compile(r"(?:^|/)spring-core-([0-9][\w.+-]*)\.jar$", re.I)),
    ("spring-web", re.compile(r"(?:^|/)spring-web-([0-9][\w.+-]*)\.jar$", re.I)),
    ("jackson-databind", re.compile(r"(?:^|/)jackson-databind-([0-9][\w.+-]*)\.jar$", re.I)),
    ("shiro-core", re.compile(r"(?:^|/)shiro-core-([0-9][\w.+-]*)\.jar$", re.I)),
    ("xstream", re.compile(r"(?:^|/)xstream-([0-9][\w.+-]*)\.jar$", re.I)),
    ("commons-collections", re.compile(r"(?:^|/)commons-collections(?:4)?-([0-9][\w.+-]*)\.jar$", re.I)),
    ("hutool", re.compile(r"(?:^|/)hutool-all-([0-9][\w.+-]*)\.jar$", re.I)),
    ("dubbo", re.compile(r"(?:^|/)dubbo-([0-9][\w.+-]*)\.jar$", re.I)),
    ("snakeyaml", re.compile(r"(?:^|/)snakeyaml-([0-9][\w.+-]*)\.jar$", re.I)),
    ("struts2-core", re.compile(r"(?:^|/)struts2-core-([0-9][\w.+-]*)\.jar$", re.I)),
    ("netty", re.compile(r"(?:^|/)netty-all-([0-9][\w.+-]*)\.jar$", re.I)),
    ("logback-core", re.compile(r"(?:^|/)logback-core-([0-9][\w.+-]*)\.jar$", re.I)),
    ("gson", re.compile(r"(?:^|/)gson-([0-9][\w.+-]*)\.jar$", re.I)),
    ("hessian", re.compile(r"(?:^|/)hessian-([0-9][\w.+-]*)\.jar$", re.I)),
    ("tomcat-embed-core", re.compile(r"(?:^|/)tomcat-embed-core-([0-9][\w.+-]*)\.jar$", re.I)),
    ("commons-beanutils", re.compile(r"(?:^|/)commons-beanutils-([0-9][\w.+-]*)\.jar$", re.I)),
    ("mysql-connector-java", re.compile(r"(?:^|/)mysql-connector-(?:java|j)-([0-9][\w.+-]*)\.jar$", re.I)),
    ("spring-cloud-gateway", re.compile(r"(?:^|/)spring-cloud-gateway-server-([0-9][\w.+-]*)\.jar$", re.I)),
)


def _is_jvm_process(proc):
    # type: (Dict[str, str]) -> bool
    pid = proc.get("pid", "")
    exe = get_process_exe_basename(pid)
    if _is_jvm_launcher_name(exe):
        return True
    first = _cmdline_executable_name(proc.get("cmdline", "") or "")
    return _is_jvm_launcher_name(first)


def _parse_classpath_tokens(cmdline):
    tokens = []
    for pattern in (
        r"(?:^|\s)(?:-cp|-classpath|--class-path)\s+(?:\"([^\"]+)\"|'([^']+)'|(\S+))",
        r"(?:^|\s)-Djava\.class\.path=(?:\"([^\"]+)\"|'([^']+)'|(\S+))",
    ):
        for match in re.finditer(pattern, cmdline or ''):
            blob = next(value for value in match.groups() if value)
            for part in blob.split(os.pathsep):
                if part.strip():
                    tokens.append(part.strip())
    return tokens


def _iter_mapped_jars(pid):
    # type: (str) -> List[str]
    if not pid or sys.platform != "linux":
        return []
    text = _read_text_limited("/proc/{}/maps".format(pid), MAX_MAPS_BYTES)
    jars = []  # type: List[str]
    seen = set()  # type: Set[str]
    for line in text.splitlines():
        idx = line.find("/")
        if idx < 0:
            continue
        path = line[idx:].strip()
        if path.endswith(" (deleted)"):
            path = path[:-10]
        if not path.lower().endswith(".jar"):
            continue
        if path in seen:
            continue
        seen.add(path)
        jars.append(path)
        if len(jars) >= MAX_SCA_JARS_PER_PROC:
            break
    return jars


def _jar_sca_match(path):
    # type: (str) -> Tuple[str, str]
    name = Path(path.replace("\\", "/")).name
    lowered = path.replace("\\", "/")
    for comp_name, pattern in _JAVA_SCA_PATTERNS:
        m = pattern.search(lowered) or pattern.search(name)
        if not m:
            continue
        version = ""
        if m.lastindex:
            version = (m.group(1) or "").strip("._-")
        return comp_name, version
    return "", ""


def collect_java_sca_components(processes, rules=None):
    components = []
    seen = set()
    process_map = dict(_PROCESS_BY_PID)
    process_map.update({proc.get('pid'): proc for proc in processes})
    budget = [MAX_JAVA_EXPANDED_BYTES]
    for path, pids in _java_archive_candidates(processes, rules).items():
        container_pids = [pid for pid in pids if process_map.get(pid, {}).get('is_container')]
        container_names = sorted(set(process_map[pid].get('container_name') or
                                     process_map[pid].get('container_id', '')[:12] or 'container'
                                     for pid in container_pids))
        read_path = path
        if container_pids:
            read_path = os.path.join('/proc', container_pids[0], 'root', path.lstrip('/')) if sys.platform == 'linux' and container_pids[0].isdigit() else ''
        entries = _scan_java_archive(read_path, budget) if read_path else []
        if read_path and read_path != path:
            entries = [(name, version, path + location[len(read_path):]) for name, version, location in entries]
        if not entries and pids:
            name, version = _jar_sca_match(path)
            if name:
                entries = [(name, version, path)]
        for name, version, location in entries:
            if container_names:
                location = '[container:{}] {}'.format(','.join(container_names), location)
            key = (name, version, location)
            if key in seen:
                continue
            seen.add(key)
            install_path = str(Path(path).parent)
            if container_names:
                install_path = '[container:{}] {}'.format(','.join(container_names), install_path)
            components.append(ServiceInfo(name, 'app_component', '应用组件',
                version=_clip(version, 80), install_path=install_path,
                runtime_path=location, pid=','.join(sorted(pids)) if pids else 'null'))
            if len(components) >= MAX_SCA_COMPONENTS:
                return components
    return components


def detect_services(rule, category_id, category_name, processes, pid_ports):
    # type: (Dict[str, Any], str, str, List[Dict[str, str]], Dict[str, List[int]]) -> List[ServiceInfo]
    """只识别正在运行的进程；停机软件与 PATH 命中不入账。"""
    matched_processes = match_processes(rule, processes)
    if not matched_processes:
        matched_processes = match_processes_by_binary(rule, processes)
    if (rule.get("name") or "").lower() == "node":
        matched_processes = _node_runtime_processes(rule, matched_processes)
    if not matched_processes:
        return []

    groups = {}  # type: Dict[str, List[Dict[str, str]]]
    for proc in matched_processes:
        instance_key = _get_instance_key(rule, proc)
        groups.setdefault(instance_key, []).append(proc)

    return [
        _build_service_info(rule, category_id, category_name, group, pid_ports)
        for group in groups.values()
    ]


SKIP_PROCESS_NAMES = {
    "bash", "sh", "dash", "zsh", "ksh", "csh", "fish",
    "sleep", "cat", "grep", "egrep", "fgrep", "awk", "sed", "tr",
    "sort", "uniq", "cut", "head", "tail", "less", "more", "tee",
    "ps", "top", "htop", "w", "who", "id", "pwd", "ls", "echo",
    "true", "false", "yes", "date", "uname", "hostname", "which",
    "basename", "dirname", "find", "xargs", "file", "strings",
    "cp", "mv", "rm", "mkdir", "chmod", "chown", "ln", "touch",
    "sudo", "su", "login", "ssh", "scp", "sftp",
    "collect_server_info.py",
}


def _is_kernel_or_empty_proc(proc):
    # type: (Dict[str, str]) -> bool
    cmdline = (proc.get("cmdline") or "").strip()
    if not cmdline:
        return True
    if cmdline.startswith("[") and cmdline.endswith("]"):
        return True
    return False


def _is_self_collector(proc):
    # type: (Dict[str, str]) -> bool
    cmdline = (proc.get("cmdline") or "").lower()
    if str(proc.get('pid', '')) == str(os.getpid()):
        return True
    return bool(re.search(r'(?:^|[/\\\s])(?:cnapp_)?collect_server_info(?:_v[0-9.]+_[0-9]{8})?\.py(?:\s|$)', cmdline))


def _runtime_display_name(proc):
    # type: (Dict[str, str]) -> str
    pid = proc.get("pid", "")
    exe = get_process_exe_path(pid)
    if exe:
        name = Path(exe).name
        if name.lower().endswith(".exe"):
            name = name[:-4]
        return name or "unknown"
    first = _cmdline_executable_name(proc.get("cmdline", "") or "")
    return Path(first).name or "unknown"


def _runtime_group_key(proc):
    # type: (Dict[str, str]) -> str
    pid = proc.get("pid", "")
    exe = get_process_exe_path(pid)
    name = Path(exe).name.lower() if exe else _cmdline_executable_name(proc.get("cmdline", "") or "")
    if _is_jvm_launcher_name(name):
        return "pid:{}".format(pid)
    if exe:
        return exe
    return "name:{}:pid:{}".format(name, pid)


def _version_from_exe_path(exe_path):
    # type: (str) -> str
    if not exe_path:
        return ""
    text = _realpath_path(exe_path).replace("\\", "/")
    m = _SEMVER_RE.search(text)
    if m:
        return m.group(1)
    m = re.search(r"/Versions/(\d+\.\d+)(?:/|$)", text)
    if m:
        return m.group(1)
    m = re.search(r"Cellar/[^/]+/(\d+\.\d+(?:\.\d+)?)(?:/|$)", text)
    if m:
        return m.group(1)
    m = re.search(r"/v(\d+\.\d+\.\d+)/", text)
    if m:
        return m.group(1)
    return ""


def collect_running_components(processes, pid_ports):
    # type: (List[Dict[str, str]], Dict[str, List[int]]) -> List[ServiceInfo]
    """不依赖 YAML：按正在运行的用户态进程入账。"""
    groups = {}  # type: Dict[str, List[Dict[str, str]]]
    for proc in processes:
        if _is_kernel_or_empty_proc(proc) or _is_self_collector(proc):
            continue
        name = _runtime_display_name(proc).lower()
        if name in SKIP_PROCESS_NAMES:
            continue
        key = _runtime_group_key(proc)
        groups.setdefault(key, []).append(proc)

    components = []  # type: List[ServiceInfo]
    for group in groups.values():
        dummy_rule = {"name": _runtime_display_name(group[0]), "process_keywords": [], "binary_names": []}
        info = _build_service_info(dummy_rule, "runtime_process", "运行进程", group, pid_ports)
        if not info.version:
            info.version = extract_version_from_process(
                {
                    "name": (info.name or "").lower(),
                    "process_keywords": [(info.name or "").lower()],
                    "binary_names": [(info.name or "").lower()],
                    "version_pattern": "",
                },
                group[0],
            )
        if not info.version:
            info.version = _version_from_exe_path(info.runtime_path or info.install_path)
        components.append(info)
    return components


def _has_live_pid(info):
    # type: (ServiceInfo) -> bool
    pid = (info.pid or "").strip()
    return bool(pid) and pid != "null"


def collect_services(rules=None, include_all_processes=False, enable_docker=True):
    # type: (Optional[Dict[str, Any]], bool, bool) -> ServerContext
    ctx = ServerContext()
    try:
        host = collect_host_inventory()
        ctx = ServerContext(
            local_ip=host.get("本机IP", ""),
            os_name=host.get("操作系统", ""),
            host=host,
        )
        rules = _prepare_installation_rules(rules)
        ctx.discovery = (rules or {}).get('_discovery_stats', {})
        libs = collect_package_detected_components(rules)
        ctx.components = list(libs)
        installed = collect_install_detected_components(rules)
        ctx.components = _merge_installed_components(libs, installed)
        metadata = collect_python_metadata_components(rules, installed)
        ctx.components = _merge_installed_components(libs, installed) + metadata
        docker_mgr = None
        if enable_docker:
            try:
                docker_mgr = DockerManager()
                docker_mgr.discover()
            except Exception:
                docker_mgr = None

        processes = get_process_list(docker_mgr=docker_mgr)
        pid_ports = get_listening_ports()
        installed = _attach_installed_processes(installed, processes, pid_ports)
        named = []  # type: List[ServiceInfo]
        claimed = set()  # type: Set[str]
        if rules and rules.get("categories"):
            for category_id, category in rules.get("categories", {}).items():
                category_name = category.get("name", category_id)
                for rule in category.get("services", []):
                    if not _rule_is_enterprise(category_id, category, rule):
                        continue
                    if rule.get("package_detect") and not rule.get("process_keywords") and not rule.get("binary_names"):
                        continue
                    if rule.get("install_detect") and not rule.get("process_keywords") and not rule.get("path_keywords"):
                        continue
                    try:
                        items = detect_services(rule, category_id, category_name, processes, pid_ports)
                    except CollectionTimeout:
                        raise
                    except Exception:
                        continue
                    for item in items:
                        if not _has_live_pid(item):
                            continue
                        named.append(item)
                        for pid_token in (item.pid or "").split(","):
                            clean_pid = pid_token.split()[0].strip()
                            if clean_pid and clean_pid != "null":
                                claimed.add(clean_pid)

        # 容器应用全覆盖：未命中上述已知规则的运行中容器，补充作为容器应用入账
        if enable_docker and docker_mgr and docker_mgr.containers:
            claimed_cids = set()
            for comp in named:
                for pid_token in (comp.pid or "").split(","):
                    clean_pid = pid_token.split()[0].strip()
                    proc_info = _PROCESS_BY_PID.get(clean_pid)
                    if proc_info and proc_info.get("container_id"):
                        claimed_cids.add(proc_info["container_id"])
                        claimed_cids.add(proc_info["container_id"][:12])
                        if proc_info.get("container_name"):
                            claimed_cids.add(proc_info["container_name"])

            seen_cids = set()
            for cinfo in set(docker_mgr.containers.values()):
                cid = cinfo.id or cinfo.short_id
                if not cid or cid in seen_cids:
                    continue
                seen_cids.add(cid)
                if cid in claimed_cids or cinfo.short_id in claimed_cids or cinfo.name in claimed_cids:
                    continue
                c_port = cinfo.formatted_ports
                c_pid = "{}{}".format(cinfo.host_pid or "", " (容器内:1)" if cinfo.host_pid else "null")
                named.append(ServiceInfo(
                    name=cinfo.name or cinfo.short_id,
                    category_id="cloud_native",
                    category_name="云原生与容器全栈组件",
                    version=_clip(_version_from_container_image(cinfo.image) or cinfo.image, 80),
                    install_path=_clip("[image] {}".format(cinfo.image), 240),
                    port=_clip(c_port, 80),
                    pid=_clip(c_pid, 120),
                    publisher=_clip("Docker: {}".format(cinfo.image), 80),
                    install_time=_clip(cinfo.created, 60),
                    config_path=_clip("id:{}".format(cinfo.short_id), 240),
                    runtime_path=_clip("[docker:{}] {}".format(cinfo.name, cinfo.command or "container"), 240),
                ))

        sca = collect_java_sca_components(processes, rules)
        ctx.components = _merge_installed_components(named, libs + installed) + _bind_metadata_runtime(metadata, named) + sca
        if include_all_processes:
            extras = []  # type: List[ServiceInfo]
            for item in collect_running_components(processes, pid_ports):
                pids = set(p.strip().split()[0] for p in (item.pid or "").split(",") if p.strip() and p.strip() != "null")
                if pids and pids.issubset(claimed):
                    continue
                extras.append(item)
            ctx.components.extend(extras)
    except CollectionTimeout:
        return ctx

    return ctx


def _component_row(ctx, comp):
    # type: (ServerContext, Optional[ServiceInfo]) -> Dict[str, str]
    host = ctx.host or {}
    row = {}  # type: Dict[str, str]
    for field in OUTPUT_FIELDS:
        row[field] = host.get(field, "")
    row["本机IP"] = ctx.local_ip or host.get("本机IP", "")
    row["操作系统"] = ctx.os_name or host.get("操作系统", "")
    row["采集器版本"] = COLLECTOR_VERSION_FULL
    if comp is None:
        row["组件类型"] = "主机"
        row["组件名称"] = "host"
        row["PID"] = "null"
        return row
    row["组件类型"] = comp.category_name
    row["组件名称"] = comp.name
    row["组件版本"] = _clean_pkg_version(comp.version)
    row["安装路径"] = comp.install_path
    row["端口号"] = comp.port
    row["PID"] = comp.pid
    row["发布商"] = comp.publisher
    row["安装时间"] = comp.install_time
    row["配置路径"] = comp.config_path
    row["运行时路径"] = comp.runtime_path
    return row


def build_output_rows(ctx):
    # type: (ServerContext) -> List[Dict[str, str]]
    rows = [_component_row(ctx, None)]
    for comp in ctx.components:
        rows.append(_component_row(ctx, comp))
    return rows


def build_grouped_output(ctx):
    # type: (ServerContext) -> Dict[str, Any]
    grouped = {}  # type: Dict[str, Dict[str, Any]]
    for row in build_output_rows(ctx):
        category = row.get("组件类型") or "主机"
        if category not in grouped:
            grouped[category] = {
                "category_name": category,
                "components": [],
            }
        grouped[category]["components"].append(row)

    host = ctx.host or {}
    return {
        "本机IP": ctx.local_ip,
        "操作系统": ctx.os_name,
        "主机名": host.get("主机名", ""),
        "UUID": host.get("UUID", ""),
        "categories": list(grouped.values()),
        "discovery": getattr(ctx, 'discovery', {}),
    }


def display_width(text):
    # type: (str) -> int
    width = 0
    for ch in text:
        if unicodedata.east_asian_width(ch) in ("F", "W"):
            width += 2
        else:
            width += 1
    return width


def pad_display(text, target_width):
    # type: (str, int) -> str
    padding = target_width - display_width(text)
    if padding > 0:
        return text + " " * padding
    return text


def _cell_for_table(text):
    # type: (str) -> str
    return (text or "").replace("\n", "; ")


def print_table(rows):
    # type: (List[Dict[str, str]]) -> None
    if not rows:
        print("未检测到清单中的组件。")
        return

    col_widths = {f: display_width(f) for f in OUTPUT_FIELDS}
    for row in rows:
        for f in OUTPUT_FIELDS:
            col_widths[f] = max(col_widths[f], display_width(_cell_for_table(row.get(f, ""))))

    header = " | ".join(pad_display(f, col_widths[f]) for f in OUTPUT_FIELDS)
    separator_len = sum(col_widths.values()) + 3 * (len(OUTPUT_FIELDS) - 1)
    print(header)
    print("-" * separator_len)
    for row in rows:
        print(" | ".join(pad_display(_cell_for_table(row.get(f, "")), col_widths[f]) for f in OUTPUT_FIELDS))


def print_grouped_table(ctx):
    # type: (ServerContext) -> None
    rows = build_output_rows(ctx)
    grouped = {}  # type: Dict[str, List[Dict[str, str]]]
    for row in rows:
        grouped.setdefault(row.get("组件类型") or "主机", []).append(row)

    for category_name, category_rows in grouped.items():
        print("\n=== {} ===".format(category_name))
        print_table(category_rows)


def _csv_safe_cell(value):
    # type: (str) -> str
    """防止 CSV 被 Excel 当成公式执行。"""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _submit_rows(url, rows, token=""):
    # type: (str, List[Dict[str, str]], str) -> None
    try:
        from urllib.request import Request, urlopen
    except ImportError:
        raise RuntimeError("当前 Python 无法发起 HTTP 请求")
    payload = json.dumps({"rows": rows}, ensure_ascii=False).encode("utf-8")
    req = Request(url, data=payload, method="POST")
    req.add_header("Content-Type", "application/json; charset=utf-8")
    req.add_header("X-Asset-Source", "collector:{}".format(platform.node() or "host"))
    if token:
        req.add_header("Authorization", "Bearer " + token)
        req.add_header("X-Connector-Token", token)
    with urlopen(req, timeout=20) as resp:
        resp.read(4096)


def write_csv(rows, path):
    # type: (List[Dict[str, str]], Path) -> None
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=OUTPUT_FIELDS,
            extrasaction="ignore",
            restval="",
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({field: _csv_safe_cell(row.get(field, "")) for field in OUTPUT_FIELDS})


def main():
    # type: () -> int
    parser = argparse.ArgumentParser(description="服务器运行时资产采集（结果写入一张 CSV）")
    parser.add_argument(
        "--version",
        action="version",
        version="collect_server_info {}".format(COLLECTOR_VERSION_FULL),
    )
    parser.add_argument(
        "-r", "--rules",
        default="",
        help="规则文件路径 (默认: rules/services.yaml 或脚本目录 services.yaml)",
    )
    parser.add_argument(
        "-o", "--output",
        help="输出 CSV 路径 (默认: 脚本目录 server_info.csv)",
    )
    parser.add_argument(
        "-f", "--format",
        choices=["table", "grouped", "csv", "json"],
        default="table",
        help="终端输出格式；文件始终为 CSV (默认: table)",
    )
    parser.add_argument(
        "--category",
        help="仅输出指定组件类型 (category_id 或中文名称)",
    )
    parser.add_argument(
        "--all-processes",
        action="store_true",
        help="额外输出未匹配规则的运行进程（默认只输出企业应用）",
    )
    parser.add_argument(
        "--submit",
        default="",
        help="采集完成后 POST 到 CNAPP 接入点，如 http://192.168.1.10:8088/api/ingest",
    )
    parser.add_argument(
        "--token",
        default="",
        help="API 连接器令牌，配合 --submit 使用",
    )
    parser.add_argument(
        "--no-docker",
        action="store_true",
        help="禁用 Docker 容器内应用及进程采集",
    )
    parser.add_argument('--install-root', action='append', default=[], metavar='PATH',
                        help='补充自动发现目录，可重复；按产品规则、深度和扫描预算检查')
    args = parser.parse_args()
    print("采集器版本: {}".format(COLLECTOR_VERSION_FULL), file=sys.stderr)

    apply_resource_limits()
    install_watchdog(MAX_RUNTIME_SEC)

    ctx = ServerContext()
    try:
        rules = load_rules(resolve_rules_path(args.rules))
        if args.install_root:
            config = dict(rules.get('installation_scan') or {})
            config['roots'] = list(args.install_root) + list(config.get('roots') or [])
            rules['installation_scan'] = config
        ctx = collect_services(rules, include_all_processes=args.all_processes, enable_docker=not args.no_docker)
    except CollectionTimeout:
        print("采集超时，已写入已获取的主机信息。", file=sys.stderr)
    except Exception as exc:
        print("采集过程出错: {}".format(exc), file=sys.stderr)
    finally:
        clear_watchdog()

    if args.category:
        key = args.category.lower()
        ctx.components = [
            c for c in ctx.components
            if c.category_id.lower() == key or c.category_name == args.category
        ]

    rows = build_output_rows(ctx)
    output_path = Path(args.output) if args.output else (SCRIPT_DIR / "server_info.csv")
    try:
        write_csv(rows, output_path)
    except OSError as exc:
        print("写入 CSV 失败: {}".format(exc), file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(build_grouped_output(ctx), ensure_ascii=False, indent=2))
    elif args.format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=OUTPUT_FIELDS, extrasaction="ignore", restval="")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: _csv_safe_cell(row.get(field, "")) for field in OUTPUT_FIELDS})
    elif args.format == "grouped":
        print_grouped_table(ctx)
    else:
        print_table(rows)

    print("\n已写入: {}".format(output_path), file=sys.stderr)
    if args.submit:
        try:
            _submit_rows(args.submit, rows, token=args.token)
            print("已上报: {}".format(args.submit), file=sys.stderr)
        except Exception as exc:
            print("上报失败: {}".format(exc), file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
