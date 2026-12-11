# -*- coding: utf-8 -*-
"""API / Ansible SSH 连接器：在用户提供的纳管目标上拉快照。"""

from __future__ import print_function

import json
import os
import re
import shutil
import subprocess
import tempfile

try:
    from urllib.request import Request, urlopen
except ImportError:
    from urllib2 import Request, urlopen  # type: ignore

from urllib.parse import urlparse

from store import first_ipv4, parse_ingest_payload, _split_hosts

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CLIENT_DIR = os.path.join(ROOT, "client")
with open(os.path.join(CLIENT_DIR, "collector_release.json"), encoding="utf-8") as release_file:
    COLLECTOR_REL_PATH = json.load(release_file)["python_source"]
COLLECTOR_FILENAME = os.path.basename(COLLECTOR_REL_PATH)
COLLECTOR_SRC = os.path.join(CLIENT_DIR, COLLECTOR_REL_PATH)
RULES_SRC = os.path.join(CLIENT_DIR, "rules", "services.yaml")
WORK_ROOT = os.path.join(HERE, "data", "connectors")

HOST_RE = re.compile(
    r"^(?:"
    r"(\d{1,3}(?:\.\d{1,3}){3})"
    r"|\[([0-9a-fA-F:]+)\]"
    r"|([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})*)"
    r")(?::(\d{1,5}))?$"
)
PLAYBOOK = """---
- name: CNAPP collect via SSH
  hosts: cnapp
  gather_facts: false
  vars:
    collector_remote: "/tmp/{{ collector_filename }}"
    rules_remote: /tmp/cnapp_services.yaml
    out_remote: /tmp/cnapp_host.csv
  tasks:
    - name: Copy collector
      copy:
        src: "{{ collector_src }}"
        dest: "{{ collector_remote }}"
        mode: "0755"
    - name: Copy rules
      copy:
        src: "{{ rules_src }}"
        dest: "{{ rules_remote }}"
        mode: "0644"
      when: rules_src | length > 0
    - name: Run collector
      command: "{{ remote_python }} {{ collector_remote }} {{ rules_arg }} -o {{ out_remote }}"
    - name: Fetch snapshot
      fetch:
        src: "{{ out_remote }}"
        dest: "{{ fetch_dir }}/"
        flat: false
"""

PATCH_PLAYBOOK = """---
- name: CNAPP one-click patch
  hosts: cnapp
  gather_facts: false
  become: true
  vars:
    rpm_pkgs: []
    deb_pkgs: []
    snap_remote: /tmp/cnapp_pkg_snap.txt
  tasks:
    - name: Detect package manager
      shell: |
        if command -v dnf >/dev/null 2>&1; then echo dnf
        elif command -v yum >/dev/null 2>&1; then echo yum
        elif command -v apt-get >/dev/null 2>&1; then echo apt
        else echo none
        fi
      register: pkgmgr
      changed_when: false
    - name: Fail when package manager is unknown
      fail:
        msg: unsupported package manager
      when: pkgmgr.stdout == 'none'
    - name: Snapshot package versions
      shell: |
        echo "PKG_MGR={{ pkgmgr.stdout }}" > {{ snap_remote }}
        if [ "{{ pkgmgr.stdout }}" = "apt" ]; then
          for p in {{ deb_pkgs | join(' ') }}; do
            dpkg-query -W -f='${Package} ${Version}\\n' "$p" 2>/dev/null || true
          done
        else
          for p in {{ rpm_pkgs | join(' ') }}; do
            rpm -q "$p" --qf '%{NAME} %{VERSION}-%{RELEASE}\\n' 2>/dev/null || true
          done
        fi >> {{ snap_remote }}
      args:
        executable: /bin/bash
    - name: Fetch package snapshot
      fetch:
        src: "{{ snap_remote }}"
        dest: "{{ snap_dir }}/"
        flat: false
    - name: Update RPM packages
      shell: "{{ pkgmgr.stdout }} update -y {{ rpm_pkgs | join(' ') }}"
      when: pkgmgr.stdout in ['dnf', 'yum'] and (rpm_pkgs | length) > 0
    - name: Update Debian packages
      shell: |
        apt-get update -y
        DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade {{ deb_pkgs | join(' ') }}
      when: pkgmgr.stdout == 'apt' and (deb_pkgs | length) > 0
"""

ROLLBACK_PLAYBOOK = """---
- name: CNAPP rollback packages
  hosts: cnapp
  gather_facts: false
  become: true
  vars:
    cnapp_mgr: yum
    cnapp_nvrs: []
  tasks:
    - name: Fail when no pins
      fail:
        msg: empty rollback pins
      when: cnapp_nvrs | length == 0
    - name: Downgrade RPM packages
      shell: "{{ cnapp_mgr }} downgrade -y {{ cnapp_nvrs | join(' ') }}"
      when: cnapp_mgr in ['dnf', 'yum']
    - name: Downgrade Debian packages
      shell: DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades {{ cnapp_nvrs | join(' ') }}
      when: cnapp_mgr == 'apt'
"""


def validate_hosts(text, max_hosts=200):
    hosts = _split_hosts(text)
    if not hosts:
        raise ValueError("至少填写一台主机")
    if len(hosts) > max_hosts:
        raise ValueError("单次最多 {} 台".format(max_hosts))
    cleaned = []
    for item in hosts:
        match = HOST_RE.match(item)
        if not match:
            raise ValueError("非法主机名或地址: {}".format(item))
        host = match.group(1) or match.group(2) or match.group(3)
        port = match.group(4)
        cleaned.append((host, int(port) if port else None))
    return cleaned


def _work_dir(connector_id):
    path = os.path.join(WORK_ROOT, str(connector_id))
    if not os.path.isdir(path):
        os.makedirs(path)
    return path


def _write_key(work, pem):
    path = os.path.join(work, "id_rsa")
    with open(path, "w") as handle:
        handle.write(pem if pem.endswith("\n") else pem + "\n")
    os.chmod(path, 0o600)
    return path


def _write_inventory(work, hosts, user, port, key_path, password):
    lines = ["[cnapp]"]
    default_port = int(port or 22)
    for idx, item in enumerate(hosts):
        host, host_port = item
        ssh_port = host_port or default_port
        line = "h{} ansible_host={} ansible_user={} ansible_port={}".format(
            idx, host, user, ssh_port
        )
        if key_path:
            line += " ansible_ssh_private_key_file={}".format(key_path)
        if password:
            line += " ansible_ssh_pass={}".format(password)
        lines.append(line)
    lines.extend([
        "",
        "[cnapp:vars]",
        "ansible_ssh_common_args=-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile={}".format(
            os.path.join(work, "known_hosts")
        ),
    ])
    if password:
        lines.append("ansible_ssh_extra_args=-o PreferredAuthentications=password,keyboard-interactive")
        lines.append("ansible_become_pass={}".format(password))
    path = os.path.join(work, "inventory.ini")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    os.chmod(path, 0o600)
    return path


def _ansible_bin():
    return shutil.which("ansible-playbook") or shutil.which("ansible")


def _run(cmd, cwd, env, timeout=120):
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=False,
    )
    out = (proc.stdout or b"").decode("utf-8", errors="replace")
    return proc.returncode, out


def test_connector(store, connector_id):
    item = store.get_connector(connector_id, include_secrets=True)
    if item is None:
        raise ValueError("连接器不存在")
    if item["kind"] == "api":
        return _test_api(store, item)
    if item["kind"] == "ansible_ssh":
        return _test_ansible(store, item)
    raise ValueError("未知连接器类型")


def run_connector(store, connector_id):
    item = store.get_connector(connector_id, include_secrets=True)
    if item is None:
        raise ValueError("连接器不存在")
    store.mark_connector(connector_id, "running", "")
    try:
        if item["kind"] == "api":
            result = _run_api(store, item)
        elif item["kind"] == "ansible_ssh":
            result = _run_ansible(store, item)
        else:
            raise ValueError("未知连接器类型")
        store.mark_connector(connector_id, "connected", "", ok=True)
        result["ok"] = True
        result["connector"] = store.get_connector(connector_id)
        return result
    except Exception as exc:
        store.mark_connector(connector_id, "error", str(exc))
        raise


def _test_api(store, item):
    cfg = item["_config"]
    mode = (cfg.get("mode") or "push").strip()
    if mode == "pull":
        rows = _pull_api_rows(item)
        store.mark_connector(item["id"], "connected", "", ok=True)
        return {"ok": True, "mode": "pull", "preview_rows": min(len(rows), 3), "rows": len(rows)}
    store.mark_connector(item["id"], "connected", "", ok=True)
    return {
        "ok": True,
        "mode": "push",
        "message": "API 令牌有效。采集端用 --submit 加 --token 上报。",
    }


def _run_api(store, item):
    cfg = item["_config"]
    mode = (cfg.get("mode") or "push").strip()
    if mode != "pull":
        raise ValueError("Push 型 API 连接器由采集端主动上报，无需在控制台执行扫描")
    rows = _pull_api_rows(item)
    if not rows:
        raise ValueError("拉取结果为空")
    ingested = store.ingest_rows(rows, source="connector:{}:api".format(item["name"]))
    ingested["mode"] = "pull"
    return ingested


def _pull_api_rows(item):
    cfg = item["_config"]
    secret = item["_secret"]
    url = (cfg.get("pull_url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("拉取地址只支持 http/https")
    headers = {"Accept": "application/json, text/csv, */*"}
    token = (secret.get("pull_token") or cfg.get("pull_token") or "").strip()
    if token:
        headers["Authorization"] = "Bearer " + token
    extra = cfg.get("pull_header") or ""
    if extra and ":" in extra:
        key, val = extra.split(":", 1)
        headers[key.strip()] = val.strip()
    req = Request(url, headers=headers)
    with urlopen(req, timeout=20) as resp:
        body = resp.read()
        ctype = resp.headers.get("Content-Type") or ""
    return parse_ingest_payload(body, urlparse(url).path, ctype)


def _ansible_env(password):
    env = os.environ.copy()
    env["ANSIBLE_HOST_KEY_CHECKING"] = "False"
    env["ANSIBLE_RETRY_FILES_ENABLED"] = "False"
    env["ANSIBLE_DEPRECATION_WARNINGS"] = "False"
    if password:
        env["ANSIBLE_STDOUT_CALLBACK"] = "default"
    return env


def _host_keys(host):
    keys = set()
    for val in (host.get("ip"), host.get("ipv4"), host.get("hostname")):
        text = (val or "").strip().lower()
        if text:
            keys.add(text)
        ip = first_ipv4(val or "")
        if ip:
            keys.add(ip.lower())
    return keys


def _connector_inventory(item):
    cfg = item.get("_config") or item.get("config") or {}
    return validate_hosts(cfg.get("hosts") or "")


def connector_covers_host(item, host):
    keys = _host_keys(host)
    for inv_host, _port in _connector_inventory(item):
        if (inv_host or "").lower() in keys:
            return True
    return False


def _targets_for_hits(item, hits):
    inventory = _connector_inventory(item)
    chosen = []
    seen = set()
    for hit in hits:
        keys = _host_keys(hit)
        for inv in inventory:
            name = (inv[0] or "").lower()
            if name in keys and inv not in seen:
                chosen.append(inv)
                seen.add(inv)
                break
    return chosen


def _prepare_ansible(item, hosts_override=None):
    cfg = item["_config"]
    secret = item["_secret"]
    user = (cfg.get("ssh_user") or "").strip()
    if not user:
        raise ValueError("缺少 SSH 用户")
    hosts = hosts_override if hosts_override is not None else validate_hosts(cfg.get("hosts") or "")
    if not hosts:
        raise ValueError("没有可连接的主机")
    work = _work_dir(item["id"])
    key_path = (cfg.get("ssh_key_path") or "").strip()
    pem = (secret.get("ssh_key") or "").strip()
    if pem:
        key_path = _write_key(work, pem)
    if key_path and not os.path.isfile(key_path):
        raise ValueError("私钥文件不存在: {}".format(key_path))
    password = (secret.get("ssh_password") or "").strip()
    if not key_path and not password:
        raise ValueError("请提供 SSH 私钥或密码")
    inventory = _write_inventory(
        work, hosts, user, cfg.get("ssh_port") or 22, key_path, password
    )
    playbook = os.path.join(work, "collect.yml")
    with open(playbook, "w") as handle:
        handle.write(PLAYBOOK)
    if not os.path.isfile(COLLECTOR_SRC):
        raise ValueError("找不到采集脚本: {}".format(COLLECTOR_SRC))
    ansible = shutil.which("ansible")
    playbook_bin = shutil.which("ansible-playbook")
    return {
        "work": work,
        "inventory": inventory,
        "playbook": playbook,
        "hosts": hosts,
        "password": password,
        "ansible": ansible,
        "playbook_bin": playbook_bin,
        "python": (cfg.get("python") or "python3").strip() or "python3",
        "become": bool(cfg.get("become")),
    }


def _test_ansible(store, item):
    prep = _prepare_ansible(item)
    if not prep["ansible"]:
        raise ValueError("本机未安装 ansible。请先安装：pip install ansible 或使用发行版软件包")
    cmd = [prep["ansible"], "cnapp", "-i", prep["inventory"], "-m", "ping", "-o"]
    if prep["become"]:
        cmd.append("-b")
    if prep["password"]:
        if not shutil.which("sshpass"):
            raise ValueError("密码登录需要 sshpass。更建议改用 SSH 私钥")
        cmd.extend(["--ssh-extra-args", "-o PreferredAuthentications=password"])
    code, out = _run(cmd, prep["work"], _ansible_env(prep["password"]), timeout=45)
    if code != 0:
        store.mark_connector(item["id"], "error", out[-1500:])
        raise ValueError(out[-800:] or "ansible ping 失败")
    store.mark_connector(item["id"], "connected", "", ok=True)
    return {"ok": True, "hosts": len(prep["hosts"]), "output": out[-1200:]}


def _run_ansible(store, item, hosts_override=None):
    prep = _prepare_ansible(item, hosts_override=hosts_override)
    if not prep["playbook_bin"]:
        raise ValueError("本机未安装 ansible-playbook")
    fetch_dir = os.path.join(prep["work"], "out")
    if os.path.isdir(fetch_dir):
        shutil.rmtree(fetch_dir)
    os.makedirs(fetch_dir)
    rules_src = RULES_SRC if os.path.isfile(RULES_SRC) else ""
    rules_arg = "-r /tmp/cnapp_services.yaml" if rules_src else ""
    extras = {
        "collector_src": COLLECTOR_SRC,
        "collector_filename": COLLECTOR_FILENAME,
        "rules_src": rules_src,
        "rules_arg": rules_arg,
        "fetch_dir": fetch_dir,
        "remote_python": prep["python"],
    }
    cmd = [
        prep["playbook_bin"],
        "-i", prep["inventory"],
        prep["playbook"],
        "-e", json.dumps(extras),
    ]
    if prep["become"]:
        cmd.append("-b")
    code, out = _run(cmd, prep["work"], _ansible_env(prep["password"]), timeout=180)
    if code != 0:
        raise ValueError(out[-1500:] or "ansible-playbook 失败")
    rows = []
    for root, _dirs, files in os.walk(fetch_dir):
        for name in files:
            if not name.endswith(".csv") and name != "cnapp_host.csv":
                continue
            path = os.path.join(root, name)
            with open(path, "rb") as handle:
                rows.extend(parse_ingest_payload(handle.read(), name, "text/csv"))
    if not rows:
        raise ValueError("已执行 playbook，但没有取回采集 CSV。输出：\n" + out[-800:])
    ingested = store.ingest_rows(rows, source="connector:{}:ansible_ssh".format(item["name"]))
    ingested["playbook_log"] = out[-1200:]
    return ingested


def _parse_pkg_snap(text):
    from vulns import SAFE_PKG_RE, safe_version
    mgr = "yum"
    packages = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.upper().startswith("PKG_MGR="):
            mgr = (line.split("=", 1)[1] or "yum").strip().lower() or "yum"
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name, ver = parts[0].strip(), parts[1].strip()
        if SAFE_PKG_RE.match(name) and safe_version(ver):
            packages[name] = ver
    if mgr not in ("yum", "dnf", "apt"):
        mgr = "yum"
    return mgr, packages


def _read_patch_snapshots(snap_dir, targets):
    hosts = []
    for idx, item in enumerate(targets or []):
        host, port = item
        path = os.path.join(snap_dir, "h{}".format(idx), "tmp", "cnapp_pkg_snap.txt")
        if not os.path.isfile(path):
            continue
        with open(path, "r") as handle:
            text = handle.read()
        mgr, packages = _parse_pkg_snap(text)
        if not packages:
            continue
        hosts.append({
            "ansible_host": host,
            "port": port,
            "pkg_mgr": mgr,
            "packages": packages,
        })
    return hosts


def _run_ansible_patch(item, targets, rpm_pkgs, deb_pkgs):
    from vulns import safe_packages
    rpm_pkgs = safe_packages(rpm_pkgs)
    deb_pkgs = safe_packages(deb_pkgs)
    if not rpm_pkgs and not deb_pkgs:
        raise ValueError("没有可执行的白名单软件包")
    prep = _prepare_ansible(item, hosts_override=targets)
    if not prep["playbook_bin"]:
        raise ValueError("本机未安装 ansible-playbook")
    snap_dir = os.path.join(prep["work"], "snap")
    if os.path.isdir(snap_dir):
        shutil.rmtree(snap_dir)
    os.makedirs(snap_dir)
    playbook = os.path.join(prep["work"], "patch.yml")
    with open(playbook, "w") as handle:
        handle.write(PATCH_PLAYBOOK)
    extras = {"rpm_pkgs": rpm_pkgs, "deb_pkgs": deb_pkgs, "snap_dir": snap_dir}
    cmd = [
        prep["playbook_bin"],
        "-i", prep["inventory"],
        playbook,
        "-e", json.dumps(extras),
        "-b",
    ]
    if prep["password"]:
        if not shutil.which("sshpass"):
            raise ValueError("密码登录需要 sshpass。更建议改用 SSH 私钥")
    code, out = _run(cmd, prep["work"], _ansible_env(prep["password"]), timeout=300)
    snapshots = _read_patch_snapshots(snap_dir, targets)
    if code != 0:
        raise ValueError(out[-1500:] or "补丁 playbook 失败")
    return out, snapshots


def _write_rollback_host_vars(work, targets, snap_hosts):
    from vulns import pin_specs
    by_host = {}
    for item in snap_hosts or []:
        by_host[(item.get("ansible_host") or "", item.get("port"))] = item
    hv_dir = os.path.join(work, "host_vars")
    if not os.path.isdir(hv_dir):
        os.makedirs(hv_dir)
    usable = []
    for idx, target in enumerate(targets or []):
        host, port = target
        snap = by_host.get((host, port)) or by_host.get((host, None))
        if snap is None:
            for cand in snap_hosts or []:
                if cand.get("ansible_host") == host:
                    snap = cand
                    break
        if not snap:
            continue
        nvrs = pin_specs(snap.get("pkg_mgr"), snap.get("packages"))
        if not nvrs:
            continue
        mgr = snap.get("pkg_mgr") or "yum"
        lines = ["cnapp_mgr: {}".format(mgr), "cnapp_nvrs:"]
        for spec in nvrs:
            lines.append("  - {}".format(json.dumps(spec)))
        path = os.path.join(hv_dir, "h{}.yml".format(idx))
        with open(path, "w") as handle:
            handle.write("\n".join(lines) + "\n")
        usable.append(target)
    return usable


def _run_ansible_rollback(item, snap_hosts):
    from vulns import pin_specs
    if not snap_hosts:
        raise ValueError("没有可回滚的软件包快照")
    pinned = []
    keep = []
    for host in snap_hosts:
        if pin_specs(host.get("pkg_mgr"), host.get("packages")):
            pinned.append((host["ansible_host"], host.get("port")))
            keep.append(host)
    if not pinned:
        raise ValueError("快照里没有可校验的软件包版本")
    prep = _prepare_ansible(item, hosts_override=pinned)
    if not prep["playbook_bin"]:
        raise ValueError("本机未安装 ansible-playbook")
    usable = _write_rollback_host_vars(prep["work"], prep["hosts"], keep)
    if not usable:
        raise ValueError("快照里没有可校验的软件包版本")
    playbook = os.path.join(prep["work"], "rollback.yml")
    with open(playbook, "w") as handle:
        handle.write(ROLLBACK_PLAYBOOK)
    cmd = [
        prep["playbook_bin"],
        "-i", prep["inventory"],
        playbook,
        "-b",
    ]
    if prep["password"]:
        if not shutil.which("sshpass"):
            raise ValueError("密码登录需要 sshpass。更建议改用 SSH 私钥")
    code, out = _run(cmd, prep["work"], _ansible_env(prep["password"]), timeout=300)
    if code != 0:
        raise ValueError(out[-1500:] or "回滚 playbook 失败")
    return out, usable


def patch_vuln_hits(store, hits):
    from vulns import RULE_BY_ID, is_fixable, packages_for
    conns = []
    for item in store.list_connectors():
        if item.get("kind") != "ansible_ssh" or not item.get("enabled"):
            continue
        full = store.get_connector(item["id"], include_secrets=True)
        if full:
            conns.append(full)
    grouped = {}
    skipped = []
    for hit in hits:
        rule = RULE_BY_ID.get(hit.get("rule_id"))
        if not rule or not is_fixable(rule):
            skipped.append({"id": hit.get("id"), "reason": "该漏洞类型不支持一键修复，请按修复建议手动处理"})
            continue
        pkgs = packages_for(rule)
        covered = None
        for conn in conns:
            if connector_covers_host(conn, hit):
                covered = conn
                break
        if covered is None:
            skipped.append({
                "id": hit.get("id"),
                "reason": "没有覆盖 {} 的 Ansible SSH 连接器".format(hit.get("ip") or hit.get("hostname") or ""),
            })
            continue
        bucket = grouped.setdefault(covered["id"], {
            "conn": covered, "hits": [], "rpm": [], "deb": [],
        })
        bucket["hits"].append(hit)
        for name in pkgs["rpm"]:
            if name not in bucket["rpm"]:
                bucket["rpm"].append(name)
        for name in pkgs["deb"]:
            if name not in bucket["deb"]:
                bucket["deb"].append(name)
    logs = []
    patched = []
    failed = []
    snap_hosts = []
    for bucket in grouped.values():
        targets = _targets_for_hits(bucket["conn"], bucket["hits"])
        try:
            out, snaps = _run_ansible_patch(bucket["conn"], targets, bucket["rpm"], bucket["deb"])
            logs.append(out[-1200:])
            patched.extend(bucket["hits"])
            for snap in snaps:
                snap["connector_id"] = bucket["conn"]["id"]
                snap_hosts.append(snap)
            try:
                rescanned = _run_ansible(store, bucket["conn"], hosts_override=targets)
                logs.append("复扫 {} 台".format(rescanned.get("hosts") or 0))
            except Exception as exc:
                logs.append("补丁已下发，复扫失败: {}".format(exc))
        except Exception as exc:
            failed.extend(bucket["hits"])
            logs.append(str(exc))
    return {
        "patched": [h.get("id") for h in patched],
        "failed": [h.get("id") for h in failed],
        "skipped": skipped,
        "host_count": len(set((h.get("host_id") for h in patched + failed))),
        "log": "\n".join(logs)[-4000:],
        "snapshot": {
            "hosts": snap_hosts,
            "hit_ids": [h.get("id") for h in patched],
            "rule_ids": sorted({h.get("rule_id") for h in patched if h.get("rule_id")}),
        },
    }


def rollback_vuln_snapshot(store, snapshot):
    from vulns import is_kernel_pkg
    hosts = (snapshot or {}).get("hosts") or []
    if not hosts:
        raise ValueError("该任务没有可回滚的软件包快照")
    by_conn = {}
    for item in hosts:
        cid = item.get("connector_id")
        if not cid:
            raise ValueError("快照缺少连接器，无法回滚")
        by_conn.setdefault(cid, []).append(item)
    logs = []
    rolled = []
    failed_hosts = []
    kernel = False
    for cid, group in by_conn.items():
        conn = store.get_connector(cid, include_secrets=True)
        if conn is None:
            failed_hosts.extend(group)
            logs.append("连接器 {} 已删除，无法回滚".format(cid))
            continue
        if any(is_kernel_pkg(n) for h in group for n in (h.get("packages") or {})):
            kernel = True
        targets = [(h["ansible_host"], h.get("port")) for h in group]
        try:
            out, _usable = _run_ansible_rollback(conn, group)
            logs.append(out[-1200:])
            rolled.extend(group)
            try:
                rescanned = _run_ansible(store, conn, hosts_override=targets)
                logs.append("回滚后复扫 {} 台".format(rescanned.get("hosts") or 0))
            except Exception as exc:
                logs.append("已回滚，复扫失败: {}".format(exc))
        except Exception as exc:
            failed_hosts.extend(group)
            logs.append(str(exc))
    status = "ok"
    if failed_hosts and not rolled:
        status = "failed"
    elif failed_hosts:
        status = "partial"
    return {
        "status": status,
        "rolled": len(rolled),
        "failed": len(failed_hosts),
        "kernel": kernel,
        "log": "\n".join(logs)[-4000:],
        "host_count": len(rolled) + len(failed_hosts),
    }
