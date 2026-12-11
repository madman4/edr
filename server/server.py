#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""云原生安全平台（CNAPP）控制台：资产管理是其中一个模块。仅标准库，Python 3.6+。"""

from __future__ import print_function

import argparse
import cgi
import json
import os
import posixpath
import sys
import threading
import time
from io import BytesIO

try:
    from http.server import BaseHTTPRequestHandler, HTTPServer
except ImportError:
    from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer  # type: ignore

try:
    from socketserver import ThreadingMixIn
except ImportError:
    from SocketServer import ThreadingMixIn  # type: ignore

from urllib.parse import parse_qs, unquote, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from store import AssetStore, parse_ingest_payload, ingest_template_csv
from connectors import patch_vuln_hits, rollback_vuln_snapshot, run_connector, test_connector, validate_hosts
import intel as intel_mod
import notify as notify_mod

STATIC_DIR = os.path.join(HERE, "static")
DEFAULT_DB = os.path.join(HERE, "data", "assets.db")

STORE = None  # type: ignore


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def json_bytes(data, status=200):
    body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    return status, "application/json; charset=utf-8", body


class Handler(BaseHTTPRequestHandler):
    server_version = "CNAPP/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status, content_type, body, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Connector-Token, X-Asset-Source")
        if extra_headers:
            for key, val in extra_headers.items():
                self.send_header(key, val)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(204, "text/plain", b"")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        qs = parse_qs(parsed.query)
        if path == "/api/overview":
            return self._send(*json_bytes(STORE.overview()))
        if path == "/api/hosts":
            return self._send(*json_bytes(STORE.list_hosts(
                q=_q(qs, "q"),
                field=_q(qs, "field"),
                family=_q(qs, "family"),
                kind=_q(qs, "kind"),
                scope=_q(qs, "scope"),
                shadow=_q(qs, "shadow"),
                listen=_q(qs, "listen"),
                toxic=_q(qs, "toxic"),
                eol=_q(qs, "eol"),
                page=_q(qs, "page", "1"),
                page_size=_q(qs, "page_size", "20"),
                dept_id=_q(qs, "dept_id"),
                app_id=_q(qs, "app_id"),
                tag=_q(qs, "tag"),
                asset=_q(qs, "asset"),
            )))
        if path == "/api/cmdb/tree":
            return self._send(*json_bytes(STORE.cmdb_tree(
                q=_q(qs, "q"), tag=_q(qs, "tag"), asset=_q(qs, "asset"),
            )))
        if path == "/api/departments":
            return self._send(*json_bytes({"items": STORE.list_departments()}))
        if path == "/api/applications":
            return self._send(*json_bytes({"items": STORE.list_applications(_q(qs, "dept_id"))}))
        if path == "/api/tags":
            return self._send(*json_bytes(STORE.list_tags()))
        if path.startswith("/api/hosts/"):
            rest = path[len("/api/hosts/"):]
            if rest.isdigit():
                host = STORE.get_host(int(rest))
                if host is None:
                    return self._send(*json_bytes({"error": "主机不存在"}, 404))
                return self._send(*json_bytes(host))
        if path == "/api/software":
            return self._send(*json_bytes(STORE.list_software(
                q=_q(qs, "q"),
                field=_q(qs, "field"),
                category=_q(qs, "category"),
                runtime=_q(qs, "runtime"),
                page=_q(qs, "page", "1"),
                page_size=_q(qs, "page_size", "30"),
            )))
        if path == "/api/software/hosts":
            name = _q(qs, "name")
            if not name:
                return self._send(*json_bytes({"error": "缺少 name"}, 400))
            return self._send(*json_bytes(STORE.software_detail(name, _q(qs, "version"))))
        if path == "/api/inventory/metrics":
            return self._send(*json_bytes(STORE.inventory_metrics()))
        if path == "/api/exposures":
            return self._send(*json_bytes(STORE.list_exposures(
                scope=_q(qs, "scope"),
                kind=_q(qs, "kind"),
                q=_q(qs, "q"),
                field=_q(qs, "field"),
                sev=_q(qs, "sev"),
                page=_q(qs, "page", "1"),
                page_size=_q(qs, "page_size", "40"),
            )))
        if path == "/api/findings":
            return self._send(*json_bytes(STORE.list_findings(
                q=_q(qs, "q"),
                field=_q(qs, "field"),
                sev=_q(qs, "sev"),
                page=_q(qs, "page", "1"),
                page_size=_q(qs, "page_size", "40"),
            )))
        if path == "/api/vulns":
            return self._send(*json_bytes(STORE.list_vulns(
                vuln_type=_q(qs, "type"),
                scan=_q(qs, "scan"),
                status=_q(qs, "status", "unfixed"),
                band=_q(qs, "band"),
                fp=_q(qs, "fp"),
                fixable=_q(qs, "fixable"),
                q=_q(qs, "q"),
                field=_q(qs, "field"),
                page=_q(qs, "page", "1"),
                page_size=_q(qs, "page_size", "30"),
            )))
        if path == "/api/vulns/resources":
            return self._send(*json_bytes(STORE.resource_inventory()))
        if path == "/api/vulns/jobs":
            return self._send(*json_bytes({"items": STORE.list_vuln_jobs()}))
        if path.startswith("/api/vulns/"):
            rest = path[len("/api/vulns/"):]
            if rest and rest not in ("fix", "ignore", "scan", "rollback"):
                detail = STORE.vuln_detail(rest, status=_q(qs, "status", "unfixed"))
                if detail is None:
                    return self._send(*json_bytes({"error": "漏洞规则不存在"}, 404))
                return self._send(*json_bytes(detail))
        if path == "/api/connectors":
            return self._send(*json_bytes({"items": STORE.list_connectors()}))
        if path.startswith("/api/connectors/"):
            rest = path[len("/api/connectors/"):]
            if rest.isdigit():
                item = STORE.get_connector(int(rest))
                if item is None:
                    return self._send(*json_bytes({"error": "连接器不存在"}, 404))
                return self._send(*json_bytes(item))
        if path == "/api/intel":
            data = STORE.list_intel(limit=_q(qs, "limit", "20"))
            data["scope"] = intel_mod.catalog_scope()
            return self._send(*json_bytes(data))
        if path == "/api/intel/ticker":
            return self._send(*json_bytes(STORE.ticker_intel()))
        if path.startswith("/api/intel/"):
            rest = path[len("/api/intel/"):]
            if rest.isdigit():
                item = STORE.get_intel(int(rest))
                if item is None:
                    return self._send(*json_bytes({"error": "情报不存在"}, 404))
                return self._send(*json_bytes(item))
        if path == "/api/notifications":
            return self._send(*json_bytes(STORE.list_notifications(
                unread=_q(qs, "unread") in ("1", "true"),
                limit=_q(qs, "limit", "30"),
            )))
        if path == "/api/notifications/summary":
            return self._send(*json_bytes(STORE.notification_summary()))
        if path == "/api/scan-tasks":
            return self._send(*json_bytes(STORE.list_scan_tasks(
                status=_q(qs, "status"),
                limit=_q(qs, "limit", "30"),
            )))
        if path.startswith("/api/scan-tasks/"):
            rest = path[len("/api/scan-tasks/"):]
            if rest.isdigit():
                item = STORE.get_scan_task(int(rest))
                if item is None:
                    return self._send(*json_bytes({"error": "扫描任务不存在"}, 404))
                return self._send(*json_bytes(item))
        if path == "/api/settings/notify":
            return self._send(*json_bytes(STORE.get_notify_settings(mask=True)))
        if path == "/api/ingest/template":
            body = ingest_template_csv()
            return self._send(
                200,
                "text/csv; charset=utf-8",
                body,
                {"Content-Disposition": 'attachment; filename="server_info_template.csv"'},
            )
        if path in ("/", "/index.html"):
            return self._static("index.html", "text/html; charset=utf-8")
        return self._try_static(path)

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path.startswith("/api/hosts/"):
            rest = path[len("/api/hosts/"):]
            if rest.isdigit() and STORE.delete_host(int(rest)):
                return self._send(*json_bytes({"ok": True}))
            return self._send(*json_bytes({"error": "主机不存在"}, 404))
        if path.startswith("/api/connectors/"):
            rest = path[len("/api/connectors/"):]
            if rest.isdigit() and STORE.delete_connector(int(rest)):
                return self._send(*json_bytes({"ok": True}))
            return self._send(*json_bytes({"error": "连接器不存在"}, 404))
        if path.startswith("/api/departments/"):
            rest = path[len("/api/departments/"):]
            if rest.isdigit() and STORE.delete_department(int(rest)):
                return self._send(*json_bytes({"ok": True}))
            return self._send(*json_bytes({"error": "部门不存在"}, 404))
        if path.startswith("/api/applications/"):
            rest = path[len("/api/applications/"):]
            if rest.isdigit() and STORE.delete_application(int(rest)):
                return self._send(*json_bytes({"ok": True}))
            return self._send(*json_bytes({"error": "应用系统不存在"}, 404))
        self._send(*json_bytes({"error": "not found"}, 404))

    def do_PATCH(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        try:
            body = self._read_json()
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        try:
            if path.startswith("/api/departments/"):
                rest = path[len("/api/departments/"):]
                if rest.isdigit():
                    item = STORE.update_department(int(rest), body)
                    if item is None:
                        return self._send(*json_bytes({"error": "部门不存在"}, 404))
                    return self._send(*json_bytes(item))
            if path.startswith("/api/applications/"):
                rest = path[len("/api/applications/"):]
                if rest.isdigit():
                    item = STORE.update_application(int(rest), body)
                    if item is None:
                        return self._send(*json_bytes({"error": "应用系统不存在"}, 404))
                    return self._send(*json_bytes(item))
            if path.startswith("/api/hosts/"):
                rest = path[len("/api/hosts/"):]
                if rest.isdigit():
                    item = STORE.update_host_meta(int(rest), body)
                    if item is None:
                        return self._send(*json_bytes({"error": "主机不存在"}, 404))
                    return self._send(*json_bytes(item))
            if path.startswith("/api/components/"):
                rest = path[len("/api/components/"):]
                if rest.isdigit():
                    item = STORE.update_component_meta(int(rest), body)
                    if item is None:
                        return self._send(*json_bytes({"error": "组件不存在"}, 404))
                    return self._send(*json_bytes(item))
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        self._send(*json_bytes({"error": "not found"}, 404))

    def do_POST(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path == "/api/departments":
            return self._cmdb_create(STORE.create_department)
        if path == "/api/applications":
            return self._cmdb_create(STORE.create_application)
        if path == "/api/connectors":
            return self._create_connector()
        if path.startswith("/api/connectors/"):
            return self._connector_action(path)
        if path == "/api/vulns/scan":
            return self._vuln_scan()
        if path == "/api/vulns/fix":
            return self._vuln_fix(ignore=False)
        if path == "/api/vulns/ignore":
            return self._vuln_fix(ignore=True)
        if path == "/api/vulns/rollback":
            return self._vuln_rollback()
        if path == "/api/intel/refresh":
            return self._intel_refresh()
        if path == "/api/notifications/read":
            return self._notifications_read()
        if path == "/api/settings/notify":
            return self._save_notify_settings()
        if path == "/api/settings/notify/test":
            return self._test_notify()
        if path.startswith("/api/scan-tasks/"):
            return self._scan_task_action(path)
        if path.startswith("/api/intel/"):
            return self._intel_action(path)
        if path != "/api/ingest":
            return self._send(*json_bytes({"error": "not found"}, 404))
        token = self._bearer_token()
        if token:
            connector = STORE.find_connector_by_token(token)
            if connector is None:
                return self._send(*json_bytes({"error": "连接器令牌无效"}, 401))
        else:
            connector = None
        try:
            rows, source = self._read_ingest()
        except Exception as exc:
            return self._send(*json_bytes({"error": "解析失败: {}".format(exc)}, 400))
        if not rows:
            return self._send(*json_bytes({"error": "没有可导入的资产行"}, 400))
        if connector:
            source = "connector:{}:api".format(connector.get("name") or connector["id"])
            STORE.mark_connector(connector["id"], "connected", "", ok=True)
        result = STORE.ingest_rows(rows, source=source)
        result["ok"] = True
        self._send(*json_bytes(result))

    def _intel_refresh(self):
        try:
            summary = _run_intel_refresh(STORE)
        except Exception as exc:
            return self._send(*json_bytes({"error": str(exc)}, 500))
        return self._send(*json_bytes(summary))

    def _notifications_read(self):
        try:
            body = self._read_json()
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        data = STORE.mark_notifications_read(
            ids=body.get("ids") or [],
            all_items=bool(body.get("all")),
        )
        data["ok"] = True
        return self._send(*json_bytes(data))

    def _save_notify_settings(self):
        try:
            body = self._read_json()
            item = STORE.update_notify_settings(body)
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        except Exception as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        return self._send(*json_bytes({"ok": True, "item": item}))

    def _test_notify(self):
        try:
            body = self._read_json()
            channel = (body.get("channel") or "").strip()
            if not channel:
                raise ValueError("缺少 channel")
            result = notify_mod.test_channel(STORE, channel)
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        except Exception as exc:
            return self._send(*json_bytes({"error": str(exc)}, 500))
        return self._send(*json_bytes(result))

    def _intel_action(self, path):
        rest = path[len("/api/intel/"):]
        parts = [p for p in rest.split("/") if p]
        if not parts or not parts[0].isdigit():
            return self._send(*json_bytes({"error": "not found"}, 404))
        intel_id = int(parts[0])
        action = parts[1] if len(parts) > 1 else ""
        if action == "dismiss":
            if not STORE.dismiss_intel(intel_id):
                return self._send(*json_bytes({"error": "情报不存在"}, 404))
            return self._send(*json_bytes({"ok": True}))
        return self._send(*json_bytes({"error": "not found"}, 404))

    def _scan_task_action(self, path):
        rest = path[len("/api/scan-tasks/"):]
        parts = [p for p in rest.split("/") if p]
        if not parts or not parts[0].isdigit():
            return self._send(*json_bytes({"error": "not found"}, 404))
        task_id = int(parts[0])
        action = parts[1] if len(parts) > 1 else ""
        task = STORE.get_scan_task(task_id)
        if task is None:
            return self._send(*json_bytes({"error": "扫描任务不存在"}, 404))
        if action == "reject":
            STORE.set_scan_task(task_id, "rejected")
            return self._send(*json_bytes({"ok": True, "task": STORE.get_scan_task(task_id)}))
        if action == "authorize":
            try:
                result = _execute_authorized_scan(STORE, task_id)
            except ValueError as exc:
                return self._send(*json_bytes({"error": str(exc)}, 400))
            except Exception as exc:
                return self._send(*json_bytes({"error": str(exc)}, 500))
            return self._send(*json_bytes(result))
        return self._send(*json_bytes({"error": "not found"}, 404))

    def _vuln_scan(self):
        try:
            data = STORE.rescan_vulns()
        except Exception as exc:
            return self._send(*json_bytes({"error": str(exc)}, 500))
        data["ok"] = True
        return self._send(*json_bytes(data))

    def _vuln_fix(self, ignore=False):
        try:
            body = self._read_json()
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        hit_ids = body.get("hit_ids") or []
        rule_ids = body.get("rule_ids") or []
        if not hit_ids and not rule_ids:
            return self._send(*json_bytes({"error": "请选择要处理的漏洞"}, 400))
        hits = STORE.get_vuln_hits(hit_ids=hit_ids, rule_ids=rule_ids, status_open=True)
        if not hits:
            return self._send(*json_bytes({"error": "没有待处理的漏洞实例"}, 400))
        ids = [h["id"] for h in hits]
        if ignore:
            STORE.update_vuln_hits(ids, "ignored", resolve=True)
            return self._send(*json_bytes({"ok": True, "ignored": len(ids)}))
        job_id = STORE.create_vuln_job(
            list({h["rule_id"] for h in hits}), ids
        )
        STORE.update_vuln_hits(ids, "fixing")
        try:
            result = patch_vuln_hits(STORE, hits)
        except Exception as exc:
            STORE.update_vuln_hits(ids, "failed", error=str(exc))
            STORE.finish_vuln_job(job_id, "failed", log=str(exc))
            return self._send(*json_bytes({"error": str(exc), "job_id": job_id}, 500))
        patched = result.get("patched") or []
        failed = result.get("failed") or []
        skipped = [s.get("id") for s in (result.get("skipped") or []) if s.get("id")]
        if failed:
            STORE.update_vuln_hits(failed, "failed", error="一键修复失败")
        if skipped:
            STORE.update_vuln_hits(skipped, "unfixed", error="未覆盖或类型不支持一键修复")
        status = "ok"
        if failed and not patched:
            status = "failed"
        elif failed or skipped:
            status = "partial"
        STORE.finish_vuln_job(
            job_id, status,
            host_count=result.get("host_count") or 0,
            patched=len(patched),
            skipped=len(skipped) + len(failed),
            log=result.get("log") or "",
            snapshot=result.get("snapshot"),
        )
        result["ok"] = True
        result["job_id"] = job_id
        result["status"] = status
        result["can_rollback"] = bool(((result.get("snapshot") or {}).get("hosts")))
        return self._send(*json_bytes(result))

    def _vuln_rollback(self):
        try:
            body = self._read_json()
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        job_id = body.get("job_id")
        if not job_id:
            return self._send(*json_bytes({"error": "缺少 job_id"}, 400))
        try:
            job = STORE.get_vuln_job(int(job_id))
        except Exception:
            return self._send(*json_bytes({"error": "任务不存在"}, 404))
        if job is None:
            return self._send(*json_bytes({"error": "任务不存在"}, 404))
        if not job.get("can_rollback"):
            return self._send(*json_bytes({
                "error": "该任务不能回滚。需要修复时已记下软件包版本，且尚未回滚过。"
            }, 400))
        rule_ids = [x for x in (job.get("rule_ids") or "").split(",") if x]
        hit_ids = [x for x in (job.get("hit_ids") or "").split(",") if x]
        rollback_id = STORE.create_vuln_job(
            rule_ids, hit_ids, kind="rollback", parent_id=job["id"]
        )
        try:
            result = rollback_vuln_snapshot(STORE, job.get("snapshot") or {})
        except Exception as exc:
            STORE.finish_vuln_job(rollback_id, "failed", log=str(exc))
            return self._send(*json_bytes({"error": str(exc), "job_id": rollback_id}, 500))
        STORE.finish_vuln_job(
            rollback_id, result.get("status") or "failed",
            host_count=result.get("host_count") or 0,
            patched=result.get("rolled") or 0,
            skipped=result.get("failed") or 0,
            log=result.get("log") or "",
        )
        if result.get("status") in ("ok", "partial"):
            STORE.mark_job_rolled_back(job["id"], rollback_id)
        result["ok"] = True
        result["job_id"] = rollback_id
        result["parent_id"] = job["id"]
        return self._send(*json_bytes(result))

    def _bearer_token(self):
        auth = self.headers.get("Authorization") or ""
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return (self.headers.get("X-Connector-Token") or "").strip()

    def _cmdb_create(self, fn):
        try:
            body = self._read_json()
            item = fn(body)
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        except Exception as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        return self._send(*json_bytes(item), extra_headers=None)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            raise ValueError("JSON 无效")
        if not isinstance(data, dict):
            raise ValueError("JSON 必须是对象")
        return data

    def _create_connector(self):
        try:
            body = self._read_json()
            kind = (body.get("kind") or "").strip()
            config = body.get("config") or {}
            secret = body.get("secret") or {}
            if not isinstance(config, dict) or not isinstance(secret, dict):
                raise ValueError("config / secret 必须是对象")
            if kind == "ansible_ssh":
                validate_hosts(config.get("hosts") or "")
                if not (config.get("ssh_user") or "").strip():
                    raise ValueError("缺少 SSH 用户")
                if not (
                    (secret.get("ssh_key") or "").strip()
                    or (secret.get("ssh_password") or "").strip()
                    or (config.get("ssh_key_path") or "").strip()
                ):
                    raise ValueError("请提供 SSH 私钥、私钥路径或密码")
            item = STORE.create_connector(kind, body.get("name") or "", config, secret)
        except ValueError as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        except Exception as exc:
            return self._send(*json_bytes({"error": str(exc)}, 400))
        return self._send(*json_bytes({"ok": True, "item": item}, 201))

    def _connector_action(self, path):
        rest = path[len("/api/connectors/"):]
        parts = [p for p in rest.split("/") if p]
        if not parts or not parts[0].isdigit():
            return self._send(*json_bytes({"error": "not found"}, 404))
        connector_id = int(parts[0])
        action = parts[1] if len(parts) > 1 else "update"
        if action == "test":
            try:
                result = test_connector(STORE, connector_id)
            except ValueError as exc:
                return self._send(*json_bytes({"error": str(exc)}, 400))
            except Exception as exc:
                return self._send(*json_bytes({"error": str(exc)}, 500))
            return self._send(*json_bytes(result))
        if action == "run":
            try:
                result = run_connector(STORE, connector_id)
            except ValueError as exc:
                return self._send(*json_bytes({"error": str(exc)}, 400))
            except Exception as exc:
                return self._send(*json_bytes({"error": str(exc)}, 500))
            return self._send(*json_bytes(result))
        if action == "update":
            try:
                body = self._read_json()
                item = STORE.update_connector(
                    connector_id,
                    name=body.get("name"),
                    config=body.get("config"),
                    secret=body.get("secret"),
                    enabled=body.get("enabled"),
                )
            except ValueError as exc:
                return self._send(*json_bytes({"error": str(exc)}, 400))
            if item is None:
                return self._send(*json_bytes({"error": "连接器不存在"}, 404))
            return self._send(*json_bytes({"ok": True, "item": item}))
        return self._send(*json_bytes({"error": "not found"}, 404))

    def _read_ingest(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        ctype = self.headers.get("Content-Type") or ""
        if ctype.startswith("multipart/form-data"):
            environ = {
                "REQUEST_METHOD": "POST",
                "CONTENT_TYPE": ctype,
                "CONTENT_LENGTH": str(length),
            }
            form = cgi.FieldStorage(fp=BytesIO(raw), headers=self.headers, environ=environ)
            item = form["file"] if "file" in form else None
            if item is None:
                for key in form.keys():
                    cand = form[key]
                    if getattr(cand, "filename", None) or getattr(cand, "file", None):
                        item = cand
                        break
            if item is None:
                raise ValueError("multipart 中没有文件字段")
            data = item.file.read() if item.file else b""
            filename = getattr(item, "filename", "") or "upload"
            return parse_ingest_payload(data, filename, ""), "upload:" + os.path.basename(filename)
        source = self.headers.get("X-Asset-Source") or "collector"
        return parse_ingest_payload(raw, "", ctype), source

    def _try_static(self, path):
        rel = posixpath.normpath(path).lstrip("/")
        if not rel or ".." in rel.split("/"):
            return self._send(*json_bytes({"error": "not found"}, 404))
        return self._static(rel)

    def _static(self, rel, content_type=None):
        full = os.path.normpath(os.path.join(STATIC_DIR, rel))
        if not full.startswith(os.path.normpath(STATIC_DIR) + os.sep) and full != os.path.normpath(STATIC_DIR):
            return self._send(*json_bytes({"error": "forbidden"}, 403))
        if not os.path.isfile(full):
            return self._send(*json_bytes({"error": "not found"}, 404))
        if content_type is None:
            content_type = _guess_type(full)
        with open(full, "rb") as handle:
            body = handle.read()
        cache = "no-store"
        self._send(200, content_type, body, {"Cache-Control": cache})


def _run_intel_refresh(store):
    summary = intel_mod.refresh_intel(store)
    store.set_intel_refresh_meta(summary.get("refreshed_at"), summary.get("errors"))
    for item in summary.get("items") or []:
        task = item.get("scan_task")
        if task is None and item.get("id"):
            task, _created = store.ensure_scan_task_for_intel(item["id"])
            item["scan_task"] = task
        notify_mod.notify_new_intel(store, item, item.get("impact") or {}, task or {})
    listing = store.list_intel()
    summary["inbox"] = store.notification_summary()
    summary["items"] = listing.get("items") or []
    return summary


def _execute_authorized_scan(store, task_id):
    task = store.get_scan_task(task_id)
    if task is None:
        raise ValueError("扫描任务不存在")
    if task.get("status") not in ("pending_auth", "authorized"):
        raise ValueError("任务已处理，当前状态：{}".format(task.get("status")))
    store.set_scan_task(task_id, "running", authorize=True)
    logs = []
    collected = 0
    try:
        for conn in store.list_connectors():
            if not conn.get("enabled"):
                continue
            try:
                result = run_connector(store, conn["id"])
                collected += int(result.get("hosts") or result.get("host_count") or 0)
                logs.append("连接器 {} 采集完成".format(conn.get("name") or conn["id"]))
            except Exception as exc:
                logs.append("连接器 {}：{}".format(conn.get("name") or conn["id"], exc))
        overview = store.rescan_vulns()
        intel_item = None
        if task.get("intel_id"):
            intel_item = store.refresh_intel_impact(task["intel_id"])
        impact = (intel_item or {}).get("impact") or ((task.get("scope") or {}).get("impact")) or {}
        result = {
            "impact": impact,
            "vuln_hits": impact.get("vuln_hits") or 0,
            "collected_hosts": collected,
            "vuln_overview": overview,
            "log": "\n".join(logs) or "已按当前资产快照复扫。没有可用连接器时不会重新采集主机。",
        }
        done = store.set_scan_task(task_id, "done", result=result)
        if intel_item:
            notify_mod.notify_scan_done(store, done, intel_item, result)
        return {"ok": True, "task": store.get_scan_task(task_id)}
    except Exception:
        store.set_scan_task(task_id, "failed", result={"log": "\n".join(logs)})
        raise


def start_intel_worker(store):
    def loop():
        # 启动后稍等控制台起来，立刻拉一波，之后按配置轮询
        time.sleep(3)
        while True:
            minutes = 15
            try:
                settings = store.get_notify_settings()
                minutes = int(settings.get("poll_minutes") or 15)
                _run_intel_refresh(store)
            except Exception as exc:
                sys.stderr.write("intel worker: {}\n".format(exc))
            time.sleep(max(300, minutes * 60))

    thread = threading.Thread(target=loop, name="intel-worker")
    thread.daemon = True
    thread.start()
    return thread


def _q(qs, key, default=""):
    vals = qs.get(key) or [default]
    return vals[0]


def _guess_type(path):
    ext = os.path.splitext(path)[1].lower()
    return {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".ico": "image/x-icon",
        ".json": "application/json; charset=utf-8",
    }.get(ext, "application/octet-stream")


def main():
    parser = argparse.ArgumentParser(description="云原生安全平台（CNAPP）控制台")
    parser.add_argument("--host", default="0.0.0.0", help="监听地址 (默认 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8088, help="端口 (默认 8088)")
    parser.add_argument("--db", default=DEFAULT_DB, help="SQLite 路径")
    args = parser.parse_args()

    global STORE
    STORE = AssetStore(args.db)
    start_intel_worker(STORE)
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    banner = "CNAPP 控制台 http://{}:{}  (库: {})".format(
        "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host,
        args.port,
        args.db,
    )
    print(banner, flush=True)
    print("高危漏洞情报后台轮询已启动（Exploit-DB / Reddit / 安全媒体 / CISA KEV，仅元数据）", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
    return 0


if __name__ == "__main__":
    sys.exit(main())
