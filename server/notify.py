# -*- coding: utf-8 -*-
"""管理员告警：站内信必达；短信 / 钉钉 / 企微 / 飞书 / 邮件按配置投递。"""

from __future__ import print_function

import hashlib
import hmac
import json
import smtplib
import ssl
import time
from base64 import b64encode
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr

try:
    from urllib.parse import quote_plus, urlencode
    from urllib.request import Request, urlopen
except ImportError:
    from urllib import quote_plus, urlencode  # type: ignore
    from urllib2 import Request, urlopen  # type: ignore

UA = "CNAPP-Notify/1.0"
SSL_CTX = ssl.create_default_context()


def _http_post_json(url, payload, timeout=10, headers=None):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    hdrs = {"User-Agent": UA, "Content-Type": "application/json; charset=utf-8"}
    if headers:
        hdrs.update(headers)
    req = Request(url, data=body, headers=hdrs)
    resp = urlopen(req, timeout=timeout, context=SSL_CTX)
    try:
        raw = resp.read()
        return raw.decode("utf-8", errors="replace")
    finally:
        resp.close()


def _on(channel):
    return bool(channel) and bool(channel.get("enabled"))


def compose_intel_message(item, impact, task):
    item = item or {}
    impact = impact or {}
    task = task or {}
    cve = item.get("cve") or "（暂无 CVE）"
    title = item.get("title") or "高危漏洞情报"
    heat = item.get("heat") or 0
    hosts = impact.get("hosts") or 0
    public = impact.get("public_hosts") or 0
    comps = "、".join((item.get("components") or [])[:6]) or "通用组件"
    sources = "、".join(
        sorted({s.get("name") for s in (item.get("sources") or []) if s.get("name")})
    ) or "多源"
    lines = [
        "【CNAPP 高危漏洞情报】需要授权扫描",
        "标题：{}".format(title),
        "CVE：{}  热度：{}".format(cve, heat),
        "来源：{}".format(sources),
        "预估影响面：{} 台主机（公网 {}）· 组件 {}".format(hosts, public, comps),
        "扫描任务 #{} 待授权。登录控制台确认后才会采集/复扫。".format(task.get("id") or "-"),
    ]
    text = "\n".join(lines)
    return {
        "title": "高危情报待授权 · {}".format(cve if item.get("cve") else title[:40]),
        "body": text,
        "kind": "intel",
    }


def compose_scan_message(task, item, result):
    item = item or {}
    result = result or {}
    impact = result.get("impact") or {}
    title = (item.get("title") or task.get("title") or "扫描任务")
    lines = [
        "【CNAPP 扫描完成】",
        "情报：{}".format(title),
        "CVE：{}".format(item.get("cve") or "—"),
        "影响主机：{}（公网 {}）".format(impact.get("hosts") or 0, impact.get("public_hosts") or 0),
        "新检出漏洞实例：{}".format(result.get("vuln_hits") or 0),
        "请到漏洞治理查看影响面。",
    ]
    return {
        "title": "扫描完成 · {}".format(item.get("cve") or title[:40]),
        "body": "\n".join(lines),
        "kind": "scan",
    }


def send_dingtalk(cfg, title, text):
    webhook = (cfg.get("webhook") or "").strip()
    if not webhook:
        raise ValueError("未配置钉钉 webhook")
    secret = (cfg.get("secret") or "").strip()
    url = webhook
    if secret:
        ts = str(int(time.time() * 1000))
        string_to_sign = "{}\n{}".format(ts, secret)
        sign = quote_plus(b64encode(hmac.new(
            secret.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256
        ).digest()))
        sep = "&" if "?" in url else "?"
        url = "{}{}timestamp={}&sign={}".format(url, sep, ts, sign)
    payload = {
        "msgtype": "markdown",
        "markdown": {"title": title, "text": "### {}\n\n{}".format(title, text.replace("\n", "\n\n"))},
    }
    raw = _http_post_json(url, payload)
    try:
        data = json.loads(raw or "{}")
    except Exception:
        data = {}
    if data.get("errcode") not in (None, 0):
        raise ValueError(data.get("errmsg") or raw or "钉钉返回失败")
    return raw


def send_wecom(cfg, title, text):
    webhook = (cfg.get("webhook") or "").strip()
    if not webhook:
        raise ValueError("未配置企微 webhook")
    payload = {"msgtype": "text", "text": {"content": "{}\n{}".format(title, text)}}
    raw = _http_post_json(webhook, payload)
    data = json.loads(raw or "{}")
    if data.get("errcode") not in (None, 0):
        raise ValueError(data.get("errmsg") or raw or "企微返回失败")
    return raw


def send_feishu(cfg, title, text):
    webhook = (cfg.get("webhook") or "").strip()
    if not webhook:
        raise ValueError("未配置飞书 webhook")
    payload = {"msg_type": "text", "content": {"text": "{}\n{}".format(title, text)}}
    raw = _http_post_json(webhook, payload)
    data = json.loads(raw or "{}")
    if data.get("code") not in (None, 0) and data.get("StatusCode") not in (None, 0):
        raise ValueError(data.get("msg") or raw or "飞书返回失败")
    return raw


def send_email(cfg, title, text):
    host = (cfg.get("smtp_host") or "").strip()
    to_raw = (cfg.get("to") or "").strip()
    if not host or not to_raw:
        raise ValueError("未配置 SMTP 或收件人")
    port = int(cfg.get("smtp_port") or 465)
    user = (cfg.get("user") or "").strip()
    password = cfg.get("password") or ""
    sender = (cfg.get("from") or user or "cnapp@localhost").strip()
    recipients = [x.strip() for x in to_raw.replace(";", ",").split(",") if x.strip()]
    msg = MIMEText(text, "plain", "utf-8")
    msg["Subject"] = Header(title, "utf-8")
    msg["From"] = formataddr(("CNAPP", sender))
    msg["To"] = ", ".join(recipients)
    if port == 465:
        smtp = smtplib.SMTP_SSL(host, port, timeout=15, context=SSL_CTX)
    else:
        smtp = smtplib.SMTP(host, port, timeout=15)
        smtp.starttls(context=SSL_CTX)
    try:
        if user:
            smtp.login(user, password)
        smtp.sendmail(sender, recipients, msg.as_string())
    finally:
        try:
            smtp.quit()
        except Exception:
            pass
    return "ok"


def send_sms(cfg, title, text):
    url = (cfg.get("url") or "").strip()
    if not url:
        raise ValueError("未配置短信网关 URL")
    phones = (cfg.get("phones") or "").strip()
    payload = {
        "phones": phones,
        "title": title,
        "text": text,
        "content": "{}\n{}".format(title, text),
    }
    method = (cfg.get("method") or "POST").upper()
    if method == "GET":
        full = url + ("&" if "?" in url else "?") + urlencode({
            "phones": phones,
            "text": payload["content"],
        })
        req = Request(full, headers={"User-Agent": UA})
        resp = urlopen(req, timeout=12, context=SSL_CTX)
        try:
            return resp.read().decode("utf-8", errors="replace")
        finally:
            resp.close()
    return _http_post_json(url, payload)


CHANNEL_SENDERS = {
    "dingtalk": send_dingtalk,
    "wecom": send_wecom,
    "feishu": send_feishu,
    "email": send_email,
    "sms": send_sms,
}


def dispatch(store, kind, title, body, intel_id=0, scan_task_id=0, channels=None):
    """写入站内信，再按配置外发。channels=None 表示除 inbox 外全部已启用通道。"""
    settings = store.get_notify_settings()
    nid = store.create_notification(
        kind=kind, title=title, body=body,
        intel_id=intel_id, scan_task_id=scan_task_id,
    )
    deliveries = [{"channel": "inbox", "status": "ok", "error": ""}]
    store.add_delivery(nid, "inbox", "ok", "")
    wanted = channels
    if wanted is None:
        wanted = [name for name in CHANNEL_SENDERS if _on(settings.get(name))]
    for name in wanted:
        if name == "inbox":
            continue
        sender = CHANNEL_SENDERS.get(name)
        cfg = settings.get(name) or {}
        if sender is None:
            continue
        if not _on(cfg) and channels is None:
            continue
        try:
            sender(cfg, title, body)
            store.add_delivery(nid, name, "ok", "")
            deliveries.append({"channel": name, "status": "ok", "error": ""})
        except Exception as exc:
            err = str(exc)
            store.add_delivery(nid, name, "failed", err)
            deliveries.append({"channel": name, "status": "failed", "error": err})
    return {"notification_id": nid, "deliveries": deliveries}


def notify_new_intel(store, item, impact, task):
    msg = compose_intel_message(item, impact, task)
    return dispatch(
        store, msg["kind"], msg["title"], msg["body"],
        intel_id=item.get("id") or 0,
        scan_task_id=(task or {}).get("id") or 0,
    )


def notify_scan_done(store, task, item, result):
    msg = compose_scan_message(task, item, result)
    return dispatch(
        store, msg["kind"], msg["title"], msg["body"],
        intel_id=(item or {}).get("id") or 0,
        scan_task_id=(task or {}).get("id") or 0,
    )


def test_channel(store, channel):
    settings = store.get_notify_settings()
    if channel == "inbox":
        nid = store.create_notification(
            kind="test", title="站内信测试",
            body="通道正常。高危情报会同时出现在跑马灯与本收件箱。",
        )
        store.add_delivery(nid, "inbox", "ok", "")
        return {"ok": True, "channel": "inbox", "notification_id": nid}
    sender = CHANNEL_SENDERS.get(channel)
    if sender is None:
        raise ValueError("未知通道")
    cfg = settings.get(channel) or {}
    if not (cfg.get("webhook") or cfg.get("url") or cfg.get("smtp_host") or cfg.get("enabled")):
        raise ValueError("请先保存该通道配置")
    sender(cfg, "CNAPP 通道测试", "这是一条测试告警。配置正确后，高危漏洞情报会走此通道。")
    return {"ok": True, "channel": channel}
