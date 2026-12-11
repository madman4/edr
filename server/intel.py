# -*- coding: utf-8 -*-
"""高危漏洞情报：只采公告元数据与热度，不下载、不存储利用代码或 PoC。

来源：Exploit-DB 标题/CVE、Reddit、安全媒体 RSS、可选 X/Twitter、CISA KEV（官方在野利用确认）。
范围：只关注 services.yaml 里的企业常用组件，其余漏洞事件直接丢弃。
"""

from __future__ import print_function

import json
import os
import re
import ssl
import xml.etree.ElementTree as ET
from datetime import datetime
from html import unescape

try:
    from urllib.parse import urlencode, urlparse
    from urllib.request import Request, urlopen
except ImportError:
    from urllib import urlencode  # type: ignore
    from urlparse import urlparse  # type: ignore
    from urllib2 import Request, urlopen  # type: ignore

import vulns

UA = (
    "CNAPP-VulnIntel/1.0 (advisory-metadata-only; +https://localhost) "
    "vulnerability-governance"
)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SERVICES_YAML_CANDIDATES = (
    os.path.join(ROOT, "client", "rules", "services.yaml"),
    os.path.join(ROOT, "client", "go", "services.yaml"),
    os.path.join(ROOT, "services.yaml"),
    os.path.join(HERE, "services.yaml"),
)

# 新闻标题里的常见写法 → services.yaml 组件名
NEWS_ALIASES = {
    "sshd": ("openssh", "open ssh", "openssh-server"),
    "httpd": ("apache httpd", "apache http server", "apache2"),
    "mysqld": ("mysql", "mariadb", "mysql server"),
    "redis-server": ("redis",),
    "postgres": ("postgresql", "postgres"),
    "SQL Server": ("sql server", "mssql", "microsoft sql server"),
    "node": ("nodejs", "node.js"),
    "java": ("openjdk", "oracle java", "java se"),
    "python": ("cpython", "python"),
    "php": ("php-fpm", " php "),
    "go": ("golang", "go toolchain"),
    "git": ("git scm", "git for windows"),
    "spring-boot": ("spring boot", "spring framework", "springframework", "spring4shell"),
    "kubelet": ("kubelet", "kubernetes"),
    "kube-apiserver": ("kube-apiserver", "kubernetes api"),
    "kube-proxy": ("kube-proxy",),
    "docker": ("docker engine", "dockerd", "moby"),
    "containerd": ("containerd",),
    "named": ("bind9", "isc bind"),
    "elasticsearch": ("elasticsearch", "elastic search"),
    "rabbitmq": ("rabbitmq",),
    "kafka": ("apache kafka",),
    "zookeeper": ("zookeeper", "apache zookeeper"),
    "oracle": ("oracle database",),
    "db2": ("ibm db2",),
    "solr": ("apache solr",),
    "tomcat": ("apache tomcat", "tomcat"),
    "weblogic": ("weblogic", "oracle weblogic"),
    "IIS": ("internet information services", " iis "),
    "dotnet": (".net core", "dotnet"),
    "dotnet-framework": (".net framework",),
    "nss": ("mozilla nss",),
    "vault": ("hashicorp vault",),
    "sentinel": ("alibaba sentinel", "sentinel-dashboard"),
    "spark": ("apache spark",),
    "vector": ("vectordotdev", "timber vector"),
    "canal": ("alibaba canal",),
}

# 太短或歧义大的名字，禁止裸子串匹配，只走别名
AMBIGUOUS = {
    "go", "git", "node", "java", "php", "nss", "iis", "db2", "sql server",
    "spark", "vault", "vector", "sentinel", "canal", "oscar", "resin",
    "perl", "ruby", "caddy", "master", "agent_service",
}

_CATALOG = None
_CATALOG_MTIME = None
_CATALOG_PATH = ""

HOT_WORDS = (
    "rce", "remote code", "0-day", "0day", "zero-day", "zero day",
    "critical", "actively exploited", "in the wild", "in-the-wild",
    "weaponized", "authentication bypass", "unauth",
    "远程代码", "远程执行", "零日", "0day", "在野", "高危", "紧急",
    "未授权", "任意代码", "命令注入",
    "supply chain", "malicious package", "供应链", "投毒",
)
VULN_WORDS = (
    "cve-", "vulnerab", "exploit", "advisory", "rce", "0-day", "zero-day",
    "漏洞", "利用", "通告", "高危", "在野", "应急",
)
SUPPLY_WORDS = (
    "supply chain", "supply-chain", "供应链", "malicious package",
    "typosquat", "dependency confusion", "compromised package",
    "poisoned package", "backdoored package", "software supply",
    "投毒", "依赖投毒", "恶意包", "后门依赖", "供应链攻击",
    "npm package", "pypi package", "maven package",
)
CAMPAIGN_WORDS = (
    "ransomware", "botnet", "backdoor campaign", "in-the-wild",
    "actively exploited", "勒索", "蠕虫", "在野利用", "大规模入侵",
)
ECOSYSTEM_WORDS = (
    "npm", "pypi", "maven", "nuget", "crates.io", "docker hub",
    "github actions", "gitlab ci", "jenkins plugin",
)

MEDIA_FEEDS = (
    ("media:thehackernews", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("media:bleeping", "BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("media:securityweek", "SecurityWeek", "https://www.securityweek.com/feed/"),
    ("media:freebuf", "FreeBuf", "https://www.freebuf.com/feed"),
    ("media:4hou", "嘶吼", "https://www.4hou.com/feed"),
)

REDDIT_FEEDS = (
    ("reddit:netsec", "Reddit r/netsec", (
        "https://www.reddit.com/r/netsec/hot.json?limit=20",
        "https://old.reddit.com/r/netsec/hot.json?limit=20",
    )),
    ("reddit:cyber", "Reddit r/cybersecurity", (
        "https://www.reddit.com/r/cybersecurity/hot.json?limit=15",
        "https://old.reddit.com/r/cybersecurity/hot.json?limit=15",
    )),
)

X_NITTER = (
    ("https://nitter.net/CVEnew/rss", "X @CVEnew"),
    ("https://nitter.poast.org/CVEnew/rss", "X @CVEnew"),
    ("https://nitter.net/campuscodi/rss", "X @campuscodi"),
)

SSL_CTX = ssl.create_default_context()


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _clean(text):
    text = unescape(TAG_RE.sub(" ", text or ""))
    return WS_RE.sub(" ", text).strip()


def _cves(text):
    seen = []
    for match in CVE_RE.findall(text or ""):
        cve = match.upper()
        if cve not in seen:
            seen.append(cve)
    return seen


def _blob(*parts):
    return " ".join(_clean(p) for p in parts if p).lower()


def _is_vuln_news(text):
    low = (text or "").lower()
    if CVE_RE.search(low):
        return True
    if any(w in low for w in VULN_WORDS):
        return True
    if any(w in low for w in SUPPLY_WORDS):
        return True
    if any(w in low for w in CAMPAIGN_WORDS):
        return True
    return False


def classify_event(title, summary, components):
    blob = _blob(title, summary)
    if any(w in blob for w in SUPPLY_WORDS):
        return "supply_chain"
    if any(w in blob for w in CAMPAIGN_WORDS) and not CVE_RE.search(blob):
        return "campaign"
    if components or CVE_RE.search(blob) or any(w in blob for w in VULN_WORDS):
        return "vuln"
    return "advisory"


def _in_event_scope(title, summary, components):
    """漏洞须命中 services.yaml；供应链/安全事件可在生态关键词下入库。"""
    if components:
        return True
    blob = _blob(title, summary)
    if any(w in blob for w in SUPPLY_WORDS) and (
        any(w in blob for w in ECOSYSTEM_WORDS) or match_catalog(title)
    ):
        return True
    return False


def _hot_hits(text):
    low = (text or "").lower()
    return sum(1 for w in HOT_WORDS if w in low)


def _services_yaml_path():
    for path in SERVICES_YAML_CANDIDATES:
        if os.path.isfile(path):
            return path
    return ""


def _parse_services_lite(text):
    services = []
    current = None
    for line in text.splitlines():
        match = re.match(r"^\s+-\s+name:\s+(.+?)\s*$", line)
        if match:
            if current:
                services.append(current)
            current = {
                "name": match.group(1).strip().strip("'\""),
                "package_names": [],
                "binary_names": [],
            }
            continue
        if current is None:
            continue
        for key in ("package_names", "binary_names"):
            listed = re.match(r"^\s+" + key + r":\s*\[(.*)\]\s*$", line)
            if listed:
                current[key] = [
                    x.strip().strip("'\"")
                    for x in listed.group(1).split(",")
                    if x.strip().strip("'\"")
                ]
    if current:
        services.append(current)
    return {"categories": {"_": {"services": services}}}


def _load_services_doc(path):
    raw = open(path, "r", encoding="utf-8").read()
    try:
        import yaml
        data = yaml.safe_load(raw)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return _parse_services_lite(raw)


def _iter_yaml_services(doc):
    cats = (doc or {}).get("categories") or {}
    for cat in cats.values():
        if not isinstance(cat, dict):
            continue
        for svc in cat.get("services") or []:
            if isinstance(svc, dict) and (svc.get("name") or "").strip():
                yield svc


def _needles_for(name, extra):
    keys = []
    low = (name or "").strip().lower()
    if low and low not in AMBIGUOUS:
        keys.append(low)
    for item in extra or ():
        text = (item or "").strip().lower()
        if not text or text in keys or text in AMBIGUOUS or len(text) < 4:
            continue
        keys.append(text)
    for item in NEWS_ALIASES.get(name) or NEWS_ALIASES.get(low) or ():
        text = (item or "").strip().lower()
        if text and text not in keys:
            keys.append(text)
    return tuple(keys)


def _build_catalog(doc):
    items = []
    seen = set()
    for svc in _iter_yaml_services(doc):
        name = (svc.get("name") or "").strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        extra = list(svc.get("package_names") or []) + list(svc.get("binary_names") or [])
        needles = _needles_for(name, extra)
        if not needles:
            continue
        items.append({"name": name, "needles": needles})
    return items


def load_service_catalog(force=False):
    global _CATALOG, _CATALOG_MTIME, _CATALOG_PATH
    path = _services_yaml_path()
    mtime = os.path.getmtime(path) if path and os.path.isfile(path) else 0
    if not force and _CATALOG is not None and path == _CATALOG_PATH and mtime == _CATALOG_MTIME:
        return _CATALOG
    doc = _load_services_doc(path) if path else {}
    _CATALOG = _build_catalog(doc)
    _CATALOG_MTIME = mtime
    _CATALOG_PATH = path
    return _CATALOG


def catalog_scope():
    items = load_service_catalog()
    return {
        "file": os.path.basename(_CATALOG_PATH) if _CATALOG_PATH else "services.yaml",
        "path": _CATALOG_PATH,
        "services": len(items),
        "names": [x["name"] for x in items],
    }


def _token_hit(text, needle):
    needle = (needle or "").strip().lower()
    if not needle or not text:
        return False
    if " " in needle or len(needle) >= 5:
        return needle in text
    return bool(re.search(r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])", text))


def match_catalog(text):
    """返回 services.yaml 中命中的组件名（规范化小写名）。"""
    blob = _blob(text)
    names = []
    for item in load_service_catalog():
        if any(_token_hit(blob, key) for key in item["needles"]):
            canon = vulns.canonical_name(item["name"]) or item["name"].lower()
            if canon not in names:
                names.append(canon)
    return names


def _components(text):
    return match_catalog(text)


def _http_get(url, timeout=12, accept="*/*", extra_headers=None):
    headers = {
        "User-Agent": UA,
        "Accept": accept,
        "Accept-Language": "en-US,en;q=0.8,zh-CN;q=0.6",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = Request(url, headers=headers)
    resp = urlopen(req, timeout=timeout, context=SSL_CTX)
    try:
        return resp.read()
    finally:
        resp.close()


def _http_json(url, timeout=12, extra_headers=None):
    raw = _http_get(url, timeout=timeout, accept="application/json", extra_headers=extra_headers)
    return json.loads(raw.decode("utf-8", errors="replace"))


def _parse_rss(body):
    items = []
    try:
        root = ET.fromstring(body)
    except Exception:
        return items
    nodes = list(root.findall(".//item")) + list(root.findall(".//{http://www.w3.org/2005/Atom}entry"))
    for node in nodes:
        title = ""
        link = ""
        summary = ""
        published = ""
        for child in list(node):
            tag = child.tag.split("}")[-1].lower()
            if tag == "title":
                title = _clean(child.text or "")
            elif tag in ("link",):
                link = (child.get("href") or _clean(child.text or "") or "").strip()
            elif tag in ("description", "summary", "content"):
                summary = _clean("".join(child.itertext()))
            elif tag in ("pubdate", "updated", "published", "date"):
                published = _clean(child.text or "")
        if title:
            items.append({
                "title": title,
                "url": link,
                "summary": summary[:400],
                "published": published,
            })
    return items


def _signal(source_id, source_label, title, url, summary="", published="", extra=None):
    extra = extra or {}
    text = _blob(title, summary)
    # 组件只对标题 / 厂商 / 产品名，避免摘要里顺带提到 postgres、docker 造成误入
    scope_text = _blob(title, extra.get("product"), extra.get("vendor"))
    return {
        "source_id": source_id,
        "source": source_label,
        "title": _clean(title)[:240],
        "url": (url or "")[:500],
        "summary": _clean(summary)[:400],
        "published": (published or "")[:80],
        "cves": _cves(text),
        "components": _components(scope_text),
        "hot_hits": _hot_hits(text),
        "extra": extra,
    }


def fetch_cisa_kev(errors):
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        data = _http_json(url, timeout=15)
    except Exception as exc:
        errors.append("CISA KEV: {}".format(exc))
        return []
    out = []
    rows = data.get("vulnerabilities") or []
    # 只要最近入库的高危，避免把整个历史 KEV 都当成「正在炒作」
    rows = sorted(rows, key=lambda r: r.get("dateAdded") or "", reverse=True)[:40]
    for row in rows:
        cve = (row.get("cveID") or "").upper()
        if not cve:
            continue
        name = row.get("vulnerabilityName") or cve
        vendor = row.get("vendorProject") or ""
        product = row.get("product") or ""
        title = "{} — {}".format(cve, name)
        summary = " ".join([
            vendor, product,
            row.get("shortDescription") or "",
            "CISA KEV 已知被利用",
        ])
        out.append(_signal(
            "cisa:kev", "CISA KEV", title,
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            summary, row.get("dateAdded") or "",
            {
                "vendor": vendor,
                "product": product,
                "ransomware": row.get("knownRansomwareCampaignUse"),
                "required_action": row.get("requiredAction") or "",
                "cisa_desc": row.get("shortDescription") or "",
            },
        ))
    return out


def fetch_exploitdb(errors):
    """只取标题 / CVE / 链接，不拉 exploit 正文或附件。"""
    urls = (
        "https://www.exploit-db.com/rss.xml",
        "https://www.exploit-db.com/rss",
    )
    items = []
    last_err = None
    for url in urls:
        try:
            body = _http_get(url, timeout=15, accept="application/rss+xml, application/xml, text/xml")
            items = _parse_rss(body)
            if items:
                break
        except Exception as exc:
            last_err = exc
    if not items and last_err:
        errors.append("Exploit-DB RSS: {}".format(last_err))
        try:
            html = _http_get("https://www.exploit-db.com/", timeout=12).decode("utf-8", errors="replace")
            for match in re.finditer(
                r'href="(/exploits/\d+)"[^>]*>([^<]{8,200})</a>', html, re.I
            ):
                title = _clean(match.group(2))
                if not title or title.lower() in ("exploit", "download"):
                    continue
                items.append({
                    "title": title,
                    "url": "https://www.exploit-db.com" + match.group(1),
                    "summary": "Exploit-DB 公开条目（仅标题）",
                    "published": "",
                })
                if len(items) >= 20:
                    break
        except Exception as exc:
            errors.append("Exploit-DB 首页: {}".format(exc))
            return []
    out = []
    for item in items[:25]:
        text = _blob(item.get("title"), item.get("summary"))
        if not _is_vuln_news(text) and not item.get("title"):
            continue
        out.append(_signal(
            "exploitdb", "Exploit-DB",
            item.get("title") or "",
            item.get("url") or "https://www.exploit-db.com/",
            item.get("summary") or "公开利用条目（仅元数据）",
            item.get("published") or "",
        ))
    return out


def fetch_reddit(errors):
    out = []
    for source_id, label, urls in REDDIT_FEEDS:
        data = None
        last_err = None
        for url in urls:
            try:
                data = _http_json(url, timeout=12)
                break
            except Exception as exc:
                last_err = exc
        if data is None:
            errors.append("{}: {}".format(label, last_err))
            continue
        children = ((data.get("data") or {}).get("children")) or []
        for child in children:
            post = child.get("data") or {}
            title = post.get("title") or ""
            selftext = post.get("selftext") or ""
            permalink = post.get("permalink") or ""
            text = _blob(title, selftext)
            if not _is_vuln_news(text):
                continue
            score = int(post.get("score") or 0)
            comments = int(post.get("num_comments") or 0)
            if score < 20 and comments < 8 and not _cves(text) and _hot_hits(text) < 1:
                continue
            out.append(_signal(
                source_id, label, title,
                "https://www.reddit.com" + permalink if permalink else "",
                selftext[:300],
                str(post.get("created_utc") or ""),
                {"score": score, "comments": comments},
            ))
    return out


def fetch_media(errors):
    out = []
    for source_id, label, url in MEDIA_FEEDS:
        try:
            body = _http_get(url, timeout=12, accept="application/rss+xml, application/xml, text/xml, */*")
            items = _parse_rss(body)
        except Exception as exc:
            errors.append("{}: {}".format(label, exc))
            continue
        for item in items[:18]:
            text = _blob(item.get("title"), item.get("summary"))
            if not _is_vuln_news(text):
                continue
            if not _cves(text) and _hot_hits(text) < 1 and not _components(text):
                continue
            out.append(_signal(
                source_id, label,
                item.get("title") or "",
                item.get("url") or "",
                item.get("summary") or "",
                item.get("published") or "",
            ))
    return out


def fetch_x(settings, errors):
    out = []
    token = ((settings.get("x") or {}).get("bearer") or "").strip()
    if token:
        query = '(CVE RCE OR "zero-day" OR "0-day" OR "actively exploited" OR 高危漏洞) -is:retweet lang:en'
        url = "https://api.x.com/2/tweets/search/recent?" + urlencode({
            "query": query,
            "max_results": "20",
            "tweet.fields": "created_at,public_metrics",
        })
        try:
            data = _http_json(url, timeout=12, extra_headers={"Authorization": "Bearer " + token})
            for tw in data.get("data") or []:
                text = tw.get("text") or ""
                if not _is_vuln_news(text):
                    continue
                tid = tw.get("id") or ""
                out.append(_signal(
                    "x:search", "X", text[:180],
                    "https://x.com/i/web/status/" + tid if tid else "",
                    text, tw.get("created_at") or "",
                    tw.get("public_metrics") or {},
                ))
            return out
        except Exception as exc:
            errors.append("X API: {}".format(exc))
    for url, label in X_NITTER:
        try:
            items = _parse_rss(_http_get(url, timeout=8, accept="application/rss+xml, application/xml"))
        except Exception:
            continue
        for item in items[:15]:
            text = _blob(item.get("title"), item.get("summary"))
            if not _is_vuln_news(text):
                continue
            out.append(_signal(
                "x:nitter", label,
                item.get("title") or "",
                item.get("url") or "",
                item.get("summary") or "",
                item.get("published") or "",
            ))
        if out:
            break
    if not out and not token:
        errors.append("X：未配置 Bearer，且公共镜像不可用（不影响其他源）")
    return out


def _fingerprint(cves, title):
    if cves:
        return "cve:" + ",".join(sorted(cves)[:4])
    slug = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "-", (title or "").lower())
    slug = slug.strip("-")[:80]
    return "title:" + (slug or "unknown")


def _recency_bonus(published):
    text = (published or "").strip()
    if not text:
        return 4
    # 只对明显很旧的条目降权；解析失败当「新」
    year = None
    match = re.search(r"(20\d{2})", text)
    if match:
        year = int(match.group(1))
    if year and year <= datetime.now().year - 3:
        return 0
    if year and year <= datetime.now().year - 1:
        return 2
    return 8


def cluster_and_score(signals):
    buckets = {}
    for sig in signals or []:
        fp = _fingerprint(sig.get("cves") or [], sig.get("title") or "")
        bucket = buckets.get(fp)
        if bucket is None:
            bucket = {
                "fingerprint": fp,
                "cves": list(sig.get("cves") or []),
                "title": sig.get("title") or "",
                "summary": sig.get("summary") or "",
                "components": list(sig.get("components") or []),
                "sources": [],
                "source_ids": [],
                "hot_hits": 0,
                "reddit_score": 0,
            }
            buckets[fp] = bucket
        for cve in sig.get("cves") or []:
            if cve not in bucket["cves"]:
                bucket["cves"].append(cve)
        for name in sig.get("components") or []:
            if name not in bucket["components"]:
                bucket["components"].append(name)
        sid = sig.get("source_id") or ""
        if sid and sid not in bucket["source_ids"]:
            bucket["source_ids"].append(sid)
            extra = sig.get("extra") or {}
            rec = {
                "id": sid,
                "name": sig.get("source") or sid,
                "url": sig.get("url") or "",
                "title": sig.get("title") or "",
                "published": sig.get("published") or "",
            }
            for key in ("vendor", "product", "required_action", "cisa_desc", "ransomware"):
                if extra.get(key):
                    rec[key] = extra[key]
                    bucket[key] = extra[key]
            bucket["sources"].append(rec)
        if (sig.get("title") or "") and (
            not bucket["title"] or len(sig.get("title") or "") > len(bucket["title"])
        ) and not sid.startswith("x:"):
            bucket["title"] = sig.get("title") or bucket["title"]
        if sig.get("summary") and len(sig.get("summary") or "") > len(bucket.get("summary") or ""):
            bucket["summary"] = sig.get("summary")
        bucket["hot_hits"] += int(sig.get("hot_hits") or 0)
        extra = sig.get("extra") or {}
        bucket["reddit_score"] += int(extra.get("score") or 0) + int(extra.get("comments") or 0)
        for key in ("vendor", "product", "required_action", "cisa_desc"):
            if extra.get(key) and not bucket.get(key):
                bucket[key] = extra[key]

    scored = []
    for bucket in buckets.values():
        sids = bucket["source_ids"]
        heat = 0
        if any(s == "cisa:kev" for s in sids):
            heat += 42
        if any(s == "exploitdb" for s in sids):
            heat += 28
        media_n = len([s for s in sids if s.startswith("media:")])
        heat += min(36, media_n * 16)
        reddit_n = len([s for s in sids if s.startswith("reddit:")])
        heat += min(24, reddit_n * 12)
        if bucket["reddit_score"] >= 80:
            heat += 8
        if any(s.startswith("x:") for s in sids):
            heat += 12
        if bucket["components"]:
            heat += 22 if len(bucket["components"]) == 1 else 28
        if bucket["hot_hits"]:
            heat += min(18, 8 + bucket["hot_hits"] * 3)
        if len(sids) >= 2:
            heat += 18
        if len(sids) >= 3:
            heat += 12
        published = ""
        if bucket["sources"]:
            published = bucket["sources"][0].get("published") or ""
        heat += _recency_bonus(published)
        kind = classify_event(bucket["title"], bucket["summary"], bucket["components"])
        if not _in_event_scope(bucket["title"], bucket["summary"], bucket["components"]):
            continue
        if kind == "supply_chain":
            heat += 10
        if heat < 40 and len(sids) < 2:
            continue
        severity = "high"
        if any(s == "cisa:kev" for s in sids) or bucket["hot_hits"] >= 2:
            severity = "critical"
        elif heat < 55:
            severity = "medium"
        cve = bucket["cves"][0] if bucket["cves"] else ""
        scored.append({
            "fingerprint": bucket["fingerprint"],
            "cve": cve,
            "cves": bucket["cves"],
            "title": bucket["title"] or cve or "高危安全情报",
            "summary": bucket["summary"] or "多源热度汇聚的安全事件。",
            "severity": severity,
            "heat": min(100, heat),
            "event_kind": kind,
            "components": bucket["components"],
            "sources": bucket["sources"],
            "source_count": len(sids),
            "vendor": bucket.get("vendor") or "",
            "product": bucket.get("product") or "",
            "required_action": bucket.get("required_action") or "",
            "cisa_desc": bucket.get("cisa_desc") or "",
        })
    scored.sort(key=lambda x: (-x["heat"], -x["source_count"], x["title"]))
    return scored


def collect_signals(settings, errors):
    settings = settings or {}
    signals = []
    signals.extend(fetch_cisa_kev(errors))
    signals.extend(fetch_exploitdb(errors))
    signals.extend(fetch_reddit(errors))
    signals.extend(fetch_media(errors))
    signals.extend(fetch_x(settings, errors))
    return signals


def select_hot(scored, threshold=58, limit=8):
    # 优先「大家都在炒」的多源事件；没有交叉时才用单源高热度兜底
    multi = [x for x in scored if x.get("source_count", 0) >= 2]
    if multi:
        hot = [x for x in multi if x.get("heat", 0) >= threshold] or multi[:3]
    else:
        hot = [x for x in scored if x.get("heat", 0) >= threshold]
    return hot[: max(1, min(int(limit or 5), 8))]


def guess_rule_ids(cves, components):
    ids = []
    cve_set = {c.upper() for c in (cves or [])}
    comps = {vulns.canonical_name(n) for n in (components or [])}
    for rule in vulns.RULES:
        rid = rule.get("id") or ""
        rcve = (rule.get("cve") or "").upper()
        hit = rcve and rcve in cve_set
        if not hit and comps:
            names = [vulns.canonical_name(n) for n in (rule.get("names") or ())]
            hit = any(n in comps for n in names)
        if hit and rid and rid not in ids:
            ids.append(rid)
    return ids


def prune_out_of_scope(store):
    """把已入库但不在 services.yaml 范围内的情报和待授权任务清掉。"""
    listing = store.list_intel(limit=50)
    pruned = 0
    for item in listing.get("items") or []:
        title = item.get("title") or ""
        kind = item.get("event_kind") or classify_event(title, item.get("summary") or "", item.get("components") or [])
        if _in_event_scope(title, item.get("summary") or "", item.get("components") or []):
            continue
        if kind in ("supply_chain", "campaign") and match_catalog(title):
            continue
        store.dismiss_intel(item["id"])
        task = item.get("scan_task") or {}
        if task.get("id") and task.get("status") in ("pending_auth", "authorized"):
            store.set_scan_task(task["id"], "rejected")
        pruned += 1
    return pruned


_PRINCIPLE_HINTS = (
    (re.compile(r"log4j|jndi|jndilookup", re.I), "远程代码执行（JNDI / 日志）"),
    (re.compile(r"deserialization|反序列化|xstream|commons-collections|shiro", re.I), "反序列化导致远程代码执行"),
    (re.compile(r"command injection|os command|命令注入", re.I), "命令注入"),
    (re.compile(r"sql injection|sqli|sql 注入", re.I), "SQL 注入"),
    (re.compile(r"auth(entication)? bypass|认证绕过|未授权", re.I), "认证绕过"),
    (re.compile(r"ssrf", re.I), "服务端请求伪造（SSRF）"),
    (re.compile(r"path traversal|目录穿越|任意文件", re.I), "路径穿越 / 任意文件访问"),
    (re.compile(r"privilege escalation|提权|dirty pipe|baron samedit", re.I), "本地提权"),
    (re.compile(r"memory leak|heartbleed|信息泄露|information disclosure", re.I), "信息泄露"),
    (re.compile(r"supply chain|供应链|后门|backdoor|malicious package", re.I), "供应链"),
    (re.compile(r"rce|remote code|远程代码|任意代码", re.I), "远程代码执行"),
    (re.compile(r"overflow|缓冲区|use.after.free|memory corruption", re.I), "内存破坏"),
)

_LINK_SKIP = (
    "packetstorm", "0day.today", "sploitus", "exploit-db.com/download",
    "rapid7.com/db/modules", "/poc", "payload", "nuclei-templates",
)
_OFFICIAL_HOSTS = (
    "nvd.nist.gov", "cve.mitre.org", "cisa.gov", "oracle.com", "apache.org",
    "microsoft.com", "redhat.com", "debian.org", "ubuntu.com", "suse.com",
    "opensuse.org", "cisco.com", "vmware.com", "broadcom.com", "kubernetes.io",
    "docker.com", "golang.org", "go.dev", "python.org", "openssl.org",
    "openwall.com", "security.gentoo.org", "lists.debian.org", "ubuntu.com",
    "fedoraproject.org", "alibabacloud.com", "huawei.com", "ibm.com",
    "spring.io", "github.com/advisories",
)


def infer_principle(title, summary, rule=None):
    blob = " ".join([title or "", summary or "", (rule or {}).get("impact") or ""])
    for pattern, text in _PRINCIPLE_HINTS:
        if pattern.search(blob):
            return text
    kind = classify_event(title, summary, (rule or {}).get("names") or [])
    if kind == "supply_chain":
        return "供应链"
    if kind == "campaign":
        return "在野利用 / 安全事件"
    if (rule or {}).get("exploitability") == "network-rce":
        return "远程利用"
    if (rule or {}).get("exploitability") == "local":
        return "本地提权"
    return "高危缺陷"


def _advisory_link(url):
    low = (url or "").lower()
    if not low.startswith("http"):
        return False
    return not any(token in low for token in _LINK_SKIP)


def _official_ref(url, tags=None):
    if not _advisory_link(url):
        return False
    tags = [str(t).lower() for t in (tags or [])]
    if "exploit" in tags:
        return False
    low = url.lower()
    if any(host in low for host in _OFFICIAL_HOSTS):
        return True
    if "vendor advisory" in tags or "patch" in tags:
        host = (urlparse(url).hostname or "").lower()
        if host.endswith("github.com") or host.endswith("githubusercontent.com"):
            return "/advisories" in low
        return True
    return False


AKA_RE = re.compile(r",?\s*aka\s+['\"].*?['\"]\.?\s*$", re.I)


def _clean_official(text):
    text = _clean(text)
    text = AKA_RE.sub("", text).strip()
    text = re.sub(r"\s+", " ", text)
    return text.rstrip(".") + ("." if text else "")


def fetch_nvd_meta(cve):
    cve = (cve or "").upper().strip()
    if not CVE_RE.match(cve):
        return {}
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve
    try:
        data = _http_json(url, timeout=8)
    except Exception:
        return {}
    rows = data.get("vulnerabilities") or []
    if not rows:
        return {}
    cve_obj = rows[0].get("cve") or {}
    desc_zh, desc_en, desc = "", "", ""
    for item in cve_obj.get("descriptions") or []:
        lang = (item.get("lang") or "").lower()
        val = _clean_official(item.get("value") or "")
        if not val:
            continue
        if lang.startswith("zh"):
            desc_zh = val
        elif lang == "en" and not desc_en:
            desc_en = val
    desc = desc_zh or desc_en
    if not desc and cve_obj.get("descriptions"):
        desc = _clean_official((cve_obj["descriptions"][0].get("value") or ""))
    cwe = ""
    for weak in cve_obj.get("weaknesses") or []:
        for desc_item in weak.get("description") or []:
            val = (desc_item.get("value") or "").strip()
            if val.startswith("CWE-"):
                cwe = val
                break
        if cwe:
            break
    cvss = ""
    metrics = cve_obj.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows_m = metrics.get(key) or []
        if not rows_m:
            continue
        data_m = (rows_m[0].get("cvssData") or {})
        score = data_m.get("baseScore")
        sev = data_m.get("baseSeverity") or rows_m[0].get("baseSeverity") or ""
        if score is not None:
            cvss = "{} {}".format(score, sev).strip()
            break
    refs = []
    seen = set()
    for ref in cve_obj.get("references") or []:
        link = (ref.get("url") or "").strip()
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if not _official_ref(link, tags) or link in seen:
            continue
        seen.add(link)
        title = ref.get("source") or link
        if re.match(r"^[0-9a-f-]{8,}$", str(title), re.I):
            title = urlparse(link).hostname or "来源"
        if any(t in ("vendor advisory", "patch") for t in tags):
            title = (title if title != link else "厂商公告") + " · 公告"
        refs.append({"title": title[:80], "url": link[:500]})
        if len(refs) >= 8:
            break
    return {"description": desc[:900], "cwe": cwe, "cvss": cvss, "refs": refs}


def _uniq_links(items):
    out = []
    seen = set()
    for item in items or []:
        url = (item.get("url") or "").strip()
        if not url or url in seen or not _advisory_link(url):
            continue
        seen.add(url)
        out.append({
            "title": (item.get("title") or url)[:120],
            "url": url[:500],
        })
    return out


def _rule_scope_text(rule):
    if not rule:
        return ""
    names = [vulns.canonical_name(n) for n in (rule.get("names") or ()) if n]
    bits = []
    if names:
        bits.append("组件 " + "、".join(names))
    ver = rule.get("version") or {}
    ranges = rule.get("ranges") or ()
    windows = []
    if ver.get("gte") or ver.get("lt") or ver.get("lte") or ver.get("prefix"):
        windows.append(ver)
    windows.extend([r for r in ranges if isinstance(r, dict)])
    texts = []
    for win in windows[:4]:
        parts = []
        if win.get("gte"):
            parts.append(">=" + str(win["gte"]))
        if win.get("lt"):
            parts.append("<" + str(win["lt"]))
        if win.get("lte"):
            parts.append("<=" + str(win["lte"]))
        prefixes = win.get("prefix") or ()
        if prefixes:
            parts.append("前缀 " + "/".join(prefixes[:4]))
        if parts:
            texts.append(" ".join(parts))
    if texts:
        bits.append("版本窗口 " + "；".join(texts))
    return "，".join(bits)


def build_brief(item, fetch_remote=True):
    """整理详情页用的原理 / 范围 / 建议 / 链接。只使用公告元数据，不含利用代码。"""
    item = item or {}
    title = item.get("title") or ""
    summary = item.get("summary") or ""
    cves = [c for c in (item.get("cves") or ([item.get("cve")] if item.get("cve") else [])) if c]
    components = item.get("components") or []
    sources = item.get("sources") or []
    impact = item.get("impact") or {}
    vendor = item.get("vendor") or ""
    product = item.get("product") or ""
    required_action = item.get("required_action") or ""
    cisa_desc = item.get("cisa_desc") or ""
    for src in sources:
        vendor = vendor or src.get("vendor") or ""
        product = product or src.get("product") or ""
        required_action = required_action or src.get("required_action") or ""
        cisa_desc = cisa_desc or src.get("cisa_desc") or ""
    rule = None
    rule_ids = guess_rule_ids(cves, components)
    if rule_ids:
        rule = vulns.RULE_BY_ID.get(rule_ids[0])
    nvd = fetch_nvd_meta(cves[0]) if fetch_remote and cves else {}
    mechanism = infer_principle(title, summary, rule)
    official = _clean_official(nvd.get("description") or cisa_desc or "")
    principle = mechanism
    if official:
        principle = mechanism + "\n\n" + official
    scope_bits = []
    if vendor or product:
        scope_bits.append("公开情报指向 {} {}".format(vendor, product).strip())
    rule_scope = _rule_scope_text(rule)
    if rule_scope:
        scope_bits.append("本地规则：" + rule_scope)
    if not scope_bits and not components and not cves:
        scope_bits.append("尚未从公告解析出明确产品版本，先按标题与组件名对齐台账")

    hosts = impact.get("hosts") or 0
    public_n = impact.get("public_hosts") or 0
    running = impact.get("running") or 0
    listen_n = impact.get("listen_hosts") or 0
    vuln_hits = impact.get("vuln_hits") or 0
    depts = impact.get("depts") or []
    apps = impact.get("apps") or []
    envs = impact.get("envs") or []
    biz = []
    if hosts:
        biz.append("台账已匹配 {} 台资产，其中公网 {} 台、登记监听 {} 台、在跑实例 {}、未修复漏洞实例 {}。".format(
            hosts, public_n, listen_n, running, vuln_hits
        ))
        if depts:
            biz.append("涉及部门：" + "、".join(depts[:8]) + "。")
        if apps:
            biz.append("涉及应用：" + "、".join(apps[:8]) + "。")
        if envs:
            biz.append("环境：" + "、".join(envs[:6]) + "。")
        if public_n and (running or listen_n):
            biz.append("公网且服务在跑或有监听，属于业务入口风险，应优先于同类内网资产处置。")
        elif public_n:
            biz.append("地址落在公网，即使当前未登记监听，暴露窗口仍大于内网资产。")
        else:
            biz.append("目前匹配结果以内部资产为主，破坏面取决于攻击者进入内网之后能否碰到这些组件。")
        analysis = vulns.impact_analysis(
            rule or {"impact": title, "exploitability": ""},
            bool(public_n), bool(listen_n), bool(running), False,
            impact.get("names") or components or [],
        )
        if analysis.get("summary"):
            biz.append(analysis["summary"])
        if analysis.get("blast_radius"):
            biz.append(analysis["blast_radius"])
        if analysis.get("urgency"):
            biz.append("处置优先级：" + analysis["urgency"] + "。")
    else:
        biz.append("当前台账未匹配到相关组件或未修复 CVE。授权扫描会按现有快照复扫；有连接器时会重新采集后再对齐。")
        analysis = {}

    steps = []
    if public_n:
        steps.append("先收口公网暴露：限制监听、加访问控制或临时下线，再安排补丁窗口。")
    if required_action:
        steps.append("CISA 要求：" + _clean(required_action))
    if rule:
        for line in (vulns.advice_text(rule) or "").splitlines():
            if line.strip():
                steps.append(line.strip())
    else:
        steps.append("按厂商安全公告升级到不受影响版本，或按官方缓解措施关闭危险接口。")
        steps.append("修复后重新采集或授权复扫，确认未修复实例清零。")
    if hosts:
        steps.append("对照下方受影响主机与应用，按部门负责人分派，优先处理公网和生产环境。")
    else:
        steps.append("即便台账未命中，也建议在镜像、公共组件库和变更窗口核对，避免漏管副本。")
    steps.append("不要依据利用代码或 PoC 做验证；以官方公告、补丁包和复扫结果为准。")

    links = []
    for cve in cves[:4]:
        links.append({"title": cve + " · NVD", "url": "https://nvd.nist.gov/vuln/detail/" + cve})
        links.append({"title": cve + " · MITRE", "url": "https://cve.mitre.org/cgi-bin/cvename.cgi?name=" + cve})
    if any((s.get("id") or "") == "cisa:kev" for s in sources) or required_action:
        links.append({
            "title": "CISA 已知被利用漏洞目录",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        })
    for src in sources:
        if src.get("url"):
            links.append({"title": src.get("name") or src.get("title") or "来源", "url": src.get("url")})
    links.extend(nvd.get("refs") or [])
    return {
        "ready": True,
        "version": 5,
        "nvd_ok": bool(nvd.get("description")),
        "fetched_at": _now(),
        "principle": principle,
        "mechanism": mechanism,
        "official": official,
        "vendor_scope": "。".join(scope_bits),
        "business_impact": " ".join(biz),
        "urgency": (analysis or {}).get("urgency") or "",
        "remediation": steps,
        "links": _uniq_links(links),
        "vendor": vendor,
        "product": product,
        "cwe": nvd.get("cwe") or "",
        "cvss": nvd.get("cvss") or "",
    }


def refresh_intel(store):
    """拉取 → 漏洞对齐 services.yaml，并纳入供应链/安全事件 → 入库。"""
    settings = store.get_notify_settings()
    errors = []
    threshold = int(settings.get("heat_threshold") or 58)
    limit = int(settings.get("max_hot") or 8)
    scope = catalog_scope()
    if not scope.get("services"):
        errors.append("未读到 services.yaml，情报范围为 0")
    signals = collect_signals(settings, errors)
    scored = cluster_and_score(signals)
    hot = select_hot(scored, threshold=threshold, limit=limit)
    pruned = prune_out_of_scope(store)
    promoted = []
    for item in hot:
        saved, is_new = store.upsert_intel(item)
        if is_new:
            store.ensure_scan_task_for_intel(saved["id"])
            promoted.append(saved)
    return {
        "ok": True,
        "fetched": len(signals),
        "clustered": len(scored),
        "hot": len(hot),
        "promoted": len(promoted),
        "pruned": pruned,
        "scope": scope,
        "errors": errors,
        "refreshed_at": _now(),
        "items": [store.get_intel(x["id"]) for x in promoted] if promoted else [],
    }
