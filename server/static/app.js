(function () {
  var view = document.getElementById("view");
  var crumb = document.getElementById("crumb");
  var pageSub = document.getElementById("page-sub");
  var drawer = document.getElementById("drawer");
  var lastQuery = "";

  function $(sel, root) { return (root || document).querySelector(sel); }
  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }
  function api(path) {
    return fetch(path).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok) throw new Error(j.error || r.statusText);
        return j;
      });
    });
  }
  function apiSend(method, path, body) {
    var opts = { method: method, headers: {} };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok) throw new Error(j.error || r.statusText);
        return j;
      });
    });
  }
  function toast(msg) {
    var n = document.createElement("div");
    n.className = "toast";
    n.textContent = msg;
    document.body.appendChild(n);
    setTimeout(function () { n.remove(); }, 2800);
  }
  function setHead(title, sub) {
    crumb.textContent = title;
    pageSub.textContent = sub || "";
  }
  function severityOf(name, category) {
    var n = String(name || "").toLowerCase();
    var c = String(category || "");
    if (/log4j|fastjson|struts|shiro/.test(n) || c.indexOf("SCA") >= 0) return "critical";
    if (/openssl|glibc|sudo|gnutls|nss/.test(n) || c.indexOf("高危") >= 0) return "high";
    return "medium";
  }
  function sevPill(level) {
    var label = { critical: "Critical", high: "High", medium: "Medium", low: "Low" }[level] || "High";
    return '<span class="sev sev-' + level + '">' + label + "</span>";
  }
  function countSev(items) {
    var c = { critical: 0, high: 0, medium: 0, low: 0 };
    (items || []).forEach(function (it) { c[severityOf(it.name, it.category)] += 1; });
    return c;
  }

  function route() {
    var hash = (location.hash || "#/").replace(/^#/, "") || "/";
    var parts = hash.split("?").shift().split("/").filter(Boolean);
    document.querySelectorAll(".nav a").forEach(function (a) {
      var r = a.getAttribute("data-route");
      a.classList.toggle("active", r === "/" ? parts.length === 0 : hash.indexOf(r) === 0);
    });
    if (parts[0] === "hosts") {
      var hp = new URLSearchParams((location.hash.split("?")[1] || ""));
      if (hp.get("kind") === "Docker") {
        hp.delete("kind");
        var rest = hp.toString();
        location.replace("#/containers" + (rest ? "?" + rest : ""));
        return;
      }
      return renderHosts("host");
    }
    if (parts[0] === "containers") return renderHosts("container");
    if (parts[0] === "runtime" || parts[0] === "services") return renderRuntime();
    if (parts[0] === "software") {
      var sp = new URLSearchParams((location.hash.split("?")[1] || ""));
      if (sp.get("category") === "运行中的进程") {
        sp.delete("category");
        var rest = sp.toString();
        location.replace("#/runtime" + (rest ? "?" + rest : ""));
        return;
      }
      return renderSoftware();
    }
    if (parts[0] === "findings") return renderFindings();
    if (parts[0] === "identity") return renderComingSoon("身份权限", "深入分析",
      "把有效权限、过度授权和服务账号放进图谱，才能判断一条暴露会不会变成横向移动。",
      ["需要云厂商 IAM / 集群 RBAC 数据源", "主机采集脚本不覆盖身份图"]);
    if (parts[0] === "graph" || parts[0] === "analyze") return renderGraph();
    if (parts[0] === "fix" || parts[0] === "vulns") return renderFix();
    if (parts[0] === "intel") return renderIntel();
    if (parts[0] === "defend" || parts[0] === "workload") return renderDefend();
    if (parts[0] === "sensors") return renderSensors();
    if (parts[0] === "ingest") return renderIngest();
    return renderOverview();
  }

  function renderOverview() {
    setHead("总览", "从发现漏洞到修复 · 云原生安全态势");
    view.innerHTML = "<p class='muted'>加载中…</p>";
    Promise.all([
      api("/api/overview"),
      api("/api/exposures?page_size=8"),
      api("/api/inventory/metrics")
    ]).then(function (triple) {
      var d = triple[0];
      var exposures = triple[1];
      var metrics = triple[2];
      var exp = (metrics && metrics.exposure) || d.exposure || (exposures && exposures.summary) || {};
      var inet = exp.internet || {};
      var inn = exp.internal || {};
      var maxOs = Math.max.apply(null, [1].concat((d.os_families || []).map(function (x) { return x.count; })));
      var fixableVulns = (d.vulns && d.vulns.fixable) || 0;
      var unfixedVulns = (d.vulns && d.vulns.unfixed) || 0;
      var totalExp = exposures.total != null ? exposures.total : ((exposures.items && exposures.items.length) || 0);

      view.innerHTML =
        intelMarquee(
          (d.intel && d.intel.today) ? ((d.intel.today_hot && d.intel.today_hot.length) ? d.intel.today_hot : (d.intel.hot || [])) : [],
          (d.intel && d.intel.today) || 0,
          (d.intel && d.intel.month) || 0
        ) +
        pendingScanCard(d.intel) +
        pipeline(d, exp) +
        '<div class="kpis">' +
          kpi("受管资产与服务", d.hosts || 0,
            (d.risk_hosts || 0) + " 台受险 · " + (d.running || 0) + " 服务在跑",
            false, "#/hosts", "info") +
          kpi("未修复漏洞", unfixedVulns,
            fixableVulns + " 可一键修复 · " + ((d.vulns && d.vulns.urgent) || 0) + " 紧急",
            !!unfixedVulns, "#/fix", "risk") +
          kpi("公网暴露面", inet.items || 0,
            (inet.ports || 0) + " 高危端口 · " + (inet.vulns || 0) + " 高危漏洞",
            !!(inet.items), "#/findings?scope=internet", "hot") +
          kpi("内部暴露面", inn.items || 0,
            (inn.ports || 0) + " 高危端口 · " + (inn.vulns || 0) + " 高危漏洞",
            !!(inn.items), "#/findings?scope=internal", "violet") +
        "</div>" +
        subMetricsStrip(d, metrics) +
        '<div class="grid-2">' +
          '<article class="card">' +
            '<div class="card-head">' +
              '<div>' +
                '<h3>当前待处理暴露项</h3>' +
                '<p class="muted">发现的高危端口监听与未修复漏洞暴露</p>' +
              '</div>' +
              '<a class="card-action-link" href="#/findings">全部暴露面 (' + totalExp + ') ›</a>' +
            '</div>' +
            (fixableVulns > 0
              ? '<div class="vuln-fix-banner">' +
                  '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M4 11.5 3 13.5h3l6.2-6.2-3-3L4 11.5Z"/><path d="M9.5 5.2 12.3 8"/></svg>' +
                  '<span>检测到 <strong>' + fixableVulns + '</strong> 个漏洞支持通过 Ansible <strong>一键修复</strong></span>' +
                  '<a href="#/fix" class="btn-xs">前往修复 ›</a>' +
                '</div>'
              : '') +
            exposureTable(exposures.items, true) +
            (totalExp > (exposures.items ? exposures.items.length : 0)
              ? '<p class="muted" style="margin-top:10px"><a href="#/findings">查看全部 ' + totalExp + ' 项暴露面 ›</a></p>'
              : '') +
          '</article>' +
          '<div class="overview-side-col">' +
            '<article class="card">' +
              '<div class="card-head">' +
                '<div>' +
                  '<h3>漏洞治理分布</h3>' +
                  '<p class="muted">漏洞类型分类与修复支持</p>' +
                '</div>' +
                '<a class="card-action-link" href="#/fix">漏洞管理 ›</a>' +
              '</div>' +
              vulnBreakdown(d.vulns) +
            '</article>' +
            '<article class="card" style="margin-top:12px">' +
              '<div class="card-head">' +
                '<div>' +
                  '<h3>攻击面构成 (操作系统)</h3>' +
                  '<p class="muted">受管主机的系统分布占比</p>' +
                '</div>' +
                '<a class="card-action-link" href="#/hosts">主机资产 ›</a>' +
              '</div>' +
              bars(d.os_families, maxOs, false, "#/hosts") +
            '</article>' +
          '</div>' +
        '</div>' +
        recentActivityCard(d);

      if (!d.hosts) {
        view.insertAdjacentHTML("afterbegin",
          '<div class="card empty">还没有资源。打开「接入」导入采集结果，或用采集端 --submit 上报。</div>');
      }
    }).catch(showError);
  }

  function pipeline(d, exp) {
    exp = exp || d.exposure || {};
    var inet = (exp.internet && exp.internet.items) || 0;
    var inn = (exp.internal && exp.internal.items) || 0;
    var unfixed = (d.vulns && d.vulns.unfixed) || 0;
    var fixable = (d.vulns && d.vulns.fixable) || 0;
    return '<div class="pipeline-bar">' +
      '<a class="p-step live tone-hot" href="#/findings" title="攻击面：公网与内网高危暴露">' +
        '<span class="p-badge">01</span>' +
        '<span class="p-name">攻击面</span>' +
        '<span class="p-meta">' + (d.hosts || 0) + ' 资源 · ' + (inet + inn) + ' 暴露</span>' +
      '</a>' +
      '<span class="p-arrow">›</span>' +
      '<a class="p-step live tone-violet" href="#/intel" title="深入分析：威胁情报驱动，图谱呈现检测结果">' +
        '<span class="p-badge">02</span>' +
        '<span class="p-name">深入分析</span>' +
        '<span class="p-meta">威胁情报 · 图谱呈现</span>' +
      '</a>' +
      '<span class="p-arrow">›</span>' +
      '<a class="p-step live tone-risk" href="#/fix" title="漏洞治理：支持批量一键修复">' +
        '<span class="p-badge">03</span>' +
        '<span class="p-name">漏洞治理</span>' +
        '<span class="p-meta">' + unfixed + ' 未修复' + (fixable ? ' · ' + fixable + ' 可修复' : '') + '</span>' +
      '</a>' +
      '<span class="p-arrow">›</span>' +
      '<a class="p-step soon" href="#/defend" title="运行时检测和阻止 (即将开放)">' +
        '<span class="p-badge">04</span>' +
        '<span class="p-name">检测和阻止</span>' +
        '<span class="p-meta">运行时防护 (规划中)</span>' +
      '</a>' +
    '</div>';
  }

  function subMetricsStrip(d, metrics) {
    var inv = (metrics && metrics.inventory) || {};
    var shadow = inv.shadow_hosts != null ? inv.shadow_hosts : ((inv.shadow_new_7d || 0) + (inv.shadow_unlabeled || 0));
    var unassigned = d.unassigned_hosts || 0;
    var risk = (metrics && metrics.risk) || {};
    var ops = (metrics && metrics.ops) || {};
    var eol = risk.eol_instances || 0;
    var mttdStr = ops.mttd_hours != null && ops.mttd_hours > 0 ? fmtDur(ops.mttd_hours) : "<1h";
    var mttrStr = ops.mttr_hours != null ? fmtDur(ops.mttr_hours) : "样本累积中";

    return '<div class="sub-metrics-strip">' +
      '<div class="sub-metric-item">' +
        '<span class="sub-metric-label">影子资产</span>' +
        '<a class="sub-metric-val" href="#/hosts?shadow=1" title="近 7 日首次入库或无 UUID/主机名的机器">' + shadow + ' 台</a>' +
      '</div>' +
      '<div class="sub-metric-dot"></div>' +
      '<div class="sub-metric-item">' +
        '<span class="sub-metric-label">未分组主机</span>' +
        '<a class="sub-metric-val" href="#/hosts?unassigned=1" title="尚未划分部门或应用的主机">' + unassigned + ' 台待订正</a>' +
      '</div>' +
      '<div class="sub-metric-dot"></div>' +
      '<div class="sub-metric-item">' +
        '<span class="sub-metric-label">停服/EOL组件</span>' +
        '<a class="sub-metric-val" href="#/hosts?eol=1" title="含停服或过期组件的主机">' + eol + ' 项</a>' +
      '</div>' +
      '<div class="sub-metric-dot"></div>' +
      '<div class="sub-metric-item">' +
        '<span class="sub-metric-label">纳管组件</span>' +
        '<a class="sub-metric-val" href="#/software">' + (d.components || 0) + ' 个</a>' +
      '</div>' +
      '<div class="sub-metric-dot"></div>' +
      '<div class="sub-metric-item">' +
        '<span class="sub-metric-label">MTTD / MTTR</span>' +
        '<span class="sub-metric-val muted" title="检测时延 / 修复时延（多批次快照对比后生成）">' + mttdStr + ' / ' + mttrStr + '</span>' +
      '</div>' +
      '<div class="sub-metric-dot"></div>' +
      '<div class="sub-metric-item">' +
        '<span class="sub-metric-label">高危情报</span>' +
        '<a class="sub-metric-val" href="#/intel" title="只关注 services.yaml 中的企业常用组件">' +
          (((d.intel && d.intel.hot) || []).length) + ' 条' +
          ((d.intel && d.intel.pending_scans) ? ' · ' + d.intel.pending_scans + ' 待授权' : "") +
        '</a>' +
      '</div>' +
    '</div>';
  }

  function eventKindLabel(kind) {
    return { vuln: "漏洞", supply_chain: "供应链", campaign: "安全事件", advisory: "通告" }[kind] || "情报";
  }

  function intelSevLabel(level) {
    return { critical: "严重", high: "高危", medium: "中危", low: "低危" }[level] || "高危";
  }

  function intelMarquee(items, todayCount, monthCount) {
    var rank = { critical: 0, high: 1, medium: 2, low: 3 };
    items = (items || []).slice().sort(function (a, b) {
      var da = rank[a.severity] != null ? rank[a.severity] : 1;
      var db = rank[b.severity] != null ? rank[b.severity] : 1;
      if (da !== db) return da - db;
      return (b.heat || 0) - (a.heat || 0);
    }).slice(0, 12);
    var todayN = todayCount != null ? todayCount : 0;
    var monthN = monthCount != null ? monthCount : todayN;
    var chips = items.map(function (it) {
      var kind = it.event_kind || "advisory";
      var sev = String(it.severity || "high").toLowerCase();
      if (!rank.hasOwnProperty(sev)) sev = "high";
      var title = String(it.title || "安全事件");
      if (it.cve) title = title.replace(it.cve, "").replace(/^\s*[—–\-·:,：]+/, "").trim();
      if (title.length > 36) title = title.slice(0, 35) + "…";
      return '<a class="ticker-item sev-' + sev + '" href="#/intel?id=' + it.id + '">' +
        '<span class="ticker-sev">' + intelSevLabel(sev) + "</span>" +
        '<span class="ticker-kind kind-' + esc(kind) + '">' + eventKindLabel(kind) + "</span>" +
        (it.cve ? '<span class="ticker-cve">' + esc(it.cve) + "</span>" : "") +
        '<span class="ticker-title">' + esc(title || "安全事件") + "</span></a>";
    }).join('<span class="ticker-sep" aria-hidden="true"></span>');
    var loop = chips
      ? chips + '<span class="ticker-sep" aria-hidden="true"></span>'
      : '<span class="ticker-empty">今日暂无新的高危情报</span>';
    var n = Math.max(items.length, 1);
    var secs = Math.max(36, 18 + n * 10);
    var live = todayN ? " is-live" : "";
    return '<div class="intel-ticker' + live + '" title="悬停可暂停滚动">' +
      '<a class="ticker-stat" href="#/intel">' +
        '<i class="ticker-dot" aria-hidden="true"></i>' +
        '<span class="ticker-stat-k">今日</span><b>' + todayN + "</b>" +
        '<span class="ticker-stat-split"></span>' +
        '<span class="ticker-stat-k">本月</span><b>' + monthN + "</b>" +
      "</a>" +
      '<div class="ticker-viewport">' +
        '<div class="ticker-track' + (chips ? "" : " is-static") +
          '" style="animation-duration:' + secs + 's">' +
          loop + loop +
        "</div>" +
      "</div></div>";
  }

  function pendingScanCard(intel) {
    intel = intel || {};
    var n = intel.pending_scans || 0;
    if (!n) return "";
    var first = (intel.hot || []).find(function (x) {
      return x.scan_task && x.scan_task.status === "pending_auth";
    });
    var tid = first && first.scan_task ? first.scan_task.id : 0;
    return '<div class="vuln-fix-banner" style="margin-bottom:12px">' +
      '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M8 2.4 13.4 5v6L8 13.6 2.6 11V5L8 2.4Z"/></svg>' +
      "<span>已收到 <strong>" + n + "</strong> 条高危情报，已生成扫描任务，等待安全管理员授权后才会采集/复扫。</span>" +
      (tid
        ? '<button type="button" class="btn-xs" data-auth-open="' + tid + '">立即授权 ›</button>'
        : '<a href="#/intel" class="btn-xs">去处理 ›</a>') +
      "</div>";
  }

  function heatBar(n) {
    n = Math.max(0, Math.min(100, parseInt(n, 10) || 0));
    return '<div class="heat-bar" title="热度 ' + n + '"><i style="width:' + n + '%"></i></div>';
  }

  function sourcePills(sources) {
    return '<div class="source-pills">' + (sources || []).map(function (s) {
      var name = esc(s.name || s.id || "来源");
      if (s.url) return '<a href="' + esc(s.url) + '" target="_blank" rel="noopener">' + name + "</a>";
      return "<span>" + name + "</span>";
    }).join("") + "</div>";
  }

  function impactHtml(impact) {
    impact = impact || {};
    function metric(label, value, tone) {
      var n = parseInt(value, 10) || 0;
      return '<div class="impact-metric tone-' + tone + (n ? " lit" : " zero") + '">' +
        '<span class="impact-metric-n">' + n + "</span>" +
        '<span class="impact-metric-l">' + esc(label) + "</span></div>";
    }
    function pills(items) {
      return (items || []).slice(0, 8).map(function (x) {
        return '<span class="impact-pill">' + esc(x) + "</span>";
      }).join("");
    }
    function row(label, html) {
      if (!html) return "";
      return '<div class="impact-row"><span class="impact-row-l">' + esc(label) +
        '</span><div class="impact-row-v">' + html + "</div></div>";
    }
    var samples = (impact.samples || []).slice(0, 8).map(function (h) {
      var title = h.ip || h.hostname || ("#" + h.id);
      var sub = (h.hostname && h.ip && h.hostname !== h.ip) ? esc(h.hostname) : "";
      var tags = [];
      if (h.public) tags.push('<span class="impact-tag hot">公网</span>');
      if (h.listen) tags.push('<span class="impact-tag warn">监听</span>');
      if (h.dept_name) tags.push('<span class="impact-tag">' + esc(h.dept_name) + "</span>");
      if (h.app_name) tags.push('<span class="impact-tag">' + esc(h.app_name) + "</span>");
      return '<a class="impact-host" href="#/hosts" data-host="' + h.id + '">' +
        '<div class="impact-host-ip">' + esc(title) + "</div>" +
        (sub ? '<div class="impact-host-name">' + sub + "</div>" : "") +
        (tags.length ? '<div class="impact-host-tags">' + tags.join("") + "</div>" : "") +
        "</a>";
    }).join("");
    return '<div class="impact-box">' +
      '<div class="impact-box-h">台账匹配</div>' +
      '<div class="impact-metrics">' +
        metric("主机", impact.hosts, "info") +
        metric("公网", impact.public_hosts, "hot") +
        metric("监听", impact.listen_hosts, "warn") +
        metric("在跑实例", impact.running, "ok") +
        metric("已匹配漏洞", impact.vuln_hits, "risk") +
      "</div>" +
      row("部门", pills(impact.depts)) +
      row("应用", pills(impact.apps)) +
      row("组件", pills(impact.names)) +
      (samples
        ? '<div class="impact-hosts">' + samples + "</div>"
        : '<p class="muted impact-empty">台账里还没匹配到这些组件。授权扫描会先复扫当前快照，有连接器时会重新采集。</p>') +
      "</div>";
  }

  function intelSection(title, body) {
    if (!body) return "";
    return '<section class="intel-sec"><h3>' + esc(title) + "</h3>" + body + "</section>";
  }

  function prettyComp(name) {
    var map = {
      "sql server": "SQL Server", sshd: "OpenSSH", httpd: "Apache HTTP Server",
      mysqld: "MySQL", postgres: "PostgreSQL", "redis-server": "Redis",
      node: "Node.js", java: "Java", python: "Python", php: "PHP"
    };
    var key = String(name || "").toLowerCase();
    return map[key] || name;
  }

  function intelScopeHtml(it) {
    var brief = it.brief || {};
    var comps = it.components || [];
    var cves = it.cves && it.cves.length ? it.cves : (it.cve ? [it.cve] : []);
    function kv(label, html) {
      if (!html) return "";
      return '<div class="intel-kv"><span class="intel-k">' + esc(label) +
        '</span><div class="intel-v">' + html + "</div></div>";
    }
    function pills(items, pretty) {
      return (items || []).slice(0, 12).map(function (x) {
        return '<span class="impact-pill">' + esc(pretty ? prettyComp(x) : x) + "</span>";
      }).join("");
    }
    var extra = String(brief.vendor_scope || "").split(/[。；.]\s*/).map(function (s) {
      return s.replace(/[。；]$/, "").trim();
    }).filter(function (s) {
      if (!s) return false;
      if (/^对齐企业组件/.test(s) || /^CVE[:：]/.test(s)) return false;
      if (/尚未从公告解析/.test(s) && (comps.length || cves.length)) return false;
      return true;
    });
    var cvss = brief.cvss || "";
    var cwe = brief.cwe || "";
    if (cwe && !/^CWE/i.test(cwe)) cwe = "CWE-" + cwe;
    var cvssHtml = cvss
      ? '<span class="intel-cvss' + (/critical/i.test(cvss) ? " crit" : /high/i.test(cvss) ? " high" : "") +
        '">' + esc(cvss) + "</span>"
      : "";
    var vendorLine = [brief.vendor, brief.product].filter(Boolean).join(" ").trim();
    var rows = [
      kv("企业组件", pills(comps, true)),
      kv("CVE", pills(cves)),
      kv("CVSS", cvssHtml),
      kv("弱点", cwe ? esc(cwe) : ""),
      kv("厂商产品", vendorLine ? esc(vendorLine) : ""),
      kv("版本与规则", extra.length ? extra.map(esc).join("；") : "")
    ].join("");
    if (!rows.replace(/\s/g, "")) {
      return "<p class='muted'>尚未从公告解析出明确产品版本。</p>";
    }
    return '<div class="intel-kv-list">' + rows + "</div>";
  }

  function intelPrincipleHtml(it) {
    var brief = it.brief || {};
    var mech = String(brief.mechanism || "").trim();
    var official = String(brief.official || "").trim();
    var raw = String(brief.principle || it.summary || "");
    if (!official) {
      var m = raw.split(/官方说明[：:]/);
      if (m.length > 1) {
        if (!mech) mech = m[0].trim();
        official = m.slice(1).join(" ").trim();
      } else {
        m = raw.split(/公开摘要[：:]/);
        if (m.length > 1) {
          if (!mech) mech = m[0].trim();
          official = m.slice(1).join(" ").trim();
        }
      }
    }
    official = official.replace(/,?\s*aka\s+['\u2018\u2019"][^'\u2018\u2019"]+['\u2018\u2019"]\.?\s*$/i, "").trim();
    if (!mech && raw && !official) mech = raw.trim();
    if (mech && official && mech.length > 24) mech = "";
    var html = "";
    if (mech) html += '<div class="intel-mech">' + esc(mech) + "</div>";
    if (official) {
      html += '<div class="intel-official"><span class="intel-k">官方说明</span><p>' +
        esc(official) + "</p></div>";
    }
    return html || "<p class='muted'>暂无公开原理说明。</p>";
  }

  function intelBriefHtml(it) {
    var brief = it.brief || {};
    var steps = (brief.remediation || []).map(function (s) {
      return "<li>" + esc(s) + "</li>";
    }).join("");
    var links = (brief.links || []).map(function (l) {
      return '<li><a href="' + esc(l.url) + '" target="_blank" rel="noopener">' +
        esc(l.title || l.url) + "</a></li>";
    }).join("");
    return intelSection("原理", intelPrincipleHtml(it)) +
      intelSection("影响范围", intelScopeHtml(it)) +
      intelSection("对实际业务的影响",
        "<p>" + esc(brief.business_impact || "") + "</p>" + impactHtml(it.impact)) +
      intelSection("建议措施", steps ? "<ol class='intel-steps'>" + steps + "</ol>" : "<p class='muted'>按厂商公告升级后复扫验证。</p>") +
      intelSection("相关链接", links ? "<ul class='intel-links'>" + links + "</ul>" : "<p class='muted'>暂无可用的官方或来源链接。</p>");
  }

  function vulnBreakdown(v) {
    if (!v || !v.by_type || !v.by_type.length) {
      return '<div class="empty">暂无漏洞数据</div>';
    }
    var fixable = v.fixable || 0;
    return '<div class="vuln-breakdown">' + v.by_type.map(function (it) {
      var hasRisk = it.count > 0;
      var badgeClass = hasRisk ? "has-risk" : "zero";
      var fixTag = (it.id === "linux" && fixable > 0)
        ? '<span class="vuln-fixable-pill">' + fixable + ' 可一键修复</span>'
        : "";
      return '<a class="vuln-row" href="#/fix' + hashQuery({ type: it.id, status: "unfixed" }) + '">' +
        '<div class="vuln-row-title">' +
          '<span>' + esc(it.label) + '</span>' +
          fixTag +
        '</div>' +
        '<span class="vuln-count-badge ' + badgeClass + '">' + it.count + '</span>' +
      '</a>';
    }).join("") + '</div>';
  }

  function recentActivityCard(d) {
    var last = d.last_ingest;
    var meta = last
      ? "最近接入：" + esc(fmtTime(last.created_at)) + " · 来源 " + esc(last.source) + " (" + (last.host_count || 1) + " 台)"
      : "暂无上报记录";
    return '<article class="card" style="margin-top:12px">' +
      '<div class="card-head">' +
        '<div>' +
          '<h3>最近扫描与接入动态</h3>' +
          '<p class="muted">' + meta + '</p>' +
        '</div>' +
        '<a class="card-action-link" href="#/ingest">接入管理 ›</a>' +
      '</div>' +
      recentHosts(d.recent_hosts) +
    '</article>';
  }

  function stage(href, num, title, desc, stat, soon, tone) {
    return '<a class="stage' + (soon ? " soon" : " live") + (tone ? " tone-" + tone : "") + '" href="' + href + '">' +
      '<div class="stage-num">' + num + "</div><h3>" + esc(title) + "</h3><p>" + esc(desc) +
      "</p><div class='stage-stat'>" + esc(stat) + "</div></a>";
  }

  function sevBar(sev, base) {
    base = base || "#/findings";
    function seg(cls, n) {
      if (!n) return "";
      return '<span class="' + cls + '" style="flex:' + n + '"></span>';
    }
    function legend(key, cls, n) {
      return '<span class="sev-leg"><i class="' + cls + '"></i>' +
        key.charAt(0).toUpperCase() + key.slice(1) +
        ' <a class="kpi-num sev-n" href="' + base + hashQuery({ sev: key }) + '">' + n + "</a></span>";
    }
    return '<div class="sev-track">' +
      seg("s-c", sev.critical) + seg("s-h", sev.high) + seg("s-m", sev.medium) + seg("s-l", sev.low) +
      "</div><div class='sev-legend'>" +
      legend("critical", "s-c", sev.critical) +
      legend("high", "s-h", sev.high) +
      legend("medium", "s-m", sev.medium) +
      legend("low", "s-l", sev.low) +
      "</div>";
  }

  function issueTable(items, compact) {
    if (!items || !items.length) return '<div class="empty">没有未关闭的风险</div>';
    return '<div class="table-wrap"><table><thead><tr>' +
      "<th>Severity</th><th>Issue</th><th>Status</th><th>Resource</th>" +
      (compact ? "" : "<th>服务类型</th><th>Path</th>") +
      "</tr></thead><tbody>" + items.map(function (it) {
        var sev = severityOf(it.name, it.category);
        return "<tr class='clickable' data-host='" + it.host_id + "'><td>" + sevPill(sev) +
          "</td><td><div class='issue-name'>" + esc(it.name) + " 高危组件</div>" +
          "<div class='muted'>" + esc(it.version || "version unknown") + "</div></td>" +
          "<td><span class='status status-open'>Open</span></td>" +
          "<td class='mono'>" + esc(it.ip || "-") + "<div class='muted'>" + esc(it.hostname) + "</div></td>" +
          (compact ? "" : "<td>" + esc(it.service_type || it.category) + "</td><td class='muted'>" + esc(it.install_path || "") + "</td>") +
          "</tr>";
      }).join("") + "</tbody></table></div>";
  }

  function kpiLit(value, risk) {
    if (risk) return true;
    if (typeof value === "number") return value > 0;
    if (typeof value === "string") {
      var nums = value.match(/\d+/g);
      return !!(nums && nums.some(function (n) { return Number(n) > 0; }));
    }
    return false;
  }
  function kpi(label, value, hint, risk, href, tone) {
    var num = href
      ? '<a class="kpi-num" href="' + href + '">' + esc(value) + "</a>"
      : '<div class="kpi-num">' + esc(value) + "</div>";
    return '<article class="kpi' + (risk ? " risk" : "") + (tone ? " tone-" + tone : "") +
      (kpiLit(value, risk) ? " lit" : "") + '">' +
      '<div class="label">' + esc(label) + "</div>" + num +
      '<div class="hint">' + esc(hint) + "</div></article>";
  }
  function fmtTime(s) {
    if (!s) return "—";
    return String(s).replace("T", " ").slice(0, 16);
  }
  function fmtPct(x) {
    if (x == null) return "—";
    return Math.round(x * 100) + "%";
  }
  function fmtDur(h) {
    if (h == null) return "—";
    if (h < 0.05) return "<1h";
    if (h < 48) return (Math.round(h * 10) / 10) + "h";
    return (Math.round(h / 24 * 10) / 10) + "d";
  }
  function kpiStrip(cells) {
    return '<div class="ledger-kpis">' + (cells || []).map(function (c) {
      var card = '<a class="lk' + (c.risk ? " risk" : "") + (c.tone ? " tone-" + c.tone : "") +
        (kpiLit(c.value, c.risk) ? " lit" : "") + '" href="' + (c.href || "#") +
        (c.hint ? '" title="' + esc(c.hint) + '"' : '"') + ">" +
        '<span class="lk-n">' + esc(c.value) + "</span>" +
        '<span class="lk-l">' + esc(c.label) + "</span></a>";
      if (!c.help) return card;
      return '<span class="lk-box">' + card +
        '<button type="button" class="help-tip" aria-label="' + esc(c.help) +
        '" data-tip="' + esc(c.help) + '">?</button></span>';
    }).join("") + "</div>";
  }
  function ledgerKpis(tree, metrics, opts) {
    tree = tree || {};
    opts = opts || {};
    var isBox = opts.asset === "container";
    var base = isBox ? "#/containers" : "#/hosts";
    var stats = tree.stats || {};
    var inv = (metrics && metrics.inventory) || {};
    var inet = (metrics && metrics.exposure && metrics.exposure.internet) || {};
    var inn = (metrics && metrics.exposure && metrics.exposure.internal) || {};
    var shadow = (inv.shadow_new_7d || 0) + (inv.shadow_unlabeled || 0);
    var unassigned = (tree.unassigned && tree.unassigned.host_count) || 0;
    var risk = (metrics && metrics.risk) || {};
    var ops = (metrics && metrics.ops) || {};
    var openRisk = risk.open_findings || 0;
    var resolved = risk.resolved_findings != null ? risk.resolved_findings : (ops.resolved_findings || 0);
    var totalRisk = risk.total_findings != null ? risk.total_findings : (openRisk + resolved);
    var dockerN = 0;
    var hostN = 0;
    (opts.kinds || []).forEach(function (k) {
      if (k.name === "Docker") dockerN = k.count || 0;
      else hostN += k.count || 0;
    });
    var assetCount = isBox
      ? (dockerN || stats.hosts || opts.total || 0)
      : (hostN || stats.hosts || inv.hosts || 0);
    var noun = isBox ? "容器" : "主机";
    return kpiStrip([
      { label: "已解决 / 总风险数", value: (resolved || 0) + " / " + (totalRisk || 0), hint: "未关闭 " + openRisk, href: "#/software", tone: openRisk ? "risk" : "ok", risk: !!openRisk, help: "斜线前为已解决：后续快照中已消失的高危组件。斜线后为总风险数：已解决 + 当前未关闭。当前未关闭 " + openRisk + " 条（名称含 openssl / glibc / log4j 等，或类型为「高危系统组件」「应用组件」）。" },
      { label: "部门", value: stats.departments || 0, hint: "组织节点", href: base, tone: "info", help: "台账里已创建的部门/团队数。采集文件不含此字段，需在台账订正。" },
      { label: "应用", value: stats.applications || 0, hint: "业务系统", href: base, tone: "violet", help: "台账里已创建的应用系统数。采集文件不含此字段，需在台账订正。" },
      { label: noun, value: assetCount, hint: "未分组 " + unassigned, href: base, tone: "accent", help: "已入库" + noun + "数。按 UUID 归并，没有 UUID 则按 IP+主机名。未分组 " + unassigned + " 台尚未归属部门/应用，在左侧组织树查看。" },
      { label: "影子资产", value: inv.shadow_hosts != null ? inv.shadow_hosts : shadow, hint: "7 日新增 " + (inv.shadow_new_7d || 0) + " · 无 UUID/主机名 " + (inv.shadow_unlabeled || 0), href: base + "?shadow=1", tone: "warn", help: "满足任一即计入：近 7 日首次采集入库；或缺少 UUID / 主机名。用来发现尚未纳入台账管理的机器，不是云厂商 Shadow IT。" },
      { label: "公网 / 内网", value: (inet.items || 0) + " / " + (inn.items || 0), hint: "公网端口 " + (inet.ports || 0) + " · 内网端口 " + (inn.ports || 0), href: "#/findings", risk: !!(inet.items), tone: "hot", help: "斜线前为公网暴露、后为内网暴露：高危监听端口与未修复 Critical/High 漏洞。按采集 IP 与端口号计算，不是外网扫描。8080/8443 等常见管理口只在公网计入。" }
    ]);
  }
  function softwareKpis(d) {
    var s = (d && d.summary) || {};
    return kpiStrip([
      { label: "组件", value: s.names || 0, hint: "去重后的组件名", href: "#/software", tone: "accent", help: "按组件名称去重。来自采集文件的「组件名称」。" },
      { label: "覆盖主机", value: s.hosts || 0, href: "#/hosts", tone: "info", help: "至少有一条组件记录的主机数。" },
      { label: "安装数", value: s.installs || 0, href: "#/software", tone: "violet", help: "组件安装记录条数：一台主机上的一个组件算 1。来自采集文件每一行。" },
      { label: "运行中", value: s.running || 0, hint: "有 PID 的安装实例", href: "#/runtime", tone: "ok", help: "采集时「PID」非空且不是 null 的安装实例数。" },
      { label: "风险", value: s.risk || 0, hint: "含高危组件或未修复漏洞的软件项", href: "#/software", risk: !!(s.risk), tone: "risk", help: "满足任一即计入：组件名含 openssl / glibc / log4j / fastjson / shiro / xstream / commons-collections / struts2；组件类型为「高危系统组件」或「应用组件」；或该名称+版本有未修复漏洞。文件里不用单独填风险列。" },
      { label: "类型", value: s.categories || (d.categories || []).length, href: "#/software", tone: "warn", help: "按组件类型/名称归出的服务类别数，如 Web、数据库、中间件。" }
    ]);
  }
  function runtimeKpis(d) {
    var s = (d && d.summary) || {};
    return kpiStrip([
      { label: "在跑服务", value: s.runtime_items || 0, hint: "有进程在跑的组件种类", href: "#/runtime", tone: "ok", help: "PID 非空的组件种类（名称+版本）。来自采集文件的 PID。" },
      { label: "指纹分类", value: s.runtime_kinds || (d.runtime_kinds || []).length, href: "#/runtime", tone: "violet", help: "按进程名/组件类型归到 Web、数据库、中间件等指纹类别的数量。" },
      { label: "覆盖主机", value: s.runtime_hosts || 0, href: "#/hosts", tone: "info", help: "至少有一个在跑进程的主机数。" },
      { label: "进程实例", value: s.running || 0, href: "#/runtime", tone: "accent", help: "带 PID 的组件记录条数，一台主机上多个进程会分别计数。" },
      { label: "有监听", value: s.listen || 0, hint: "登记了监听端口的在跑进程", href: "#/hosts?listen=1", tone: "hot", help: "在跑且「端口号」已填写（不是空/0/null）。来自采集文件的端口号。" },
      { label: "风险", value: s.runtime_risk || 0, hint: "在跑且匹配高危组件或未修复漏洞", href: "#/runtime", risk: !!(s.runtime_risk), tone: "risk", help: "在跑进程中，再按组件清单同一套规则计风险：高危库名称、高危/应用组件类型，或未修复漏洞。文件里不用单独填风险列。" }
    ]);
  }
  function visibilityCards(m) {
    if (!m) return "";
    var inv = m.inventory || {};
    return '<section class="metric-group compact"><h3>资产清点与可见性</h3><div class="kpis">' +
      kpi("主机总数", inv.hosts || 0,
        "应用 " + (inv.components || 0),
        false, "#/hosts", "info") +
      kpi("影子资产", (inv.shadow_new_7d || 0) + (inv.shadow_unlabeled || 0),
        "7 日新增 " + (inv.shadow_new_7d || 0) + " · 无 UUID/主机名 " + (inv.shadow_unlabeled || 0),
        false, "#/hosts?shadow=1", "warn") +
      kpi("公网暴露面", ((m.exposure && m.exposure.internet) || {}).items || 0,
        "高危端口 " + (((m.exposure && m.exposure.internet) || {}).ports || 0) +
        " · 高危漏洞 " + (((m.exposure && m.exposure.internet) || {}).vulns || 0),
        !!((m.exposure && m.exposure.internet) || {}).items, "#/findings?scope=internet", "hot") +
      kpi("内部暴露面", ((m.exposure && m.exposure.internal) || {}).items || 0,
        "高危端口 " + (((m.exposure && m.exposure.internal) || {}).ports || 0) +
        " · 高危漏洞 " + (((m.exposure && m.exposure.internal) || {}).vulns || 0),
        false, "#/findings?scope=internal", "violet") +
      "</div></section>";
  }
  function riskOpsCards(m) {
    if (!m) return "";
    var risk = m.risk || {};
    var ops = m.ops || {};
    return '<div class="metric-split">' +
      '<section class="metric-group"><h3>风险与情境化</h3><div class="kpis kpis-2">' +
        kpi("有毒组合", risk.toxic_hosts || 0,
          "公网 IP + 高危组件 + 监听端口（无身份/数据边）", true, "#/hosts?toxic=1", "risk") +
        kpi("软件 EOL", (risk.eol_instances || 0) + " 实例",
          (risk.eol_hosts || 0) + " 台主机含停服或过期组件", false, "#/hosts?eol=1", "warn") +
      "</div></section>" +
      '<section class="metric-group"><h3>运营与修复效率</h3><div class="kpis kpis-2">' +
        kpi("MTTD / MTTR", fmtDur(ops.mttd_hours) + " / " + fmtDur(ops.mttr_hours),
          "发现时延 / 快照中消失时延", false, "#/fix", "info") +
        kpi("修复 / 复发", fmtPct(ops.fix_rate) + " / " + fmtPct(ops.recurrence_rate),
          "已关闭 " + (ops.resolved_findings || 0) + " · 再次出现 " + (ops.reopened_findings || 0),
          false, "#/fix?status=all", "ok") +
      "</div></section>" +
      "</div>";
  }
  function bars(items, max, amber, hostBase) {
    if (!items || !items.length) return '<div class="empty">暂无数据</div>';
    return '<div class="bars">' + items.map(function (it) {
      var pct = Math.round((it.count / max) * 100);
      var countEl = hostBase
        ? '<a class="bar-count" href="' + hostBase + hashQuery({ family: it.name }) + '">' + it.count + "</a>"
        : "<span>" + it.count + "</span>";
      return '<div class="bar-row"><span>' + esc(it.name) + '</span><div class="bar' +
        (amber ? " amber" : "") + '"><span style="width:' + pct + '%"></span></div>' + countEl + "</div>";
    }).join("") + "</div>";
  }
  function softwareList(items) {
    if (!items || !items.length) return '<div class="empty">暂无数据</div>';
    return '<div class="table-wrap"><table><thead><tr><th>应用</th><th>主机</th><th>版本数</th></tr></thead><tbody>' +
      items.map(function (it) {
        return "<tr class='clickable' data-soft='" + esc(it.name) + "'><td>" + esc(it.name) +
          "</td><td>" + it.hosts + "</td><td>" + it.versions + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }
  function recentHosts(items) {
    if (!items || !items.length) return '<div class="empty">暂无数据</div>';
    return '<div class="table-wrap"><table><thead><tr><th>资源</th><th>操作系统</th><th>应用</th><th>最近发现</th></tr></thead><tbody>' +
      items.map(function (h) {
        return "<tr class='clickable' data-host='" + h.id + "'><td class='mono'>" + esc(h.ip || "-") +
          "<div class='muted'>" + esc(h.title || h.hostname) +
          (h.app_name ? " · " + esc(h.app_name) : "") + "</div></td><td>" + esc(h.os_family) +
          "</td><td>" + h.component_count + "</td><td class='muted'>" + esc(h.last_seen) + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }

  function inventoryTabs(active) {
    return '<div class="tabs">' +
      '<a class="tab' + (active === "hosts" ? " on" : "") + '" href="#/hosts">主机资产</a>' +
      '<a class="tab' + (active === "containers" ? " on" : "") + '" href="#/containers">容器资产</a>' +
      '<a class="tab' + (active === "software" ? " on" : "") + '" href="#/software">应用资产</a>' +
      '<a class="tab' + (active === "runtime" ? " on" : "") + '" href="#/runtime">运行中的服务</a>' +
      "</div>";
  }
  function ico(kind) {
    var map = {
      folder: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M2 4.5h4.2l.9 1.3H14v6.2H2z"/></svg>',
      window: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><rect x="3" y="3.5" width="10" height="9" rx="1"/><path d="M3 6.2h10"/></svg>',
      monitor: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><rect x="2.5" y="3.2" width="11" height="7.5" rx="1"/><path d="M6.5 13h3M8 10.7V13"/></svg>',
      inbox: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M2.5 8.2 4 3.5h8l1.5 4.7V13H2.5z"/><path d="M2.5 8.2h3l.8 1.6h3.4l.8-1.6h3"/></svg>',
      pencil: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M10.2 3.2 12.8 5.8 5.5 13.1H3v-2.5z"/><path d="M8.9 4.5l2.6 2.6"/></svg>',
      plus: '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true"><path d="M8 3.5v9M3.5 8h9"/></svg>'
    };
    return map[kind] || "";
  }
  function filterSelect(key, label, value, options) {
    return '<label class="ledger-sel">' + esc(label) +
      '<select data-filter="' + esc(key) + '">' +
      (options || []).map(function (o) {
        return '<option value="' + esc(o.id) + '"' +
          (String(value || "") === String(o.id) ? " selected" : "") + ">" +
          esc(o.name) + "</option>";
      }).join("") + "</select></label>";
  }
  function tagPills(list) {
    return (list || []).map(function (t) {
      return '<span class="tag">' + esc(t) + "</span>";
    }).join("");
  }
  function envLabel(env) {
    if (!env) return "";
    return '<span class="env-text env-' + esc(env) + '">' + esc(env) + "</span>";
  }
  function hashQuery(obj) {
    var q = Object.keys(obj || {}).filter(function (k) { return obj[k]; })
      .map(function (k) { return k + "=" + encodeURIComponent(obj[k]); }).join("&");
    return q ? "?" + q : "";
  }
  function fieldSearch(base, fields, params, extra) {
    extra = extra || {};
    var field = params.get("field") || "all";
    var q = params.get("q") || "";
    var hidden = Object.keys(extra).filter(function (k) { return extra[k]; })
      .map(function (k) {
        return '<input type="hidden" name="' + esc(k) + '" value="' + esc(extra[k]) + '">';
      }).join("");
    return '<form class="field-search" data-search-base="' + base + '">' + hidden +
      '<select name="field">' +
      fields.map(function (f) {
        return '<option value="' + esc(f.id) + '"' + (field === f.id ? " selected" : "") + ">" +
          esc(f.label) + "</option>";
      }).join("") +
      '</select><input name="q" value="' + esc(q) + '" placeholder="按所选字段搜索…">' +
      '<button type="submit">搜索</button>' +
      (q ? '<a class="chip" href="#' + base + hashQuery(extra) + '">清除</a>' : "") +
      "</form>";
  }

  function renderHosts(assetClass) {
    var isBox = assetClass === "container";
    var base = isBox ? "/containers" : "/hosts";
    setHead(isBox ? "容器资产" : "主机资产",
      isBox
        ? "资产台账 · 采集点在容器内的资产（不是装了 dockerd 的宿主机）"
        : "资产台账 · 硬件物理机与云服务器，按组织订正归属");
    var params = new URLSearchParams(location.hash.split("?")[1] || "");
    var q = params.get("q") || "";
    var field = params.get("field") || "all";
    var family = params.get("family") || "";
    var kind = isBox ? "" : (params.get("kind") || "");
    if (kind === "Docker") kind = "";
    var asset = isBox ? "container" : "host";
    var noun = isBox ? "容器" : "主机";
    var scope = params.get("scope") || "";
    var shadow = params.get("shadow") || "";
    var listen = params.get("listen") || "";
    var toxic = params.get("toxic") || "";
    var eol = params.get("eol") || "";
    var page = params.get("page") || "1";
    view.innerHTML = "<p class='muted'>加载中…</p>";
    var tag = params.get("tag") || "";
    var deptId = params.get("dept_id") || "";
    var appId = params.get("app_id") || "";
    var unassigned = params.get("unassigned") || "";
    var hostQs = "q=" + encodeURIComponent(q) + "&field=" + encodeURIComponent(field) +
      "&family=" + encodeURIComponent(family) + "&kind=" + encodeURIComponent(kind) +
      "&asset=" + encodeURIComponent(asset) +
      "&scope=" + encodeURIComponent(scope) + "&shadow=" + encodeURIComponent(shadow) +
      "&listen=" + encodeURIComponent(listen) + "&toxic=" + encodeURIComponent(toxic) +
      "&eol=" + encodeURIComponent(eol) + "&page=" + page +
      "&tag=" + encodeURIComponent(tag) +
      "&dept_id=" + encodeURIComponent(unassigned ? "0" : deptId) +
      "&app_id=" + encodeURIComponent(unassigned ? "0" : appId);
    Promise.all([
      api("/api/hosts?" + hostQs),
      api("/api/cmdb/tree?q=" + encodeURIComponent(q) + "&tag=" + encodeURIComponent(tag) +
        "&asset=" + encodeURIComponent(asset)),
      api("/api/departments"),
      api("/api/applications"),
      api("/api/inventory/metrics")
    ]).then(function (pack) {
      var d = pack[0];
      var tree = pack[1];
      var depts = (pack[2] && pack[2].items) || [];
      var apps = (pack[3] && pack[3].items) || [];
      var metrics = pack[4];
      var keep = { q: q, field: field === "all" ? "" : field };
      var extra = {
        q: q, family: family, kind: kind, scope: scope, shadow: shadow, listen: listen, toxic: toxic, eol: eol,
        tag: tag, dept_id: deptId, app_id: appId, unassigned: unassigned
      };
      var kindOpts = [{ id: "", name: "全部" }].concat((d.kinds || []).filter(function (k) {
        if (k.name === "Docker") return false;
        return k.count || k.name === kind;
      }).map(function (k) {
        return { id: k.name, name: k.name + (k.count ? " " + k.count : "") };
      }));
      var famOpts = [{ id: "", name: "全部" }].concat((d.families || []).map(function (f) {
        return { id: f.name, name: f.name + (f.count ? " " + f.count : "") };
      }));
      var tagOpts = [{ id: "", name: "全部" }].concat((tree.tags || d.tags || []).map(function (t) {
        return { id: t, name: "#" + t };
      }));
      var hashBase = "#" + base;
      var active = [];
      if (scope) active.push('<a href="' + hashBase + hashQuery(Object.assign({}, extra, { scope: "" })) + '">' +
        (scope === "public" ? "公网" : "私网") + " ×</a>");
      if (shadow) active.push('<a href="' + hashBase + hashQuery(Object.assign({}, extra, { shadow: "" })) + '">影子资产 ×</a>');
      if (toxic) active.push('<a href="' + hashBase + hashQuery(Object.assign({}, extra, { toxic: "" })) + '">有毒组合 ×</a>');
      if (eol) active.push('<a href="' + hashBase + hashQuery(Object.assign({}, extra, { eol: "" })) + '">软件 EOL ×</a>');
      if (listen) active.push('<a href="' + hashBase + hashQuery(Object.assign({}, extra, { listen: "" })) + '">有监听 ×</a>');
      var searchFields = [
        { id: "all", label: "全部字段" },
        { id: "ip", label: "IP" },
        { id: "hostname", label: "主机名" },
        { id: "owner", label: "负责人" },
        { id: "tag", label: "标签" },
        { id: "os", label: "操作系统" }
      ];
      if (!isBox) searchFields.push({ id: "kind", label: "主机类型" });
      searchFields.push({ id: "uuid", label: "UUID" }, { id: "arch", label: "系统架构" });
      view.innerHTML =
        '<div class="ledger">' +
          inventoryTabs(isBox ? "containers" : "hosts") +
          ledgerKpis(tree, metrics, { asset: asset, kinds: d.kinds, total: d.total }) +
          '<div class="ledger-bar">' +
            fieldSearch(base, searchFields, params, extra) +
            (isBox ? "" : filterSelect("kind", "类型", kind, kindOpts)) +
            filterSelect("family", "系统", family, famOpts) +
            (tagOpts.length > 1 ? filterSelect("tag", "标签", tag, tagOpts) : "") +
            (active.length ? '<span class="ledger-active">' + active.join("") + "</span>" : "") +
          "</div>" +
          '<div class="cmdb">' +
            '<aside class="cmdb-tree">' +
              '<div class="tree-head"><span>组织</span><span class="tree-head-actions">' +
                '<button type="button" class="text-btn" id="btn-new-dept" title="新建部门">' + ico("plus") + "部门</button>" +
                '<button type="button" class="text-btn" id="btn-new-app" title="新建应用系统">' + ico("plus") + "应用</button>" +
              "</span></div>" +
              renderCmdbTree(tree, extra, { base: hashBase, noun: noun }) +
            "</aside>" +
            '<section class="cmdb-main">' +
              '<div class="cmdb-crumb">' + cmdbCrumb(extra, depts, apps, noun) +
                '<span class="muted">' + d.total + " 台</span></div>" +
              hostTable(d.items, noun) +
              pager(hashBase, d, Object.assign({}, extra, { q: q, field: keep.field })) +
            "</section>" +
          "</div>" +
        "</div>";
      if (!d.total) {
        var main = view.querySelector(".cmdb-main");
        if (main) main.insertAdjacentHTML("beforeend", '<div class="empty">这一层没有匹配的' + noun + "</div>");
      }
      bindCmdbToolbar(depts, apps);
      view.querySelectorAll("[data-filter]").forEach(function (sel) {
        sel.onchange = function () {
          extra[sel.getAttribute("data-filter")] = sel.value;
          location.hash = hashBase + hashQuery(extra);
        };
      });
    }).catch(showError);
  }

  function renderCmdbTree(tree, extra, opts) {
    opts = opts || {};
    var hashBase = opts.base || "#/hosts";
    var noun = opts.noun || "主机";
    var editBtn = function (attr, id) {
      return '<button type="button" class="icon-btn tree-edit" ' + attr + '="' + id +
        '" title="编辑" aria-label="编辑">' + ico("pencil") + "</button>";
    };
    var html = '<a class="tree-node' + (!extra.dept_id && !extra.app_id && !extra.unassigned ? " on" : "") +
      '" href="' + hashBase + hashQuery({ q: extra.q, tag: extra.tag }) + '">' + ico("monitor") +
      "<span>全部" + noun + "</span><em>" + ((tree.stats && tree.stats.hosts) || 0) + "</em></a>";
    (tree.departments || []).forEach(function (dept) {
      var don = String(extra.dept_id) === String(dept.id) && !extra.app_id;
      html += '<details class="tree-dept" open>' +
        '<summary class="tree-sum">' +
        '<a class="tree-node dept' + (don ? " on" : "") +
        '" href="' + hashBase + hashQuery({ q: extra.q, tag: extra.tag, dept_id: dept.id }) + '">' +
        ico("folder") + "<span>" + esc(dept.name) + "</span><em>" + (dept.host_count || 0) + "</em></a>" +
        editBtn("data-edit-dept", dept.id) + "</summary>";
      (dept.applications || []).forEach(function (app) {
        var aon = String(extra.app_id) === String(app.id);
        html += '<div class="tree-app-row"><a class="tree-node app' + (aon ? " on" : "") + '" href="' + hashBase +
          hashQuery({ q: extra.q, tag: extra.tag, dept_id: dept.id, app_id: app.id }) + '">' +
          ico("window") + "<span>" + esc(app.name) + "</span><em>" + (app.host_count || 0) + "</em></a>" +
          editBtn("data-edit-app", app.id) + "</div>";
      });
      html += "</details>";
    });
    (tree.orphan_apps || []).forEach(function (app) {
      html += '<a class="tree-node app" href="' + hashBase +
        hashQuery({ q: extra.q, tag: extra.tag, app_id: app.id }) + '">' +
        ico("window") + "<span>" + esc(app.name) + "</span><span class='muted'>未挂部门</span><em>" +
        (app.host_count || 0) + "</em></a>";
    });
    html += '<a class="tree-node' + (extra.unassigned ? " on" : "") + '" href="' + hashBase +
      hashQuery({ q: extra.q, tag: extra.tag, unassigned: "1" }) + '">' + ico("inbox") +
      "<span>未分组</span><em>" + ((tree.unassigned && tree.unassigned.host_count) || 0) + "</em></a>";
    return html;
  }

  function cmdbCrumb(extra, depts, apps, noun) {
    noun = noun || "主机";
    if (extra.unassigned) return "未分组" + noun + " · 采集入库后尚未订正部门/应用";
    if (extra.app_id) {
      var app = (apps || []).filter(function (a) { return String(a.id) === String(extra.app_id); })[0];
      return (app && app.dept_name ? app.dept_name + " / " : "") + ((app && app.name) || "应用系统");
    }
    if (extra.dept_id) {
      var dept = (depts || []).filter(function (d) { return String(d.id) === String(extra.dept_id); })[0];
      return (dept && dept.name) || "部门";
    }
    return "全部" + noun;
  }

  function bindCmdbToolbar(depts, apps) {
    var deptBtn = $("#btn-new-dept");
    var appBtn = $("#btn-new-app");
    if (deptBtn) deptBtn.onclick = function () { openOrgEditor("dept", depts); };
    if (appBtn) appBtn.onclick = function () { openOrgEditor("app", depts); };
    document.querySelectorAll("[data-edit-dept]").forEach(function (btn) {
      btn.onclick = function (e) {
        e.preventDefault(); e.stopPropagation();
        var id = Number(btn.getAttribute("data-edit-dept"));
        var cur = (depts || []).filter(function (d) { return d.id === id; })[0];
        if (cur) openOrgEditor("dept", depts, cur);
      };
    });
    document.querySelectorAll("[data-edit-app]").forEach(function (btn) {
      btn.onclick = function (e) {
        e.preventDefault(); e.stopPropagation();
        var id = Number(btn.getAttribute("data-edit-app"));
        var cur = (apps || []).filter(function (a) { return a.id === id; })[0];
        if (cur) openOrgEditor("app", depts, cur);
      };
    });
  }

  function openOrgEditor(kind, depts, current) {
    current = current || {};
    var isDept = kind === "dept";
    drawer.classList.add("is-ledger");
    $("#drawer-title").textContent = current.id ? (isDept ? "编辑部门" : "编辑应用") : (isDept ? "新建部门" : "新建应用");
    $("#drawer-sub").textContent = isDept ? "用于台账分层" : "挂到部门后，主机可归属到该应用";
    var deptOpts = '<option value="0">暂不归属部门</option>' + (depts || []).map(function (d) {
      return '<option value="' + d.id + '"' + (String(current.dept_id) === String(d.id) ? " selected" : "") + ">" +
        esc(d.name) + "</option>";
    }).join("");
    $("#drawer-body").innerHTML =
      '<form class="edit-form" id="org-form">' +
        (isDept ? "" : '<label class="field">所属部门<select name="dept_id">' + deptOpts + "</select></label>") +
        '<label class="field">名称<input name="name" required value="' + esc(current.name || "") + '"></label>' +
        '<label class="field">负责人<input name="owner" value="' + esc(current.owner || "") + '"></label>' +
        '<label class="field">标签（逗号分隔）<input name="tags" value="' + esc(current.tags || "") + '" placeholder="核心,支付,生产"></label>' +
        '<label class="field">备注<input name="remark" value="' + esc(current.remark || "") + '"></label>' +
        '<div class="form-actions"><button type="submit">保存</button>' +
        (current.id ? '<button type="button" class="text-danger" id="org-del">删除</button>' : "") +
        "</div></form>";
    drawer.hidden = false;
    $("#org-form").onsubmit = function (e) {
      e.preventDefault();
      var fd = new FormData(e.target);
      var body = {};
      fd.forEach(function (v, k) { body[k] = String(v || "").trim(); });
      if (body.dept_id) body.dept_id = parseInt(body.dept_id, 10) || 0;
      var path = isDept ? "/api/departments" : "/api/applications";
      var method = current.id ? "PATCH" : "POST";
      if (current.id) path += "/" + current.id;
      apiSend(method, path, body).then(function () {
        toast("已保存"); closeDrawer(); route();
      }).catch(function (err) { toast(err.message); });
    };
    var del = $("#org-del");
    if (del) del.onclick = function () {
      if (!confirm("删除后，其下主机变为未分组，确认？")) return;
      apiSend("DELETE", (isDept ? "/api/departments/" : "/api/applications/") + current.id)
        .then(function () { toast("已删除"); closeDrawer(); route(); })
        .catch(function (err) { toast(err.message); });
    };
  }
  function resourceGrid(res) {
    var items = (res && res.items) || [];
    if (!items.length) return "";
    var hrefs = {
      vm: "#/hosts?kind=" + encodeURIComponent("云服务器"),
      physical: "#/hosts?kind=" + encodeURIComponent("硬件物理机"),
      container: "#/containers",
      k8s: "#/runtime?runtime=" + encodeURIComponent("容器组件"),
      database: "#/runtime?runtime=" + encodeURIComponent("数据库"),
      web: "#/runtime?runtime=" + encodeURIComponent("Web服务"),
      lb: "#/runtime?runtime=" + encodeURIComponent("中间件"),
      bucket: "#/software?q=minio",
      serverless: "#/sensors",
      paas: "#/sensors"
    };
    return '<div class="res-grid" style="margin:0 0 12px">' + items.map(function (it) {
      var href = hrefs[it.id] || "#/hosts";
      return '<div class="res-item' + (it.hosts ? "" : " na") + '" title="' + esc(it.hint || "") + '">' +
        '<a class="res-num" href="' + href + '">' + it.hosts + "</a><span>" + esc(it.label) + "</span></div>";
    }).join("") + "</div>" +
      (res.note ? '<p class="muted" style="margin:-4px 0 12px">' + esc(res.note) + "</p>" : "");
  }

  function hostTable(items, noun) {
    noun = noun || "主机";
    return '<div class="table-wrap"><table><thead><tr>' +
      "<th>" + noun + "</th><th>部门</th><th>应用</th><th>环境</th><th>标签</th>" +
      "<th class='num'>组件</th><th class='num'>运行</th><th class='num'>风险</th><th>最近发现</th>" +
      "</tr></thead><tbody>" + (items || []).map(function (h) {
        var risk = h.risk_count
          ? "<span class='risk-n'>" + h.risk_count + "</span>"
          : "<span class='muted'>0</span>";
        return "<tr class='clickable' data-host='" + h.id + "'><td>" +
          '<div class="host-ip">' + esc(h.ip || "-") + "</div>" +
          '<div class="muted">' + esc(h.title || h.hostname || "") + "</div></td><td>" +
          esc(h.dept_name || "未分组") + "</td><td>" + esc(h.app_name || "—") +
          "</td><td>" + (h.env ? envLabel(h.env) : "<span class='muted'>—</span>") +
          "</td><td class='tags-cell'>" + (tagPills(h.tag_list) || "<span class='muted'>—</span>") +
          "</td><td class='num'>" + h.component_count + "</td><td class='num'>" + h.running_count +
          "</td><td class='num'>" + risk +
          "</td><td class='muted'>" + esc(fmtTime(h.last_seen)) + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }

  function renderSoftware() {
    setHead("应用资产", "资产台账 · 跨主机聚合的应用与版本");
    var params = new URLSearchParams(location.hash.split("?")[1] || "");
    var q = params.get("q") || "";
    var field = params.get("field") || "all";
    var category = params.get("category") || "";
    var page = params.get("page") || "1";
    view.innerHTML = "<p class='muted'>加载中…</p>";
    api("/api/software?q=" + encodeURIComponent(q) + "&field=" + encodeURIComponent(field) +
      "&category=" + encodeURIComponent(category) + "&page=" + page).then(function (d) {
      var keepField = field === "all" ? "" : field;
      view.innerHTML =
        '<div class="ledger">' +
        inventoryTabs("software") +
        softwareKpis(d) +
        '<div class="toolbar">' +
          '<a class="chip' + (!category ? " on" : "") + '" href="#/software' +
            hashQuery({ q: q, field: keepField }) + '">全部</a>' +
          (d.categories || []).map(function (c) {
            return '<a class="chip' + (category === c ? " on" : "") + '" href="#/software' +
              hashQuery({ category: c, q: q, field: keepField }) + '">' + esc(c) + "</a>";
          }).join("") +
        "</div>" +
        fieldSearch("/software", [
          { id: "all", label: "全部字段" },
          { id: "name", label: "名称" },
          { id: "version", label: "版本" },
          { id: "category", label: "服务类型" },
          { id: "publisher", label: "发布商" }
        ], params, { category: category }) +
        softwareTable(d.items, false) +
        pager("#/software", d, { q: q, field: keepField, category: category }) +
        "</div>";
    }).catch(showError);
  }

  function renderRuntime() {
    setHead("运行中的服务", "资产台账 · 对齐云安全中心资产指纹的在跑进程");
    var params = new URLSearchParams(location.hash.split("?")[1] || "");
    var q = params.get("q") || "";
    var field = params.get("field") || "all";
    var runtime = params.get("runtime") || "";
    var page = params.get("page") || "1";
    view.innerHTML = "<p class='muted'>加载中…</p>";
    api("/api/software?q=" + encodeURIComponent(q) + "&field=" + encodeURIComponent(field) +
      "&category=" + encodeURIComponent("运行中的进程") +
      "&runtime=" + encodeURIComponent(runtime) + "&page=" + page).then(function (d) {
      var keepField = field === "all" ? "" : field;
      view.innerHTML =
        '<div class="ledger">' +
        inventoryTabs("runtime") +
        runtimeKpis(d) +
        '<div class="toolbar">' +
          '<a class="chip' + (!runtime ? " on" : "") + '" href="#/runtime' +
            hashQuery({ q: q, field: keepField }) + '">全部</a>' +
          (d.runtime_kinds || []).map(function (c) {
            return '<a class="chip' + (runtime === c ? " on" : "") + '" href="#/runtime' +
              hashQuery({ runtime: c, q: q, field: keepField }) + '">' + esc(c) + "</a>";
          }).join("") +
        "</div>" +
        fieldSearch("/runtime", [
          { id: "all", label: "全部字段" },
          { id: "name", label: "名称" },
          { id: "version", label: "版本" },
          { id: "category", label: "指纹分类" },
          { id: "publisher", label: "发布商" }
        ], params, { runtime: runtime }) +
        softwareTable(d.items, true) +
        pager("#/runtime", d, { q: q, field: keepField, runtime: runtime }) +
        "</div>";
      if (!d.total) {
        view.insertAdjacentHTML("beforeend",
          '<div class="empty">没有运行中的服务。上报含 PID 的进程后会出现在这里。</div>');
      }
    }).catch(showError);
  }

  function softwareTable(items, running) {
    return '<div class="table-wrap"><table><thead><tr>' +
      "<th>应用</th><th>版本</th><th>" + (running ? "指纹分类" : "服务类型") +
      "</th><th>厂商</th><th>主机</th><th>安装数</th><th>运行中</th><th>风险</th>" +
      "</tr></thead><tbody>" + (items || []).map(function (it) {
        var kind = running ? (it.runtime_kind || it.service_type) : (it.service_type || it.category);
        return "<tr class='clickable' data-soft-name='" + esc(it.name) + "' data-soft-ver='" +
          esc(it.version) + "'><td><strong>" + esc(it.name) + "</strong></td><td class='mono'>" +
          esc(it.version || "-") + "</td><td>" + esc(kind) + "</td><td class='muted'>" +
          esc(it.publisher || "") + "</td><td>" + it.hosts + "</td><td>" + it.installs +
          "</td><td>" + (it.running || 0) + "</td><td>" +
          ((it.risk_count || it.risk)
            ? "<span class='chip risk'>" + (it.risk_count || it.risk) + "</span>"
            : "<span class='muted'>0</span>") +
          "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }

  function pager(base, d, extra) {
    var totalPages = Math.max(1, Math.ceil(d.total / d.page_size));
    if (d.total <= d.page_size) return "";
    var q = Object.keys(extra || {}).filter(function (k) { return extra[k]; })
      .map(function (k) { return k + "=" + encodeURIComponent(extra[k]); }).join("&");
    function href(p) { return base + "?" + q + (q ? "&" : "") + "page=" + p; }
    return '<div class="pager"><span>' + d.total + " results</span>" +
      (d.page > 1 ? '<a class="chip" href="' + href(d.page - 1) + '">上一页</a>' : "") +
      "<span>" + d.page + " / " + totalPages + "</span>" +
      (d.page < totalPages ? '<a class="chip" href="' + href(d.page + 1) + '">下一页</a>' : "") +
      "</div>";
  }

  function scopeLabel(scope) {
    return { internet: "公网互联网", internal: "内部", unknown: "地址未识别" }[scope] || scope || "-";
  }
  function kindLabel(kind) {
    return { port: "高危端口", vuln: "高危漏洞" }[kind] || kind || "-";
  }
  function exposureSurfaceCards(summary) {
    summary = summary || {};
    function card(scope, title, data, cls) {
      data = data || {};
      return '<a class="exposure-card ' + cls + '" href="#/findings' + hashQuery({ scope: scope }) + '">' +
        "<h3>" + esc(title) + "</h3>" +
        '<div class="exposure-num">' + (data.items || 0) + "</div>" +
        "<p>" + (data.ports || 0) + " 高危端口 · " + (data.vulns || 0) + " 高危漏洞</p>" +
        '<p class="muted">' + (data.hosts || 0) + " 台主机 · Critical " + (data.critical || 0) +
        " · High " + (data.high || 0) + "</p></a>";
    }
    return '<div class="exposure-grid">' +
      card("internet", "公网互联网暴露面", summary.internet, "internet") +
      card("internal", "内部暴露面", summary.internal, "internal") +
      "</div>";
  }
  function exposureTable(items, compact) {
    if (!items || !items.length) return '<div class="empty">当前没有高危端口或高危漏洞暴露项</div>';
    return '<div class="table-wrap"><table><thead><tr>' +
      "<th>暴露面</th><th>类型</th><th>严重度</th><th>问题</th><th>主机</th>" +
      (compact ? "" : "<th>部门 / 应用</th>") +
      "</tr></thead><tbody>" + items.map(function (it) {
        var issue = it.kind === "port"
          ? '<div class="issue-name">' + esc(it.issue) + "</div>" +
            '<div class="muted">' + esc(it.component || "监听服务") + "</div>"
          : '<div class="issue-name">' +
              (it.rule_id ? '<a data-vuln-open="' + esc(it.rule_id) + '">' + esc(it.issue) + "</a>" : esc(it.issue)) +
            "</div>" +
            '<div class="muted">' + esc((it.cve || "") + (it.component ? " · " + it.component : "") +
              (it.version ? " " + it.version : "")) + "</div>";
        return "<tr class='clickable' data-host='" + it.host_id + "'><td>" +
          '<span class="scope-pill scope-' + esc(it.scope || "unknown") + '">' + esc(scopeLabel(it.scope)) + "</span></td>" +
          "<td><span class='kind-pill kind-" + esc(it.kind) + "'>" + esc(kindLabel(it.kind)) + "</span></td>" +
          "<td>" + sevPill(it.severity) + "</td><td>" + issue + "</td>" +
          "<td class='mono'>" + esc(it.ip || "-") + "<div class='muted'>" + esc(it.title || it.hostname || "") + "</div></td>" +
          (compact ? "" : "<td>" + esc(it.dept_name || "未分组") +
            "<div class='muted'>" + esc(it.app_name || "") + "</div></td>") +
          "</tr>";
      }).join("") + "</tbody></table></div>";
  }

  function renderFindings() {
    setHead("暴露面", "攻击面 · 公网互联网 / 内部 · 高危端口与高危漏洞");
    var params = new URLSearchParams(location.hash.split("?")[1] || "");
    var q = params.get("q") || "";
    var field = params.get("field") || "all";
    var sev = params.get("sev") || "";
    var scope = params.get("scope") || "";
    var kind = params.get("kind") || "";
    var page = params.get("page") || "1";
    view.innerHTML = "<p class='muted'>加载中…</p>";
    api("/api/exposures?q=" + encodeURIComponent(q) + "&field=" + encodeURIComponent(field) +
      "&sev=" + encodeURIComponent(sev) + "&scope=" + encodeURIComponent(scope) +
      "&kind=" + encodeURIComponent(kind) + "&page=" + page).then(function (d) {
      var keepField = field === "all" ? "" : field;
      var keep = { q: q, field: keepField, sev: sev, scope: scope, kind: kind };
      view.innerHTML =
        exposureSurfaceCards(d.summary) +
        '<div class="toolbar">' +
          '<a class="chip' + (!scope && !kind ? " on" : "") + '" href="#/findings' +
            hashQuery({ q: q, field: keepField, sev: sev }) + '">全部</a>' +
          '<a class="chip' + (scope === "internet" ? " on" : "") + '" href="#/findings' +
            hashQuery(Object.assign({}, keep, { scope: "internet" })) + '">公网互联网</a>' +
          '<a class="chip' + (scope === "internal" ? " on" : "") + '" href="#/findings' +
            hashQuery(Object.assign({}, keep, { scope: "internal" })) + '">内部暴露面</a>' +
          '<a class="chip' + (kind === "port" ? " on" : "") + '" href="#/findings' +
            hashQuery(Object.assign({}, keep, { kind: "port" })) + '">高危端口</a>' +
          '<a class="chip' + (kind === "vuln" ? " on" : "") + '" href="#/findings' +
            hashQuery(Object.assign({}, keep, { kind: "vuln" })) + '">高危漏洞</a>' +
          '<a class="chip' + (sev === "critical" ? " on" : "") + '" href="#/findings' +
            hashQuery(Object.assign({}, keep, { sev: "critical" })) + '">Critical</a>' +
          '<a class="chip' + (sev === "high" ? " on" : "") + '" href="#/findings' +
            hashQuery(Object.assign({}, keep, { sev: "high" })) + '">High</a>' +
        "</div>" +
        fieldSearch("/findings", [
          { id: "all", label: "全部字段" },
          { id: "ip", label: "IP" },
          { id: "hostname", label: "主机名" },
          { id: "dept", label: "部门" },
          { id: "app", label: "应用" },
          { id: "port", label: "端口" },
          { id: "cve", label: "CVE" },
          { id: "name", label: "组件 / 问题" }
        ], params, { sev: sev, scope: scope, kind: kind }) +
        exposureTable(d.items, false) +
        pager("#/findings", d, keep);
      if (!d.total) {
        view.insertAdjacentHTML("beforeend",
          '<div class="empty">没有匹配的暴露项。公网按公网 IP 统计高危监听端口与 Critical/High 未修复漏洞；内网按私网 IP 同样统计。8080/8443 等常见管理口仅在公网计入。</div>');
      }
    }).catch(showError);
  }

  function renderComingSoon(title, kicker, lead, needs) {
    setHead(title, kicker + " · 即将开放");
    view.innerHTML =
      '<article class="card coming">' +
        '<div class="mod-kicker">' + esc(kicker) + "</div>" +
        "<h3>" + esc(title) + "</h3>" +
        "<p>" + esc(lead) + "</p>" +
        "<p>当前已上线的是攻击面（主机/容器/应用/运行中的服务、公网/内网暴露面）。本能力会接到「从发现到修复」闭环里，不会做成独立产品。</p>" +
        "<p>要打开这一层，还缺：</p><ul>" +
        needs.map(function (n) { return "<li>" + esc(n) + "</li>"; }).join("") +
        "</ul></article>";
  }

  function renderGraph() {
    setHead("安全图谱", "深入分析 · 用威胁情报和检测结果画出攻击路径");
    view.innerHTML =
      '<div class="graph-stage">' +
        '<svg viewBox="0 0 720 280" fill="none" xmlns="http://www.w3.org/2000/svg">' +
          '<line x1="160" y1="90" x2="360" y2="90" stroke="#d9d9d9" stroke-width="1" stroke-dasharray="4 4"/>' +
          '<line x1="360" y1="90" x2="560" y2="90" stroke="#d9d9d9" stroke-width="1" stroke-dasharray="4 4"/>' +
          '<line x1="160" y1="90" x2="360" y2="200" stroke="#e8e8e8" stroke-width="1" stroke-dasharray="4 4"/>' +
          '<line x1="360" y1="90" x2="560" y2="200" stroke="#e8e8e8" stroke-width="1" stroke-dasharray="4 4"/>' +
          '<rect x="88" y="62" width="144" height="56" rx="2" fill="#fff" stroke="#d9d9d9"/>' +
          '<text x="160" y="86" text-anchor="middle" fill="#1f1f1f" font-size="12" font-family="-apple-system,sans-serif">主机</text>' +
          '<text x="160" y="104" text-anchor="middle" fill="#8c8c8c" font-size="11" font-family="-apple-system,sans-serif">台账节点</text>' +
          '<rect x="288" y="62" width="144" height="56" rx="2" fill="#fff" stroke="#d9d9d9"/>' +
          '<text x="360" y="86" text-anchor="middle" fill="#1f1f1f" font-size="12" font-family="-apple-system,sans-serif">风险</text>' +
          '<text x="360" y="104" text-anchor="middle" fill="#8c8c8c" font-size="11" font-family="-apple-system,sans-serif">高危组件</text>' +
          '<rect x="488" y="62" width="144" height="56" rx="2" fill="#fafafa" stroke="#e8e8e8" stroke-dasharray="4 3"/>' +
          '<text x="560" y="86" text-anchor="middle" fill="#8c8c8c" font-size="12" font-family="-apple-system,sans-serif">身份</text>' +
          '<text x="560" y="104" text-anchor="middle" fill="#8c8c8c" font-size="11" font-family="-apple-system,sans-serif">未接入</text>' +
          '<rect x="288" y="172" width="144" height="56" rx="2" fill="#fafafa" stroke="#e8e8e8" stroke-dasharray="4 3"/>' +
          '<text x="360" y="196" text-anchor="middle" fill="#8c8c8c" font-size="12" font-family="-apple-system,sans-serif">网络</text>' +
          '<text x="360" y="214" text-anchor="middle" fill="#8c8c8c" font-size="11" font-family="-apple-system,sans-serif">暴露未确认</text>' +
          '<rect x="488" y="172" width="144" height="56" rx="2" fill="#fafafa" stroke="#e8e8e8" stroke-dasharray="4 3"/>' +
          '<text x="560" y="196" text-anchor="middle" fill="#8c8c8c" font-size="12" font-family="-apple-system,sans-serif">数据</text>' +
          '<text x="560" y="214" text-anchor="middle" fill="#8c8c8c" font-size="11" font-family="-apple-system,sans-serif">未接入</text>' +
        "</svg>" +
        '<div class="graph-caption"><strong>安全图谱用于呈现深入分析结果。</strong> ' +
        '输入来自<a href="#/intel">威胁情报</a>与自动检测：高危漏洞、供应链事件先汇聚，授权扫描后再把受影响主机、暴露和身份连成路径。' +
        "当前已有 Host / Issue 节点（攻击面快照），身份与网络边尚未接通。</div>" +
      "</div>";
  }

  function vulnStatus(status, fp) {
    if (fp) return '<span class="status status-fp">疑似误报</span>';
    var map = {
      unfixed: ["status-open", "未修复"],
      fixing: ["status-fixing", "修复中"],
      failed: ["status-failed", "修复失败"],
      fixed: ["status-fixed", "已修复"],
      ignored: ["status-ignored", "已忽略"]
    };
    var pair = map[status] || map.unfixed;
    return '<span class="status ' + pair[0] + '">' + pair[1] + "</span>";
  }
  function prioPill(band) {
    return '<span class="prio prio-' + esc(band || "低") + '">' + esc(band || "低") + "</span>";
  }

  function scanStatus(status) {
    var map = {
      pending_auth: ["status-open", "待授权"],
      authorized: ["status-fixing", "已授权"],
      running: ["status-fixing", "扫描中"],
      done: ["status-fixed", "已完成"],
      failed: ["status-failed", "失败"],
      rejected: ["status-ignored", "已拒绝"]
    };
    var pair = map[status] || ["status-open", status || "—"];
    return '<span class="status ' + pair[0] + '">' + pair[1] + "</span>";
  }

  function renderIntel() {
    setHead("威胁情报", "深入分析 · 漏洞、供应链与安全事件；授权扫描后交给图谱呈现");
    var params = new URLSearchParams(location.hash.split("?")[1] || "");
    var focus = params.get("id") || "";
    view.innerHTML = "<p class='muted'>加载中…</p>";
    Promise.all([
      api("/api/intel"),
      api("/api/scan-tasks"),
      api("/api/settings/notify")
    ]).then(function (triple) {
      var d = triple[0];
      var tasks = triple[1];
      var settings = triple[2];
      var ov = d.overview || {};
      var impactHosts = (d.items || []).reduce(function (n, it) {
        return n + (((it.impact || {}).hosts) || 0);
      }, 0);
      view.innerHTML =
        intelMarquee(
          (ov.today ? ((ov.today_hot && ov.today_hot.length) ? ov.today_hot : (d.items || [])) : []),
          ov.today || 0,
          ov.month || 0
        ) +
        '<div class="kpis" style="margin-bottom:12px">' +
          kpi("热度情报", (d.items || []).length, "多源交叉、宁缺毋滥", false, "#/intel", "hot") +
          kpi("待授权扫描", ov.pending_scans || 0, "收到情报后自动建任务", !!(ov.pending_scans), "#/intel", "risk") +
          kpi("未读站内信", ov.unread || 0, "同时可推钉钉 / 企微 / 飞书 / 邮件 / 短信", !!(ov.unread), "#/intel", "info") +
          kpi("预估受影响", impactHosts, d.refreshed_at || "尚未拉取", !!impactHosts, "#/intel", "ok") +
        "</div>" +
        '<div class="toolbar">' +
          '<button type="button" class="primary" id="intel-refresh">立即拉取情报</button>' +
          '<span class="muted">范围：services.yaml ' +
            ((d.scope && d.scope.services) || 0) + " 个企业常用组件。来源：Exploit-DB 标题、Reddit、安全媒体、CISA KEV" +
            (settings.x && settings.x.bearer_set ? "、X" : "（X 需配置 Bearer）") +
            "。不下载利用代码。</span>" +
        "</div>" +
        ((d.last_errors || []).length
          ? '<p class="muted">部分源不可达：' + esc((d.last_errors || []).slice(0, 3).join("；")) + "</p>"
          : "") +
        intelTable(d.items) +
        '<article class="card" style="margin-top:16px">' +
          '<div class="card-head"><div><h3>扫描任务</h3><p class="muted">情报入库后生成，必须管理员授权才会采集或复扫</p></div></div>' +
          scanTaskTable(tasks.items) +
        "</article>" +
        notifySettingsCard(settings);
      var refresh = document.getElementById("intel-refresh");
      if (refresh) refresh.onclick = function () {
        refresh.disabled = true;
        refresh.textContent = "拉取中…";
        apiSend("POST", "/api/intel/refresh", {}).then(function (j) {
          toast("已汇聚 " + (j.hot || 0) + " 条高热情报，新触发 " + (j.promoted || 0) + " 条");
          route();
          pollInbox(true);
        }).catch(function (err) {
          toast(err.message);
          refresh.disabled = false;
          refresh.textContent = "立即拉取情报";
        });
      };
      bindNotifySettings(settings);
      if (focus) openIntel(focus);
    }).catch(showError);
  }

  function intelTable(items) {
    if (!items || !items.length) {
      return '<div class="empty">还没有高危情报。点击「立即拉取情报」。覆盖漏洞、供应链和安全事件；漏洞仍只对 services.yaml 里的企业组件。</div>';
    }
    return '<div class="table-wrap"><table><thead><tr>' +
      "<th>热度</th><th>类型</th><th>情报</th><th>来源</th><th>影响面</th><th>扫描</th><th></th>" +
      "</tr></thead><tbody>" + items.map(function (it) {
        var task = it.scan_task || {};
        var impact = it.impact || {};
        return "<tr>" +
          "<td>" + (it.heat || 0) + heatBar(it.heat) + "</td>" +
          "<td>" + eventKindLabel(it.event_kind) + "</td>" +
          '<td class="clickable" data-intel-open="' + it.id + '"><div class="issue-name">' +
            esc(it.title) + "</div><div class='muted'>" + esc(it.cve || "暂无 CVE") + " · " +
            esc((it.components || []).slice(0, 3).join(" / ") || "通用组件") + "</div></td>" +
          "<td>" + (it.source_count || (it.sources || []).length) + " 源" +
            '<div class="muted">' + esc((it.sources || []).map(function (s) { return s.name; }).slice(0, 3).join("、")) + "</div></td>" +
          "<td>" + (impact.hosts || 0) + " 台" +
            (impact.public_hosts ? '<div class="muted">公网 ' + impact.public_hosts + "</div>" : "") + "</td>" +
          "<td>" + scanStatus(task.status) + "</td>" +
          '<td class="row-actions">' +
            (task.status === "pending_auth"
              ? '<button type="button" class="primary" data-auth-open="' + task.id + '">授权扫描</button>'
              : '<button type="button" class="ghost" data-intel-open="' + it.id + '">详情</button>') +
          "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }

  function scanTaskTable(items) {
    if (!items || !items.length) return '<div class="empty">暂无扫描任务</div>';
    return '<div class="table-wrap"><table><thead><tr>' +
      "<th>任务</th><th>状态</th><th>创建</th><th></th></tr></thead><tbody>" +
      items.map(function (it) {
        return "<tr>" +
          "<td><div class='issue-name'>" + esc(it.title) + "</div><div class='muted'>" + esc(it.reason || "") + "</div></td>" +
          "<td>" + scanStatus(it.status) + "</td>" +
          "<td class='muted'>" + esc(it.created_at || "") + "</td>" +
          '<td class="row-actions">' +
            (it.status === "pending_auth"
              ? '<button type="button" class="primary" data-auth-open="' + it.id + '">授权</button>' +
                '<button type="button" class="ghost" data-auth-reject="' + it.id + '">拒绝</button>'
              : "") +
          "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }

  function notifySettingsCard(s) {
    s = s || {};
    function chan(name, title, fields) {
      var cfg = s[name] || {};
      return '<div class="card" style="margin:0">' +
        '<div class="chan-head"><strong>' + title + "</strong>" +
          '<label class="muted"><input type="checkbox" data-ch="' + name + '.enabled"' +
            (cfg.enabled ? " checked" : "") + "> 启用</label></div>" +
        '<div class="notify-grid">' + fields.map(function (f) {
          return '<div class="field"><label>' + esc(f.label) + "</label>" +
            '<input ' + (f.type === "password" ? 'type="password"' : 'type="text"') +
            ' data-ch="' + name + "." + f.key + '" value="' + esc(cfg[f.key] || "") +
            '" placeholder="' + esc(f.ph || "") + '"></div>';
        }).join("") + "</div>" +
        '<div class="toolbar" style="margin-top:8px">' +
          '<button type="button" class="ghost" data-test-ch="' + name + '">发送测试</button>' +
        "</div></div>";
    }
    return '<article class="card" style="margin-top:16px">' +
      '<div class="card-head"><div><h3>告警通道</h3><p class="muted">站内信始终写入。外发通道按需启用，密钥只保存在本机 SQLite。</p></div></div>' +
      '<div class="notify-grid" style="margin-bottom:12px">' +
        '<div class="field"><label>轮询间隔（分钟）</label><input data-ch="poll_minutes" value="' + esc(s.poll_minutes || 15) + '"></div>' +
        '<div class="field"><label>热度门槛</label><input data-ch="heat_threshold" value="' + esc(s.heat_threshold || 58) + '"></div>' +
        '<div class="field"><label>最多保留条数</label><input data-ch="max_hot" value="' + esc(s.max_hot || 8) + '"></div>' +
        '<div class="field"><label>X Bearer（可选）</label><input type="password" data-ch="x.bearer" value="' + esc((s.x && s.x.bearer) || "") + '" placeholder="留空则跳过 X 搜索"></div>' +
      "</div>" +
      chan("dingtalk", "钉钉", [
        { key: "webhook", label: "Webhook", ph: "https://oapi.dingtalk.com/robot/send?access_token=..." },
        { key: "secret", label: "加签密钥", ph: "可选 SEC..." }
      ]) +
      '<div style="height:10px"></div>' +
      chan("wecom", "企业微信", [{ key: "webhook", label: "Webhook", ph: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..." }]) +
      '<div style="height:10px"></div>' +
      chan("feishu", "飞书", [{ key: "webhook", label: "Webhook", ph: "https://open.feishu.cn/open-apis/bot/v2/hook/..." }]) +
      '<div style="height:10px"></div>' +
      chan("email", "邮件", [
        { key: "smtp_host", label: "SMTP 主机" },
        { key: "smtp_port", label: "端口", ph: "465" },
        { key: "user", label: "账号" },
        { key: "password", label: "密码", type: "password" },
        { key: "from", label: "发件人" },
        { key: "to", label: "收件人（逗号分隔）" }
      ]) +
      '<div style="height:10px"></div>' +
      chan("sms", "短信网关", [
        { key: "url", label: "HTTP 地址", ph: "你们的短信网关，POST {phones,text}" },
        { key: "phones", label: "手机号" }
      ]) +
      '<div class="toolbar" style="margin-top:12px">' +
        '<button type="button" class="primary" id="notify-save">保存告警配置</button>' +
        '<button type="button" class="ghost" data-test-ch="inbox">测试站内信</button>' +
      "</div></article>";
  }

  function collectNotifyForm() {
    var body = {};
    document.querySelectorAll("[data-ch]").forEach(function (el) {
      var path = el.getAttribute("data-ch").split(".");
      var val = el.type === "checkbox" ? !!el.checked : el.value;
      if (path.length === 1) body[path[0]] = val;
      else {
        body[path[0]] = body[path[0]] || {};
        body[path[0]][path[1]] = val;
      }
    });
    return body;
  }

  function bindNotifySettings() {
    var save = document.getElementById("notify-save");
    if (save) save.onclick = function () {
      apiSend("POST", "/api/settings/notify", collectNotifyForm()).then(function () {
        toast("告警配置已保存");
      }).catch(function (err) { toast(err.message); });
    };
  }

  function openIntel(id) {
    drawer.classList.remove("is-ledger");
    drawer.classList.add("is-intel");
    document.getElementById("drawer-title").textContent = "情报详情";
    document.getElementById("drawer-sub").textContent = "正在整理原理、影响范围与处置建议…";
    document.getElementById("drawer-body").innerHTML = "<p class='muted'>加载中…</p>";
    drawer.hidden = false;
    api("/api/intel/" + id).then(function (it) {
      var task = it.scan_task || {};
      var actions = "";
      if (task.status === "pending_auth") {
        actions = '<button type="button" class="primary" data-auth-open="' + task.id + '">授权扫描</button>' +
          '<button type="button" class="ghost" data-auth-reject="' + task.id + '">拒绝</button>';
      }
      document.getElementById("drawer-title").textContent = it.cve || "高危情报";
      document.getElementById("drawer-sub").textContent =
        eventKindLabel(it.event_kind) + " · 热度 " + (it.heat || 0) + " · " + (it.severity || "");
      document.getElementById("drawer-body").innerHTML =
        "<p><strong>" + esc(it.title) + "</strong></p>" +
        heatBar(it.heat) + sourcePills(it.sources) +
        intelBriefHtml(it) +
        (task.id ? '<p class="muted" style="margin-top:10px">扫描任务 #' + task.id + " " + scanStatus(task.status) + "</p>" : "") +
        (task.result && task.result.log ? '<pre class="muted" style="white-space:pre-wrap">' + esc(task.result.log) + "</pre>" : "") +
        '<div class="toolbar" style="margin-top:12px">' + actions +
          '<button type="button" class="ghost" data-intel-dismiss="' + it.id + '">忽略此情报</button></div>';
    }).catch(function (err) { toast(err.message); });
  }

  function renderFix() {
    setHead("漏洞治理", "扫描当前快照，按优先级处置，对可修项一键修复并可回滚");
    var params = new URLSearchParams(location.hash.split("?")[1] || "");
    var type = params.get("type") || "";
    var scan = params.get("scan") || "";
    var status = params.get("status") || "unfixed";
    var band = params.get("band") || "";
    var fp = params.get("fp") || "";
    var fixable = params.get("fixable") || "";
    var q = params.get("q") || "";
    var field = params.get("field") || "all";
    var page = params.get("page") || "1";
    var keep = { type: type, scan: scan, status: status, band: band, fp: fp, fixable: fixable, q: q, field: field === "all" ? "" : field };
    view.innerHTML = "<p class='muted'>加载中…</p>";
    var qs = "type=" + encodeURIComponent(type) +
      "&scan=" + encodeURIComponent(scan) +
      "&status=" + encodeURIComponent(status) +
      "&band=" + encodeURIComponent(band) +
      "&fp=" + encodeURIComponent(fp) +
      "&fixable=" + encodeURIComponent(fixable) +
      "&q=" + encodeURIComponent(q) +
      "&field=" + encodeURIComponent(field) +
      "&page=" + encodeURIComponent(page);
    api("/api/vulns?" + qs).then(function (d) {
      var ov = d.overview || {};
      var tabExtra = { scan: scan, status: status, band: band, fp: fp, fixable: fixable, q: q };
      view.innerHTML =
        '<div class="kpis" style="margin-bottom:12px">' +
          kpi("未修复", ov.unfixed || 0, (ov.hosts || 0) + " 台主机", !!(ov.unfixed),
            "#/fix" + hashQuery({ status: "unfixed" }), "risk") +
          kpi("紧急", ov.urgent || 0, "公网 / 在野利用 / 可 RCE 加权", !!(ov.urgent),
            "#/fix" + hashQuery({ status: "unfixed", band: "紧急" }), "hot") +
          kpi("可一键修复", ov.fixable || 0, "Linux / Windows / Web-CMS 且有发行版软件包", false,
            "#/fix" + hashQuery({ status: "unfixed", fixable: "1" }), "ok") +
          kpi("待核实误报", ov.false_positive || 0, "未在跑、无监听、非公网", false,
            "#/fix" + hashQuery({ status: "unfixed", fp: "1" }), "warn") +
        "</div>" +
        '<div class="tabs">' +
          '<a class="tab' + (!type ? " on" : "") + '" href="#/fix' + hashQuery(tabExtra) + '">全部</a>' +
          (d.types || []).map(function (t) {
            return '<a class="tab' + (type === t.id ? " on" : "") + '" href="#/fix' +
              hashQuery(Object.assign({}, tabExtra, { type: t.id })) + '">' +
              esc(t.label) + " " + t.count + "</a>";
          }).join("") +
        "</div>" +
        '<div class="toolbar">' +
          '<a class="chip' + (!scan ? " on" : "") + '" href="#/fix' + hashQuery(Object.assign({}, keep, { scan: "" })) + '">全部扫描面</a>' +
          (d.scan_counts || []).map(function (s) {
            return '<a class="chip' + (scan === s.id ? " on" : "") + '" href="#/fix' +
              hashQuery(Object.assign({}, keep, { scan: s.id })) + '">' +
              esc(s.label) + " · " + s.count + "</a>";
          }).join("") +
          '<span style="flex:1"></span>' +
          '<button type="button" class="ghost" id="vuln-rescan">重新扫描</button>' +
        "</div>" +
        '<div class="toolbar">' +
          [{ id: "紧急" }, { id: "高" }, { id: "中" }, { id: "低" }].map(function (b, i) {
            var n = ((d.band_counts || [])[i] || {}).count || 0;
            return '<a class="chip' + (band === b.id ? " on" : "") + '" href="#/fix' +
              hashQuery(Object.assign({}, keep, { band: b.id })) + '">' +
              b.id + " · " + n + "</a>";
          }).join("") +
          '<a class="chip' + (fp === "0" ? " on" : "") + '" href="#/fix' +
            hashQuery(Object.assign({}, keep, { fp: "0" })) + '">排除疑似误报</a>' +
          '<a class="chip' + (fp === "1" ? " on" : "") + '" href="#/fix' +
            hashQuery(Object.assign({}, keep, { fp: "1" })) + '">只看疑似误报</a>' +
          '<a class="chip' + (status === "unfixed" ? " on" : "") + '" href="#/fix' +
            hashQuery(Object.assign({}, keep, { status: "unfixed" })) + '">待处理</a>' +
          '<a class="chip' + (status === "fixed" ? " on" : "") + '" href="#/fix' +
            hashQuery(Object.assign({}, keep, { status: "fixed" })) + '">已修复</a>' +
          '<a class="chip' + (status === "all" ? " on" : "") + '" href="#/fix' +
            hashQuery(Object.assign({}, keep, { status: "all" })) + '">全部状态</a>' +
          '<a class="chip' + (fixable === "1" ? " on" : "") + '" href="#/fix' +
            hashQuery(Object.assign({}, keep, { fixable: fixable === "1" ? "" : "1" })) + '">可一键修复</a>' +
        "</div>" +
        fieldSearch("/fix", [
          { id: "all", label: "全部字段" },
          { id: "cve", label: "CVE / 名称" },
          { id: "name", label: "组件" },
          { id: "version", label: "版本" },
          { id: "ip", label: "IP" },
          { id: "hostname", label: "主机名" }
        ], params, { type: type, scan: scan, status: status, band: band, fp: fp, fixable: fixable }) +
        '<div class="batch-bar" id="vuln-batch">' +
          '<label><input type="checkbox" id="vuln-check-all"> 全选本页</label>' +
          '<span id="vuln-picked">已选 0</span>' +
          '<button type="button" class="primary" id="vuln-batch-fix">一键批量修复</button>' +
          '<button type="button" class="ghost" id="vuln-batch-rollback">回滚所选</button>' +
          '<button type="button" class="ghost" id="vuln-batch-ignore">忽略所选</button>' +
          '<span class="muted">仅 Linux 软件漏洞 / Windows / Web-CMS 且有发行版包的项会经 Ansible 下发。修复前会记包版本，可在修复按钮旁回滚。</span>' +
        "</div>" +
        vulnTable(d.items) +
        pager("#/fix", d, keep);
      bindVulnPage();
    }).catch(showError);
  }
  function vulnTable(items) {
    if (!items || !items.length) {
      return '<div class="empty">这一页没有漏洞。上报含 openssl / log4j / 过旧数据库等组件后会出现在这里。</div>';
    }
    return '<div class="table-wrap"><table><thead><tr>' +
      "<th></th><th>优先级</th><th>严重度</th><th>漏洞</th><th>扫描面</th><th>资产</th><th>利用</th><th>状态</th><th>修复时间</th><th></th>" +
      "</tr></thead><tbody>" + items.map(function (it) {
        var fixBtn = it.fixable
          ? '<button type="button" class="primary" data-vuln-fix="' + esc(it.rule_id) + '">修复</button>'
          : '<button type="button" class="ghost" data-vuln-open="' + esc(it.rule_id) + '">建议</button>';
        var rbBtn = it.rollback_job_id
          ? '<button type="button" class="ghost" data-vuln-rollback="' + it.rollback_job_id + '"' +
            (it.kernel_warning ? ' data-kernel="1"' : "") + ">回滚</button>"
          : "";
        return "<tr>" +
          '<td><input type="checkbox" data-rule="' + esc(it.rule_id) + '"' +
            (it.rollback_job_id ? ' data-rollback="' + it.rollback_job_id + '"' : "") +
            (it.kernel_warning ? ' data-kernel="1"' : "") + "></td>" +
          "<td>" + prioPill(it.band) + '<div class="muted">' + (it.score || 0) + "</div></td>" +
          "<td>" + sevPill(it.severity) + "</td>" +
          '<td class="clickable" data-vuln-open="' + esc(it.rule_id) + '"><div class="issue-name">' +
            esc(it.title) + "</div><div class='muted'>" + esc(it.cve || it.rule_id) + "</div></td>" +
          "<td>" + esc(it.scan_label || it.scan_type) + "</td>" +
          "<td>" + (it.unfixed || it.hosts || 0) + " 台" +
            (it.public_hosts ? '<div class="muted">公网 ' + it.public_hosts + "</div>" : "") + "</td>" +
          "<td>" + (it.known_exploit ? '<span class="chip risk">在野利用</span>' : '<span class="muted">未见利用标记</span>') + "</td>" +
          "<td>" + vulnStatus(it.status, it.false_positive && it.false_positive === it.hosts) + "</td>" +
          "<td class='muted'>" + esc(fmtTime(it.fixed_at)) + "</td>" +
          "<td class='row-actions'>" + fixBtn + rbBtn + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }
  function runRollbackJobs(jobIds, kernel) {
    var seen = {};
    jobIds = (jobIds || []).filter(function (id) {
      id = String(id || "");
      if (!id || seen[id]) return false;
      seen[id] = true;
      return true;
    });
    if (!jobIds.length) { toast("没有可回滚的修复（需先成功一键修复并保留包版本）"); return; }
    var msg = "将把软件包降回修复前版本（不是云盘快照），漏洞可能重新出现。";
    if (kernel) msg += " 含内核包，回滚后可能需要重启。";
    if (!confirm(msg + " 继续？")) return;
    var chain = Promise.resolve();
    var n = 0;
    jobIds.forEach(function (id) {
      chain = chain.then(function () {
        return apiSend("POST", "/api/vulns/rollback", { job_id: parseInt(id, 10) }).then(function () { n += 1; });
      });
    });
    chain.then(function () {
      toast("已回滚 " + n + " 项");
      route();
    }).catch(function (err) { toast(err.message); });
  }
  function bindVulnPage() {
    function picked() {
      return Array.prototype.map.call(document.querySelectorAll("input[data-rule]:checked"), function (el) {
        return el.getAttribute("data-rule");
      });
    }
    function refreshCount() {
      var n = document.getElementById("vuln-picked");
      if (n) n.textContent = "已选 " + picked().length;
    }
    var all = document.getElementById("vuln-check-all");
    if (all) all.onchange = function () {
      document.querySelectorAll("input[data-rule]").forEach(function (el) { el.checked = all.checked; });
      refreshCount();
    };
    document.querySelectorAll("input[data-rule]").forEach(function (el) {
      el.onchange = refreshCount;
    });
    function runFix(ruleIds, ignore) {
      if (!ruleIds.length) { toast("请先勾选漏洞"); return; }
      var msg = ignore
        ? "忽略所选漏洞？仅从待处理列表拿掉，不会改主机。"
        : "将对 Ansible 已纳管且该漏洞可自动修复的主机下发补丁（yum/dnf/apt）。生产环境请在变更窗口执行。继续？";
      if (!confirm(msg)) return;
      var path = ignore ? "/api/vulns/ignore" : "/api/vulns/fix";
      apiSend("POST", path, { rule_ids: ruleIds }).then(function (j) {
        if (ignore) toast("已忽略 " + (j.ignored || 0) + " 项");
        else {
          var skip = (j.skipped || []).length;
          toast("修复任务 " + (j.status || "ok") + " · 下发 " + (j.patched || []).length + (skip ? " · 跳过 " + skip : ""));
        }
        route();
      }).catch(function (err) { toast(err.message); });
    }
    var batchFix = document.getElementById("vuln-batch-fix");
    var batchIgnore = document.getElementById("vuln-batch-ignore");
    var batchRollback = document.getElementById("vuln-batch-rollback");
    if (batchFix) batchFix.onclick = function () { runFix(picked(), false); };
    if (batchIgnore) batchIgnore.onclick = function () { runFix(picked(), true); };
    if (batchRollback) batchRollback.onclick = function () {
      var jobIds = [];
      var kernel = false;
      var seen = {};
      document.querySelectorAll("input[data-rule]:checked").forEach(function (el) {
        var id = el.getAttribute("data-rollback");
        if (!id || seen[id]) return;
        seen[id] = true;
        jobIds.push(id);
        if (el.getAttribute("data-kernel") === "1") kernel = true;
      });
      runRollbackJobs(jobIds, kernel);
    };
    var rescan = document.getElementById("vuln-rescan");
    if (rescan) rescan.onclick = function () {
      rescan.disabled = true;
      apiSend("POST", "/api/vulns/scan", {}).then(function () {
        toast("已按当前快照重算漏洞");
        route();
      }).catch(function (err) { toast(err.message); rescan.disabled = false; });
    };
  }
  function openVuln(ruleId) {
    api("/api/vulns/" + encodeURIComponent(ruleId) + "?status=all").then(function (d) {
      $("#drawer-title").textContent = d.title;
      $("#drawer-sub").textContent = (d.cve || d.rule_id) + " · " + (d.hosts || 0) + " 台";
      var a = d.analysis || {};
      var hosts = (d.items || []).map(function (h) {
        return "<tr><td><input type='checkbox' data-hit='" + h.id + "'" +
          (h.status === "fixed" || h.status === "ignored" ? " disabled" : "") + "></td>" +
          "<td class='mono clickable' data-host='" + h.host_id + "'>" + esc(h.ip || "-") +
          "<div class='muted'>" + esc(h.hostname) + "</div></td>" +
          "<td>" + esc(h.os_family) + "</td><td class='mono'>" + esc(h.name) + " " + esc(h.version || "") + "</td>" +
          "<td>" + (h.public ? "公网" : "内网") + (h.listen ? " · 监听" : "") + "</td>" +
          "<td>" + vulnStatus(h.status, h.false_positive) + "</td>" +
          "<td class='muted'>" + esc(fmtTime(h.resolved_at)) + "</td>" +
          "<td>" + prioPill(h.band) + "</td></tr>";
      }).join("");
      $("#drawer-body").innerHTML =
        '<div class="kv">' +
          "<b>类型</b><span>" + esc(d.vuln_type_label) + " · " + esc(d.scan_label) + "</span>" +
          "<b>严重度</b><span>" + sevPill(d.severity) + (d.known_exploit ? " 在野利用" : "") + "</span>" +
          "<b>处理时限</b><span>" + esc(a.urgency || "") + "</span>" +
          "<b>修复时间</b><span>" + esc(fmtTime(d.fixed_at)) + "</span>" +
          "<b>一键修复</b><span>" + (d.fixable ? "支持（需 Ansible 覆盖该主机）" : "不支持，按建议手动修") + "</span>" +
        "</div>" +
        '<article class="card"><h3>影响与破坏范围</h3><p>' + esc(a.summary || "") +
          "</p><p>" + esc(a.blast_radius || "") + "</p></article>" +
        '<article class="card" style="margin-top:12px"><h3>修复建议</h3><pre class="code">' +
          esc(d.advice || "") + "</pre>" +
          (d.fixable || d.rollback_job_id ? '<div class="form-actions">' +
          (d.fixable ? '<button type="button" class="primary" id="drawer-fix-all">一键修复全部未处理主机</button>' : "") +
          (d.rollback_job_id
            ? '<button type="button" class="ghost" id="drawer-rollback"' +
              (d.kernel_warning ? ' data-kernel="1"' : "") +
              ' data-vuln-rollback="' + d.rollback_job_id + '">回滚</button>'
            : "") +
          "</div>" : "") +
        "</article>" +
        '<article class="card" style="margin-top:12px"><h3>受影响资产</h3>' +
          '<div class="table-wrap"><table><thead><tr><th></th><th>主机</th><th>OS</th><th>组件</th><th>暴露</th><th>状态</th><th>修复时间</th><th>优先级</th></tr></thead><tbody>' +
          (hosts || "<tr><td colspan='8' class='muted'>无</td></tr>") +
          "</tbody></table></div>" +
          '<div class="form-actions"><button type="button" class="primary" id="drawer-fix-picked">修复勾选主机</button>' +
          '<button type="button" class="ghost" id="drawer-ignore-picked">忽略勾选</button></div></article>';
      drawer.hidden = false;
      var fixAll = $("#drawer-fix-all");
      if (fixAll) fixAll.onclick = function () {
        if (!confirm("对该漏洞下全部未处理主机尝试一键修复？")) return;
        apiSend("POST", "/api/vulns/fix", { rule_ids: [ruleId] }).then(function (j) {
          toast("任务 " + (j.status || "ok"));
          closeDrawer(); route();
        }).catch(function (err) { toast(err.message); });
      };
      function pickedHits() {
        return Array.prototype.map.call(document.querySelectorAll("#drawer-body input[data-hit]:checked"), function (el) {
          return parseInt(el.getAttribute("data-hit"), 10);
        });
      }
      $("#drawer-fix-picked").onclick = function () {
        var ids = pickedHits();
        if (!ids.length) { toast("请勾选主机"); return; }
        if (!confirm("对勾选主机下发补丁？")) return;
        apiSend("POST", "/api/vulns/fix", { hit_ids: ids }).then(function (j) {
          toast("任务 " + (j.status || "ok"));
          closeDrawer(); route();
        }).catch(function (err) { toast(err.message); });
      };
      $("#drawer-ignore-picked").onclick = function () {
        var ids = pickedHits();
        if (!ids.length) { toast("请勾选主机"); return; }
        apiSend("POST", "/api/vulns/ignore", { hit_ids: ids }).then(function () {
          toast("已忽略"); closeDrawer(); route();
        }).catch(function (err) { toast(err.message); });
      };
    }).catch(function (err) { toast(err.message); });
  }

  function renderDefend() {
    setHead("检测和阻止", "运行时发现真实利用，并拦截横向移动");
    view.innerHTML = "<p class='muted'>加载中…</p>";
    api("/api/overview").then(function (d) {
      view.innerHTML =
        '<div class="grid-2">' +
          '<article class="card coming"><div class="mod-kicker">Detect and block</div>' +
            "<h3>用运行时上下文拦住正在发生的攻击</h3>" +
            "<p>对齐 Wiz：eBPF 运行时传感器 + 云 / SaaS 日志 + 应用与代码上下文，用来检测真实利用、阻断横向移动，并带着血缘做调查。</p>" +
            "<ul><li>Detect and block exploitation attempts</li>" +
            "<li>Block lateral movement in progress</li>" +
            "<li>Investigate with full contextual lineage</li></ul>" +
            "<p>当前采集端只上报资产快照，没有进程、网络、文件的运行时事件，因此不能检测或拦截。</p>" +
            "<p>要打开这一层，还缺：</p>" +
            "<ul><li>主机 / 容器运行时探针（eBPF 或等效）</li>" +
            "<li>云审计日志与网络流</li><li>与安全图谱的关联，才能判断一次行为是否在攻击路径上</li></ul>" +
          "</article>" +
          '<article class="card"><h3>防护控制</h3>' +
            '<div class="table-wrap"><table><thead><tr><th>Control</th><th>Status</th><th>Signal</th></tr></thead><tbody>' +
            "<tr><td>Attack surface snapshot</td><td><span class='chip ok'>Live</span></td><td>" +
            d.hosts + " 资源 / " + d.risk + " issues</td></tr>" +
            "<tr><td>Runtime sensor (eBPF)</td><td class='muted'>Not connected</td><td class='muted'>无进程 / 网络事件</td></tr>" +
            "<tr><td>Exploit prevention</td><td class='muted'>Off</td><td class='muted'>无法拦截</td></tr>" +
            "<tr><td>Lateral movement block</td><td class='muted'>Off</td><td class='muted'>需要身份与网络边</td></tr>" +
            "</tbody></table></div>" +
            '<p class="muted" style="margin-top:12px">传感器接入见 <a href="#/sensors">连接器</a>。</p>' +
          "</article>" +
        "</div>";
    }).catch(showError);
  }

  function renderSensors() {
    setHead("连接器", "原有采集端 / 文件接入仍可用，并新增 API、Ansible SSH");
    view.innerHTML = "<p class='muted'>加载中…</p>";
    Promise.all([api("/api/connectors"), api("/api/overview")]).then(function (pair) {
      var items = pair[0].items || [];
      var ov = pair[1];
      var connected = !!ov.last_ingest;
      view.innerHTML =
        '<article class="card" style="margin-bottom:14px"><h3>原有接入（保留）</h3>' +
          '<p class="muted">采集脚本直报、控制台拖入 CSV / JSON、curl 上传，都不需要 API 令牌。</p>' +
          '<div class="table-wrap"><table><thead><tr>' +
          "<th>Connector</th><th>Type</th><th>Status</th><th>Last scan</th><th></th>" +
          "</tr></thead><tbody>" +
          "<tr><td><strong>Host collector</strong><div class='muted'>collect_server_info_v1.6.2_20261119.py / collect-linux-amd64_v1.6.2_20261119 · 文件导入</div></td>" +
          "<td>Agent / Upload</td><td>" +
          (connected ? "<span class='chip ok'>Connected</span>" : "<span class='muted'>Disconnected</span>") +
          "</td><td class='muted'>" + esc(connected ? ov.last_ingest.created_at : "—") +
          "</td><td><a class='chip' href='#/ingest'>打开接入</a> <a class='chip' href='/server_info_template.csv'>下载模板</a></td></tr>" +
          "</tbody></table></div>" +
          '<pre class="code" style="margin-top:12px">python3 collect_server_info_v1.6.2_20261119.py --submit http://' +
            location.host + "/api/ingest</pre>" +
        "</article>" +
        '<div class="grid-2">' +
          '<article class="card"><h3>新增：API 连接器</h3>' +
            '<p class="muted">可选。Push 发令牌给采集端；Pull 从你们自己的资产 HTTP 接口拉 JSON / CSV。不替代上面的直报。</p>' +
            '<form id="form-api">' +
              '<label class="field">名称<input name="name" required placeholder="例如 生产采集 API" /></label>' +
              '<label class="field">模式<select name="mode"><option value="push">Push（带令牌上报）</option>' +
                '<option value="pull">Pull（平台拉取）</option></select></label>' +
              '<label class="field">Pull URL<input name="pull_url" placeholder="https://inventory.example.com/api/assets" /></label>' +
              '<label class="field">Pull Token（可选）<input name="pull_token" type="password" autocomplete="off" /></label>' +
              '<div class="form-actions"><button class="primary" type="submit">创建 API 连接器</button></div>' +
              '<div id="api-token-msg"></div>' +
            "</form></article>" +
          '<article class="card"><h3>新增：Ansible SSH 连接器</h3>' +
            '<p class="muted">可选。平台经 SSH 到你填的纳管主机跑采集。需要本机已装 ansible。</p>' +
            '<form id="form-ansible">' +
              '<label class="field">名称<input name="name" required placeholder="例如 机房 Linux" /></label>' +
              '<label class="field">主机列表（每行一台，可带 :端口）<textarea name="hosts" required placeholder="192.168.1.10\napp-01.internal:22"></textarea></label>' +
              '<label class="field">SSH 用户<input name="ssh_user" required placeholder="root 或 ops" /></label>' +
              '<label class="field">SSH 端口<input name="ssh_port" value="22" /></label>' +
              '<label class="field">私钥路径（平台机本地）<input name="ssh_key_path" placeholder="/home/ops/.ssh/id_rsa" /></label>' +
              '<label class="field">或粘贴私钥<textarea name="ssh_key" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label>' +
              '<label class="field">或 SSH 密码<input name="ssh_password" type="password" autocomplete="new-password" /></label>' +
              '<label class="field">远端 Python<input name="python" value="python3" /></label>' +
              '<label class="field"><span><input name="become" type="checkbox" /> become / sudo</span></label>' +
              '<div class="form-actions"><button class="primary" type="submit">创建 Ansible 连接器</button></div>' +
            "</form></article>" +
        "</div>" +
        '<h3 class="card" style="margin:14px 0 8px;border:0;box-shadow:none;padding:0;background:transparent">已添加的 API / Ansible 连接器</h3>' +
        '<div class="table-wrap"><table><thead><tr>' +
        "<th>Connector</th><th>Type</th><th>Status</th><th>Last scan</th><th></th>" +
        "</tr></thead><tbody>" +
        (items.length ? items.map(connectorRow).join("") : "<tr><td colspan='5' class='muted'>尚未添加 API 或 Ansible SSH。原有 Host collector 仍可用。</td></tr>") +
        "</tbody></table></div>" +
        '<p class="muted" style="margin-top:14px">Runtime sensor、Code / SCM 仍为后续能力，未接入。</p>' +
        (ov.last_ingest ? '<p class="muted">最近一次接入 ' +
          esc(ov.last_ingest.created_at) + " · " + esc(ov.last_ingest.source) + "</p>" : "");
      bindConnectorForms();
    }).catch(showError);
  }

  function connectorRow(it) {
    var kind = it.kind === "ansible_ssh" ? "Ansible SSH" : "API";
    var extra = it.kind === "api"
      ? (it.config.mode === "pull" ? "Pull" : "Push") + (it.token_suffix ? " · …" + it.token_suffix : "")
      : (it.host_count || 0) + " hosts";
    var st = it.status === "connected"
      ? "<span class='chip ok'>Connected</span>"
      : (it.status === "error" ? "<span class='chip risk'>Error</span>" : "<span class='muted'>" + esc(it.status) + "</span>");
    return "<tr><td><strong>" + esc(it.name) + "</strong><div class='muted'>" + esc(extra) +
      (it.last_error ? " · " + esc(it.last_error).slice(0, 80) : "") +
      "</div></td><td>" + kind + "</td><td>" + st + "</td><td class='muted'>" +
      esc(it.last_ok_at || it.last_run_at || "—") + "</td><td class='row-actions'>" +
      "<button class='ghost' data-conn-act='test' data-conn-id='" + it.id + "'>测试</button>" +
      "<button class='ghost' data-conn-act='run' data-conn-id='" + it.id + "'>扫描</button>" +
      "<button class='danger' data-conn-act='del' data-conn-id='" + it.id + "'>删除</button>" +
      "</td></tr>";
  }

  function bindConnectorForms() {
    var apiForm = $("#form-api");
    var ansForm = $("#form-ansible");
    if (apiForm) apiForm.onsubmit = function (e) {
      e.preventDefault();
      var fd = apiForm;
      apiSend("POST", "/api/connectors", {
        kind: "api",
        name: fd.name.value,
        config: { mode: fd.mode.value, pull_url: fd.pull_url.value },
        secret: { pull_token: fd.pull_token.value }
      }).then(function (j) {
        var box = $("#api-token-msg");
        if (j.item && j.item.token) {
          box.innerHTML = '<div class="token-box">请立即保存令牌（只显示一次）：<br>' +
            esc(j.item.token) + "</div>";
        }
        toast("已创建 API 连接器");
        setTimeout(renderSensors, j.item && j.item.token ? 1800 : 0);
      }).catch(function (err) { toast(err.message); });
    };
    if (ansForm) ansForm.onsubmit = function (e) {
      e.preventDefault();
      var fd = ansForm;
      apiSend("POST", "/api/connectors", {
        kind: "ansible_ssh",
        name: fd.name.value,
        config: {
          hosts: fd.hosts.value,
          ssh_user: fd.ssh_user.value,
          ssh_port: fd.ssh_port.value || "22",
          ssh_key_path: fd.ssh_key_path.value,
          python: fd.python.value || "python3",
          become: !!(fd.become && fd.become.checked)
        },
        secret: { ssh_key: fd.ssh_key.value, ssh_password: fd.ssh_password.value }
      }).then(function () {
        toast("已创建 Ansible 连接器");
        renderSensors();
      }).catch(function (err) { toast(err.message); });
    };
  }

  function renderIngest() {
    setHead("接入", "导入采集快照或采集端直报");
    view.innerHTML =
      '<div class="grid-2">' +
        '<article class="card"><h3>Import snapshot</h3>' +
          '<p class="muted">支持采集脚本写出的 CSV，或 JSON。表头需与模板一致。</p>' +
          '<p class="muted"><a href="/server_info_template.csv">下载 CSV 模板</a>（表头与采集脚本一致；含主机 / sshd / openssl 示例行）</p>' +
          '<div class="drop" id="drop"><div>把文件拖到这里，或</div>' +
          '<label class="file"><input type="file" id="file" accept=".csv,.json,text/csv,application/json" hidden />选择文件</label></div>' +
          '<p class="muted" id="ingest-msg"></p>' +
          '<div class="field-note">' +
            "<p><strong>文件里填</strong>：本机IP、主机名、UUID、操作系统、组件类型/名称/版本、端口号、PID、主机类型等（见模板表头）。</p>" +
            "<p><strong>上传后自动算</strong>：运行中（有 PID）、风险（高危库名或类型，或未修复漏洞）、暴露面（IP+端口）、影子资产（新发现或缺 UUID/主机名）。</p>" +
            "<p><strong>文件不支持</strong>：部门、应用、环境、负责人、标签。这些在资产台账订正，再次上传不会覆盖。</p>" +
          "</div>" +
        "</article>" +
        '<article class="card"><h3>Agent push（原有，无需令牌）</h3>' +
          '<p class="muted">在目标机采集完成后直报，不必创建 API 连接器：</p>' +
          '<pre class="code">python3 collect_server_info_v1.6.2_20261119.py --submit http://' +
            location.host + '/api/ingest</pre>' +
          '<p class="muted">若使用了 API 连接器，可再加令牌：</p>' +
          '<pre class="code">python3 collect_server_info_v1.6.2_20261119.py --submit http://' +
            location.host + '/api/ingest --token &lt;API连接器令牌&gt;</pre>' +
          '<p class="muted">也可 curl 上传文件：</p>' +
          '<pre class="code">curl -F file=@server_info.csv http://' + location.host + '/api/ingest</pre>' +
        "</article>" +
      "</div>";
    var drop = $("#drop");
    var file = $("#file");
    function send(f) {
      var fd = new FormData();
      fd.append("file", f);
      $("#ingest-msg").textContent = "正在导入 " + f.name + "…";
      fetch("/api/ingest", { method: "POST", body: fd })
        .then(function (r) { return r.json(); })
        .then(function (j) {
          if (!j.ok) throw new Error(j.error || "导入失败");
          $("#ingest-msg").textContent = "已归并 " + j.hosts + " 台主机，" + j.rows + " 行。";
          toast("导入完成");
        })
        .catch(function (e) { $("#ingest-msg").textContent = e.message; });
    }
    drop.addEventListener("dragover", function (e) { e.preventDefault(); drop.classList.add("over"); });
    drop.addEventListener("dragleave", function () { drop.classList.remove("over"); });
    drop.addEventListener("drop", function (e) {
      e.preventDefault(); drop.classList.remove("over");
      if (e.dataTransfer.files[0]) send(e.dataTransfer.files[0]);
    });
    file.addEventListener("change", function () { if (file.files[0]) send(file.files[0]); });
  }

  function openHost(id) {
    Promise.all([
      api("/api/hosts/" + id),
      api("/api/departments"),
      api("/api/applications")
    ]).then(function (pack) {
      var h = pack[0];
      var depts = pack[1].items || [];
      var apps = pack[2].items || [];
      drawer.classList.add("is-ledger");
      $("#drawer-title").textContent = h.title || h.hostname || h.ip || "主机";
      $("#drawer-sub").textContent = [h.dept_name, h.app_name, h.ip, h.os_name].filter(Boolean).join(" · ");
      var kv = [
        ["主机类型", h.host_kind], ["UUID", h.uuid], ["系统架构", h.arch], ["Kernel", h.kernel], ["CPU", h.cpu],
        ["Memory", h.memory], ["IPv4", h.ipv4], ["IPv6", h.ipv6], ["MAC", h.mac],
        ["Gateway", h.gateway], ["DNS", h.dns], ["First seen", h.first_seen], ["Last seen", h.last_seen],
        ["负责人", h.owner], ["环境", h.env], ["备注", h.remark]
      ].map(function (p) {
        return "<b>" + esc(p[0]) + "</b><span>" + esc(p[1] || "-") + "</span>";
      }).join("");
      var deptOpts = '<option value="0">未分组</option>' + depts.map(function (d) {
        return '<option value="' + d.id + '"' + (Number(h.dept_id) === d.id ? " selected" : "") + ">" +
          esc(d.name) + "</option>";
      }).join("");
      var appOpts = '<option value="0">未归属应用</option>' + apps.map(function (a) {
        return '<option value="' + a.id + '"' + (Number(h.app_id) === a.id ? " selected" : "") + ">" +
          esc((a.dept_name ? a.dept_name + " / " : "") + a.name) + "</option>";
      }).join("");
      var cats = (h.categories || []).map(function (cat) {
        return '<div class="cat-block"><h3>' + esc(cat.category) + " · " + cat.items.length + "</h3>" +
          '<div class="table-wrap"><table><thead><tr><th>组件</th><th>版本</th><th>端口</th><th>标签</th><th></th></tr></thead><tbody>' +
          cat.items.map(function (c) {
            return "<tr><td>" + esc(c.title || c.name) +
              (c.running ? " <span class='muted'>运行</span>" : "") +
              (c.display_name && c.display_name !== c.name ? "<div class='muted'>" + esc(c.name) + "</div>" : "") +
              "</td><td class='mono'>" + esc(c.version || "—") + "</td><td>" + esc(c.port || "") +
              "</td><td class='tags-cell'>" + (tagPills(c.tag_list) || "<span class='muted'>—</span>") +
              "</td><td><button type='button' class='icon-btn' data-comp='" + c.id +
              "' title='编辑组件' aria-label='编辑组件'>" + ico("pencil") + "</button></td></tr>";
          }).join("") + "</tbody></table></div></div>";
      }).join("");
      $("#drawer-body").innerHTML =
        '<form class="edit-form host-meta" id="host-meta">' +
          '<div class="meta-grid">' +
            '<label class="field">显示名称<input name="display_name" value="' + esc(h.display_name || "") + '" placeholder="默认用采集主机名"></label>' +
            '<label class="field">部门 / 团队<select name="dept_id">' + deptOpts + "</select></label>" +
            '<label class="field">应用系统<select name="app_id">' + appOpts + "</select></label>" +
            '<label class="field">环境<select name="env">' +
              ["", "生产", "预发", "测试", "开发"].map(function (e) {
                return '<option value="' + esc(e) + '"' + (h.env === e ? " selected" : "") + ">" +
                  (e || "未标环境") + "</option>";
              }).join("") +
            "</select></label>" +
            '<label class="field">负责人<input name="owner" value="' + esc(h.owner || "") + '"></label>' +
            '<label class="field">标签<input name="tags" value="' + esc(h.tags || "") + '" placeholder="逗号分隔"></label>' +
          "</div>" +
          '<label class="field">备注<input name="remark" value="' + esc(h.remark || "") + '"></label>' +
          '<div class="form-actions"><button type="submit">保存</button>' +
            '<button type="button" class="text-danger" id="del-host">从台账移除</button></div>' +
        "</form>" +
        '<div class="kv">' + kv + "</div>" +
        (cats || "<div class='empty'>没有组件行</div>");
      drawer.hidden = false;
      $("#host-meta").onsubmit = function (e) {
        e.preventDefault();
        var fd = new FormData(e.target);
        var body = {};
        fd.forEach(function (v, k) { body[k] = String(v || "").trim(); });
        body.dept_id = parseInt(body.dept_id, 10) || 0;
        body.app_id = parseInt(body.app_id, 10) || 0;
        apiSend("PATCH", "/api/hosts/" + id, body).then(function () {
          toast("已订正"); openHost(id); route();
        }).catch(function (err) { toast(err.message); });
      };
      document.querySelectorAll("#drawer-body [data-comp]").forEach(function (btn) {
        btn.onclick = function (ev) {
          ev.stopPropagation();
          var cid = btn.getAttribute("data-comp");
          var comp = null;
          (h.components || []).concat(((h.categories || []).reduce(function (acc, cat) {
            return acc.concat(cat.items || []);
          }, []))).forEach(function (c) { if (String(c.id) === String(cid)) comp = c; });
          if (!comp) return;
          var name = window.prompt("订正组件显示名", comp.display_name || comp.name || "");
          if (name == null) return;
          var tags = window.prompt("组件标签（逗号分隔）", comp.tags || "");
          if (tags == null) return;
          var remark = window.prompt("组件备注", comp.remark || "");
          if (remark == null) return;
          apiSend("PATCH", "/api/components/" + cid, {
            display_name: name, tags: tags, remark: remark
          }).then(function () { toast("组件已订正"); openHost(id); })
            .catch(function (err) { toast(err.message); });
        };
      });
      $("#del-host").onclick = function () {
        if (!confirm("移除这台主机及其组件？订正信息会一并删除。")) return;
        fetch("/api/hosts/" + id, { method: "DELETE" })
          .then(function (r) { return r.json(); })
          .then(function () { closeDrawer(); route(); toast("已移除"); });
      };
    }).catch(showError);
  }

  function openSoftware(name, version) {
    var url = "/api/software/hosts?name=" + encodeURIComponent(name);
    if (version) url += "&version=" + encodeURIComponent(version);
    api(url).then(function (d) {
      var items = d.items || [];
      var vulns = d.vulns || [];
      $("#drawer-title").textContent = name;
      $("#drawer-sub").textContent = (version ? "版本 " + version + " · " : "") +
        (d.hosts || items.length) + " 台主机 · 风险 " + (d.risk_count || 0);
      var kind = d.runtime_kind || d.service_type || d.category || "";
      var kv = [
        ["名称", name], ["版本", version || "全部"], ["厂商", d.publisher],
        ["分类", kind], ["主机", d.hosts], ["安装数", d.installs],
        ["运行中", d.running], ["风险", d.risk_count]
      ].map(function (p) {
        return "<b>" + esc(p[0]) + "</b><span>" + esc(p[1] == null || p[1] === "" ? "-" : p[1]) + "</span>";
      }).join("");
      var assetTable = '<div class="table-wrap"><table><thead><tr>' +
        "<th>主机</th><th>操作系统</th><th>版本</th><th>端口</th><th>路径</th><th>状态</th><th>风险</th>" +
        "</tr></thead><tbody>" + items.map(function (h) {
          return "<tr class='clickable' data-host='" + h.id + "'><td class='mono'>" + esc(h.ip || "-") +
            "<div class='muted'>" + esc(h.hostname || "") + "</div></td><td>" + esc(h.os_name || "") +
            "</td><td class='mono'>" + esc(h.version || "-") + "</td><td>" + esc(h.port || "") +
            "</td><td class='muted'>" + esc(h.install_path || h.runtime_path || "") + "</td><td>" +
            (h.running ? "<span class='chip ok'>运行中</span>" : "<span class='muted'>已安装</span>") +
            "</td><td>" + (h.risk ? "<span class='chip risk'>1</span>" : "<span class='muted'>0</span>") +
            "</td></tr>";
        }).join("") + "</tbody></table></div>";
      var vulnHtml = !vulns.length
        ? '<div class="empty">当前名称/版本未匹配到漏洞规则。</div>'
        : vulns.map(function (v) {
            var hosts = (v.items || []).map(function (h) {
              return "<tr class='clickable' data-host='" + h.host_id + "'><td class='mono'>" +
                esc(h.ip || "-") + "<div class='muted'>" + esc(h.hostname || "") + "</div></td><td>" +
                vulnStatus(h.status, h.false_positive) + "</td><td class='mono'>" +
                esc(h.version || "-") + "</td></tr>";
            }).join("");
            return '<article class="card" style="margin-top:12px">' +
              "<h3>" + esc(v.title) + " " + sevPill(v.severity) +
              (v.known_exploit ? " <span class='chip risk'>在野利用</span>" : "") + "</h3>" +
              '<div class="kv">' +
                "<b>CVE</b><span>" + esc(v.cve || v.rule_id) + "</span>" +
                "<b>优先级</b><span>" + prioPill(v.band) + "</span>" +
                "<b>状态</b><span>" + vulnStatus(v.status) + "</span>" +
                "<b>影响主机</b><span>" + (v.unfixed || 0) + " / " + (v.hosts || 0) + "</span>" +
              "</div>" +
              "<p><strong>漏洞描述</strong></p><p>" + esc(v.description || "暂无描述") + "</p>" +
              "<p><strong>处置建议</strong></p><pre class='code'>" + esc(v.advice || "按厂商公告升级到不受影响版本。") + "</pre>" +
              (hosts ? '<div class="table-wrap" style="margin-top:10px"><table><thead><tr><th>主机</th><th>状态</th><th>版本</th></tr></thead><tbody>' +
                hosts + "</tbody></table></div>" : "") +
              "</article>";
          }).join("");
      $("#drawer-body").innerHTML =
        '<div class="kv">' + kv + "</div>" +
        '<div class="cat-block"><h3>资产分布 · ' + items.length + "</h3>" +
          (items.length ? assetTable : "<div class='empty'>没有安装记录</div>") +
        "</div>" +
        '<div class="cat-block"><h3>漏洞信息 · ' + vulns.length + "</h3>" + vulnHtml + "</div>";
      drawer.hidden = false;
    }).catch(showError);
  }

  var authTaskId = 0;
  var seenAuthIds = {};
  var lastUnread = 0;
  var promptedAuth = false;

  function closeAuth() {
    var modal = document.getElementById("auth-modal");
    if (modal) modal.hidden = true;
    authTaskId = 0;
    var ok = document.getElementById("auth-ok");
    if (ok) { ok.disabled = false; ok.textContent = "授权并扫描"; }
  }

  function openAuth(taskId) {
    api("/api/scan-tasks/" + taskId).then(function (task) {
      authTaskId = task.id;
      seenAuthIds[task.id] = 1;
      var intel = task.intel || {};
      document.getElementById("auth-title").textContent = "是否授权扫描？";
      document.getElementById("auth-sub").textContent = (intel.cve || task.title || "高危漏洞情报") +
        " · 授权后才会采集或按快照复扫";
      document.getElementById("auth-body").innerHTML =
        "<p>" + esc(task.reason || "系统已根据高危情报生成扫描任务。") + "</p>" +
        "<p><strong>" + esc(task.title) + "</strong></p>" +
        impactHtml(intel.impact || (task.scope && task.scope.impact) || {});
      document.getElementById("auth-modal").hidden = false;
    }).catch(function (err) { toast(err.message); });
  }

  function submitAuth(reject) {
    if (!authTaskId) return;
    var path = "/api/scan-tasks/" + authTaskId + "/" + (reject ? "reject" : "authorize");
    var ok = document.getElementById("auth-ok");
    var no = document.getElementById("auth-reject");
    if (ok) { ok.disabled = true; ok.textContent = reject ? "处理中…" : "扫描中…"; }
    if (no) no.disabled = true;
    apiSend("POST", path, {}).then(function (j) {
      closeAuth();
      if (no) no.disabled = false;
      if (reject) toast("已拒绝扫描");
      else {
        var impact = (((j.task || {}).result) || {}).impact || {};
        toast("扫描完成 · 影响 " + (impact.hosts || 0) + " 台 · 漏洞实例 " + (impact.vuln_hits || 0));
        location.hash = "#/fix";
      }
      pollInbox(true);
      route();
    }).catch(function (err) {
      toast(err.message);
      if (ok) { ok.disabled = false; ok.textContent = "授权并扫描"; }
      if (no) no.disabled = false;
    });
  }

  function renderInbox(items, unread) {
    var panel = document.getElementById("inbox-panel");
    if (!panel) return;
    panel.innerHTML =
      '<div class="inbox-head"><h3>站内信' + (unread ? " · " + unread : "") + "</h3>" +
        '<button type="button" class="ghost" id="inbox-allread">全部已读</button></div>' +
      ((items || []).length
        ? items.map(function (it) {
            return '<button type="button" class="inbox-item' + (it.read_at ? "" : " unread") +
              '" data-inbox-id="' + it.id +
              '" data-inbox-intel="' + (it.intel_id || "") +
              '" data-inbox-task="' + (it.scan_task_id || "") + '">' +
              "<strong>" + esc(it.title) + "</strong>" +
              '<div class="muted">' + esc((it.body || "").split("\n").slice(0, 4).join("\n")) + "</div>" +
              '<div class="muted">' + esc(it.created_at || "") + "</div></button>";
          }).join("")
        : '<p class="muted" style="padding:14px">暂无站内信。高危情报会写到这里。</p>');
    var all = document.getElementById("inbox-allread");
    if (all) all.onclick = function (e) {
      e.stopPropagation();
      apiSend("POST", "/api/notifications/read", { all: true }).then(function () {
        panel.hidden = true;
        pollInbox(true);
      });
    };
  }

  function toggleInbox() {
    var panel = document.getElementById("inbox-panel");
    if (!panel) return;
    if (!panel.hidden) { panel.hidden = true; return; }
    api("/api/notifications").then(function (d) {
      renderInbox(d.items, d.unread);
      panel.hidden = false;
    }).catch(function (err) { toast(err.message); });
  }

  function maybePromptAuth(pending) {
    if (!pending || promptedAuth) return;
    var modal = document.getElementById("auth-modal");
    if (modal && !modal.hidden) return;
    api("/api/scan-tasks?status=pending_auth&limit=5").then(function (d) {
      var item = (d.items || []).filter(function (t) { return !seenAuthIds[t.id]; })[0];
      if (item) {
        promptedAuth = true;
        openAuth(item.id);
      }
    }).catch(function () {});
  }

  function pollInbox(force) {
    api("/api/notifications/summary").then(function (s) {
      var badge = document.getElementById("inbox-badge");
      if (badge) {
        if (s.unread > 0) {
          badge.hidden = false;
          badge.textContent = s.unread > 99 ? "99+" : String(s.unread);
        } else badge.hidden = true;
      }
      var banner = document.getElementById("intel-banner");
      if (banner) {
        if (s.pending_scans > 0) {
          banner.hidden = false;
          banner.innerHTML = "<strong>待授权扫描 " + s.pending_scans +
            "</strong><span>高危情报已入库，需管理员确认后才会扫描。</span>" +
            '<span class="spacer"></span><a href="#/intel">去授权 ›</a>';
        } else banner.hidden = true;
      }
      if (s.unread > lastUnread && lastUnread >= 0 && !force) {
        toast("新的高危漏洞情报，请授权是否扫描");
      }
      lastUnread = s.unread || 0;
      if (force || s.pending_scans) maybePromptAuth(s.pending_scans);
    }).catch(function () {});
  }

  function closeDrawer() {
    drawer.hidden = true;
    drawer.classList.remove("is-ledger");
    drawer.classList.remove("is-intel");
  }
  function showError(err) {
    view.innerHTML = '<div class="card empty">' + esc(err.message || err) + "</div>";
  }

  var inboxBtn = document.getElementById("inbox-btn");
  if (inboxBtn) inboxBtn.addEventListener("click", function (e) {
    e.stopPropagation();
    toggleInbox();
  });
  var authOk = document.getElementById("auth-ok");
  var authNo = document.getElementById("auth-reject");
  if (authOk) authOk.addEventListener("click", function () { submitAuth(false); });
  if (authNo) authNo.addEventListener("click", function () { submitAuth(true); });
  document.addEventListener("click", function (e) {
    var panel = document.getElementById("inbox-panel");
    if (!panel || panel.hidden) return;
    if (e.target.closest("#inbox-panel") || e.target.closest("#inbox-btn")) return;
    panel.hidden = true;
  });

  document.getElementById("global-search").addEventListener("submit", function (e) {
    e.preventDefault();
    lastQuery = document.getElementById("q").value.trim();
    var hash = (location.hash || "#/").replace(/^#/, "");
    var cur = new URLSearchParams(hash.split("?")[1] || "");
    if (hash.indexOf("/runtime") === 0 || hash.indexOf("/services") === 0) {
      location.hash = "#/runtime" + hashQuery({ q: lastQuery, runtime: cur.get("runtime") || "" });
    } else if (hash.indexOf("/containers") === 0) {
      location.hash = "#/containers" + hashQuery({
        q: lastQuery,
        family: cur.get("family") || "",
        scope: cur.get("scope") || "",
        shadow: cur.get("shadow") || "",
        listen: cur.get("listen") || "",
        toxic: cur.get("toxic") || "",
        eol: cur.get("eol") || ""
      });
    } else if (hash.indexOf("/software") === 0) {
      location.hash = "#/software" + hashQuery({
        q: lastQuery,
        category: cur.get("category") || "",
        runtime: cur.get("runtime") || ""
      });
    } else if (hash.indexOf("/findings") === 0) {
      location.hash = "#/findings" + hashQuery({
        q: lastQuery,
        field: cur.get("field") || "",
        sev: cur.get("sev") || "",
        scope: cur.get("scope") || "",
        kind: cur.get("kind") || ""
      });
    } else if (hash.indexOf("/fix") === 0 || hash.indexOf("/vulns") === 0) {
      location.hash = "#/fix" + hashQuery({
        q: lastQuery,
        type: cur.get("type") || "",
        scan: cur.get("scan") || "",
        status: cur.get("status") || "unfixed",
        band: cur.get("band") || "",
        fp: cur.get("fp") || "",
        fixable: cur.get("fixable") || ""
      });
    } else {
      location.hash = "#/hosts" + hashQuery({
        q: lastQuery,
        family: cur.get("family") || "",
        kind: cur.get("kind") || "",
        scope: cur.get("scope") || "",
        shadow: cur.get("shadow") || "",
        listen: cur.get("listen") || "",
        toxic: cur.get("toxic") || "",
        eol: cur.get("eol") || ""
      });
    }
  });
  document.body.addEventListener("submit", function (e) {
    var form = e.target.closest ? e.target.closest(".field-search") : null;
    if (!form) return;
    e.preventDefault();
    var base = form.getAttribute("data-search-base") || "/hosts";
    var fd = new FormData(form);
    var obj = {};
    fd.forEach(function (val, key) {
      val = String(val || "").trim();
      if (val && !(key === "field" && val === "all")) obj[key] = val;
    });
    lastQuery = obj.q || "";
    var gq = document.getElementById("q");
    if (gq) gq.value = lastQuery;
    location.hash = "#" + base + hashQuery(obj);
  });
  document.body.addEventListener("click", function (e) {
    if (e.target.closest(".help-tip")) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    var act = e.target.closest("[data-conn-act]");
    if (act) {
      e.preventDefault();
      var id = act.getAttribute("data-conn-id");
      var what = act.getAttribute("data-conn-act");
      if (what === "del") {
        if (!confirm("删除这个连接器？")) return;
        apiSend("DELETE", "/api/connectors/" + id).then(function () {
          toast("已删除"); renderSensors();
        }).catch(function (err) { toast(err.message); });
        return;
      }
      act.disabled = true;
      apiSend("POST", "/api/connectors/" + id + "/" + what).then(function (j) {
        toast(what === "test" ? "测试通过" : ("已扫描 " + (j.hosts || 0) + " 台"));
        renderSensors();
      }).catch(function (err) { toast(err.message); act.disabled = false; });
      return;
    }
    var vulnOpen = e.target.closest("[data-vuln-open]");
    if (vulnOpen) {
      e.preventDefault();
      openVuln(vulnOpen.getAttribute("data-vuln-open"));
      return;
    }
    var vulnFix = e.target.closest("[data-vuln-fix]");
    if (vulnFix) {
      e.preventDefault();
      if (!confirm("对该漏洞下未处理主机尝试一键修复？应用/应急漏洞会跳过，只给出建议。")) return;
      apiSend("POST", "/api/vulns/fix", { rule_ids: [vulnFix.getAttribute("data-vuln-fix")] }).then(function (j) {
        toast("修复任务 " + (j.status || "ok") + (j.can_rollback ? " · 可回滚" : ""));
        route();
      }).catch(function (err) { toast(err.message); });
      return;
    }
    var vulnRb = e.target.closest("[data-vuln-rollback]");
    if (vulnRb) {
      e.preventDefault();
      runRollbackJobs(
        [vulnRb.getAttribute("data-vuln-rollback")],
        vulnRb.getAttribute("data-kernel") === "1"
      );
      return;
    }
    var t = e.target.closest("[data-host]");
    if (t) { openHost(t.getAttribute("data-host")); return; }
    var s = e.target.closest("[data-soft]");
    if (s) { location.hash = "#/software" + hashQuery({ q: s.getAttribute("data-soft"), field: "name" }); return; }
    var d = e.target.closest("[data-soft-name]");
    if (d) { openSoftware(d.getAttribute("data-soft-name"), d.getAttribute("data-soft-ver") || ""); return; }
    var intelOpen = e.target.closest("[data-intel-open]");
    if (intelOpen) {
      e.preventDefault();
      openIntel(intelOpen.getAttribute("data-intel-open"));
      return;
    }
    var intelDismiss = e.target.closest("[data-intel-dismiss]");
    if (intelDismiss) {
      e.preventDefault();
      apiSend("POST", "/api/intel/" + intelDismiss.getAttribute("data-intel-dismiss") + "/dismiss", {}).then(function () {
        toast("已忽略");
        closeDrawer();
        route();
      }).catch(function (err) { toast(err.message); });
      return;
    }
    var authOpen = e.target.closest("[data-auth-open]");
    if (authOpen) {
      e.preventDefault();
      openAuth(authOpen.getAttribute("data-auth-open"));
      return;
    }
    var authReject = e.target.closest("[data-auth-reject]");
    if (authReject) {
      e.preventDefault();
      if (!confirm("拒绝后不会扫描该情报对应资产。继续？")) return;
      apiSend("POST", "/api/scan-tasks/" + authReject.getAttribute("data-auth-reject") + "/reject", {}).then(function () {
        toast("已拒绝扫描");
        closeAuth();
        route();
        pollInbox(true);
      }).catch(function (err) { toast(err.message); });
      return;
    }
    var testCh = e.target.closest("[data-test-ch]");
    if (testCh) {
      e.preventDefault();
      var ch = testCh.getAttribute("data-test-ch");
      if (ch !== "inbox") {
        apiSend("POST", "/api/settings/notify", collectNotifyForm()).catch(function () {});
      }
      apiSend("POST", "/api/settings/notify/test", { channel: ch }).then(function () {
        toast(ch === "inbox" ? "已写入站内信" : "测试已发送");
        pollInbox(true);
      }).catch(function (err) { toast(err.message); });
      return;
    }
    if (e.target.closest("[data-auth-close]")) {
      closeAuth();
      return;
    }
    var inboxItem = e.target.closest("[data-inbox-id]");
    if (inboxItem) {
      e.preventDefault();
      var nid = inboxItem.getAttribute("data-inbox-id");
      var iid = inboxItem.getAttribute("data-inbox-intel");
      var tid = inboxItem.getAttribute("data-inbox-task");
      apiSend("POST", "/api/notifications/read", { ids: [parseInt(nid, 10)] }).then(function () {
        document.getElementById("inbox-panel").hidden = true;
        pollInbox(true);
        if (tid) openAuth(tid);
        else if (iid) {
          location.hash = "#/intel?id=" + iid;
          openIntel(iid);
        }
      });
      return;
    }
    if (e.target.closest("[data-close]")) closeDrawer();
  });
  window.addEventListener("hashchange", route);
  route();
  pollInbox(true);
  setInterval(function () { pollInbox(false); }, 30000);
})();
