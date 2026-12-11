# 云原生安全平台（CNAPP）

控制台按闭环组织：**从发现漏洞到修复**。资产管理是**攻击面**里的一层，不是整个产品。

| 阶段 | 模块 | 状态 | 说明 |
|---|---|---|---|
| 攻击面 | 暴露面 / 资产台账（主机、容器、应用、运行中的服务） | 已上线 | 暴露面分公网互联网与内部：高危端口 + Critical/High 未修复漏洞。资产台账来自采集快照。尚未做外网可达性探测 |
| 深入分析 | 安全图谱 | 即将开放 | 把威胁情报、自动检测结果和资产暴露连成攻击路径 |
| 深入分析 | 威胁情报 | 已上线 | 漏洞 / 供应链 / 安全事件热度情报；授权后扫描，结果供图谱呈现 |
| 深入分析 | 身份权限 | 即将开放 | 有效权限与过度授权 |
| 漏洞治理 | 检测 / 优先级 / 一键修复 | 已上线 | 对标云安全中心：Linux 软件、Windows、Web-CMS、应用、应急。一键修复走 Ansible 纳管主机上的 yum/dnf/apt |
| 检测和阻止 | 运行时防护 | 即将开放 | 检测真实利用并拦截横向移动，需要 eBPF 类传感器 |
| 平台 | 连接器 / 接入 | 已上线 | **原有**：采集端 `--submit`、控制台拖入、curl。**新增**：API 连接器、Ansible SSH |

同一 UUID（没有则 IP+主机名）再次上报会**覆盖该主机组件快照**，并更新「最近上报」。

仅标准库，Python 3.6+。数据在本地 SQLite。

## 启动

用 Docker 跑控制台，不要在本机直接起 `python3 server.py`。

```bash
docker compose up -d --build
```

浏览器打开 `http://127.0.0.1:8088`。SQLite 挂在 `server/data/`，容器重建数据还在。

| 命令 | 说明 |
|---|---|
| `docker compose up -d --build` | 构建并后台启动 |
| `docker compose logs -f console` | 看日志 |
| `docker compose down` | 停止 |

内网使用请自行限制来源（防火墙或前置反向代理）。默认不设登录。

## 把采集结果送进来

**控制台**：打开「接入」，拖入 `server_info.csv` 或 `-f json` 的文件。

**采集端直报**：

```bash
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml --submit http://平台IP:8088/api/ingest
```

**curl**：

```bash
curl -F file=@server_info.csv http://127.0.0.1:8088/api/ingest
```

**JSON**：

```bash
curl -H 'Content-Type: application/json' --data-binary @host.json \
  http://127.0.0.1:8088/api/ingest
```

接受：扁平行数组、`{"rows":[...]}`、采集脚本 `-f json` 的 `categories` 结构。

## API

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/api/overview` | 平台总览：主机、组件、风险、分布 |
| GET | `/api/hosts` | `q` / `family` / `page` |
| GET | `/api/hosts/{id}` | 主机详情 |
| DELETE | `/api/hosts/{id}` | 从台账移除 |
| GET | `/api/software` | 跨主机软件聚合 |
| GET | `/api/software/hosts` | `name` + 可选 `version` 的主机分布 |
| GET | `/api/inventory/metrics` | 资产清单 KPI：覆盖、影子、公网/内网暴露、有毒组合、EOL、MTTD/MTTR、修复率 |
| GET | `/api/exposures` | 暴露面：`scope` internet/internal，`kind` port/vuln，`sev` critical/high |
| GET | `/api/findings` | 高危组件 Open issues（SCA 库，兼容旧入口） |
| GET | `/api/vulns` | 漏洞列表。`type` linux/windows/webcms/app/emergency；`scan` host/web/database/network/baseline；`status`；`band`；`fp` |
| GET | `/api/vulns/resources` | 资产类型覆盖（虚拟机/容器/K8s/数据库等） |
| GET | `/api/vulns/{rule_id}` | 漏洞详情、影响分析、受影响主机 |
| POST | `/api/vulns/scan` | 按当前快照重算漏洞 |
| POST | `/api/vulns/fix` | 一键/批量修复。`rule_ids` 或 `hit_ids` |
| POST | `/api/vulns/ignore` | 忽略所选 |
| POST | `/api/vulns/rollback` | 按修复任务记下的包版本回滚。`job_id` |
| GET | `/api/connectors` | 连接器列表 |
| GET | `/api/connectors/{id}` | 连接器详情（不含密钥明文） |
| POST | `/api/connectors` | 创建：`kind=api` 或 `ansible_ssh` |
| POST | `/api/connectors/{id}/test` | 测试连通 |
| POST | `/api/connectors/{id}/run` | 执行扫描（API Pull 或 Ansible 采集） |
| DELETE | `/api/connectors/{id}` | 删除 |
| POST | `/api/ingest` | 导入 CSV / JSON；可带 `Authorization: Bearer <令牌>` |
| GET | `/api/intel` | 当前高危热度情报（宁缺毋滥） |
| GET | `/api/intel/ticker` | 首页跑马灯 |
| GET | `/api/intel/{id}` | 情报详情 + 预估影响面 + 扫描任务 |
| POST | `/api/intel/refresh` | 立刻拉取并汇聚情报 |
| POST | `/api/intel/{id}/dismiss` | 忽略该情报 |
| GET | `/api/scan-tasks` | 情报触发的扫描任务。`status=pending_auth` |
| POST | `/api/scan-tasks/{id}/authorize` | 管理员授权后采集/复扫，回写影响面 |
| POST | `/api/scan-tasks/{id}/reject` | 拒绝扫描 |
| GET | `/api/notifications` | 站内信 |
| GET | `/api/notifications/summary` | 未读数 + 待授权数 |
| POST | `/api/notifications/read` | `{ids}` 或 `{all:true}` |
| GET/POST | `/api/settings/notify` | 钉钉 / 企微 / 飞书 / 邮件 / 短信 / X Bearer |
| POST | `/api/settings/notify/test` | `{channel}` 测通道 |

情报只采公告标题、CVE、链接和热度，**不下载 Exploit-DB 利用代码或 PoC**。范围严格对齐 `client/rules/services.yaml`（企业常用中间件 / 数据库 / Web / 运行时 / 云原生组件）。不在指纹清单里的漏洞（如防火墙、VPN、Citrix）不会入库，也不会生成扫描任务。

## 连接器

原有方式全部保留，API / Ansible SSH 是额外选项：

| 方式 | 说明 |
|---|---|
| 采集端直报 | `python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml --submit http://平台IP:8088/api/ingest`，**不需要令牌** |
| 控制台拖入 | 「接入」页导入 CSV / JSON |
| curl 上传 | `curl -F file=@server_info.csv http://127.0.0.1:8088/api/ingest` |
| API 连接器（新增） | Push 令牌上报，或 Pull 拉取你们自己的资产 HTTP 接口 |
| Ansible SSH（新增） | 平台经 SSH 到你列出的纳管主机跑采集 |

**API Push**（可选令牌）：

```bash
python3 client/python/collect_server_info_v1.6.12_20261211.py \
  -r client/rules/services.yaml \
  --submit http://平台IP:8088/api/ingest \
  --token 连接器令牌
```

**Ansible SSH**：填写纳管主机列表、SSH 用户、私钥或密码。测试走 `ansible ping`，扫描会把 `client/python/collect_server_info_v1.6.12_20261211.py` 拷到远端、跑完把 CSV fetch 回来入库。平台机需要已安装 `ansible`；密码登录还需要 `sshpass`。只连接你填入的主机，不会扫网段。

## 口径

- **主机类型**：硬件物理机 / 云服务器 / Docker。采集端读 DMI、cgroup、云厂商特征；已入库主机会按操作系统/主机名/云助手进程回填。Docker 指采集环境在容器内，不是「安装了 dockerd 的宿主机」。
- **运行中**：PID 不是空且不是 `null`
- **资产覆盖率**：当前仅主机采集端；AWS/Azure/GCP/K8s 未接入时云账号为 0/4。工作负载按组件类型粗分计算/存储/网络/API/AI。
- **影子资产**：7 日内 `first_seen` 的主机 + 无 UUID 或无主机名。不是云厂商 Shadow IT。
- **暴露面**：按主机 IPv4 分成公网互联网 / 内部（RFC1918 等）。每条暴露是 **高危端口**（SSH/RDP/Redis/SMB 等）或 **高危漏洞**（未修复的 Critical/High）。8080/8443 等常见管理口只在公网计入。不是外网扫描可达性。
- **有毒组合**：公网 IP ∩ 高危组件 ∩ 监听端口的主机数。不是完整 Security Graph。
- **EOL**：操作系统与版本启发式（CentOS 6/7、Windows 7/2008/2012、OpenSSL 1.0、Python 2、glibc&lt;2.18、Node&lt;20、Java 6/7）。
- **MTTD / MTTR / 修复率 / 复发率**：基于风险组件在历次快照中的出现与消失。同一主机再次上报后才会有修复样本。
- **高危情报**：汇聚 Exploit-DB 条目标题、Reddit r/netsec、安全媒体 RSS、CISA KEV（官方在野利用确认），可选 X Bearer。只保留标题/产品能对上 `services.yaml` 的事件，再按多源热度取前几条。入库后写站内信并按配置外发，同时生成 `pending_auth` 扫描任务；管理员授权后才跑连接器采集 + 漏洞复扫，回写影响主机/公网/在跑实例。
- **漏洞检测**：用本地规则匹配已采集的组件名+版本（及操作系统/内核），不是 NVD 实时订阅，也不是云厂商漏扫。
- **优先级**：严重度 + 规则库「在野利用」标记 + 公网 IP + 监听端口 + 是否数据库/K8s 等敏感组件。未在跑、无监听、非公网的安装包标成疑似误报。
- **一键修复**：仅 Linux 软件漏洞 / 部分 Web-CMS 且规则里写了 rpm/deb 包名。经 **已启用的 Ansible SSH 连接器** 对清单内主机 `yum/dnf/apt` 更新白名单包，然后复扫。应用漏洞和应急漏洞只给建议，与云安全中心一致。没有覆盖该 IP 的连接器时不会对主机执行命令。
- **回滚**：修复 playbook 会先记下当前 rpm/dpkg 版本。任务状态为成功或部分成功且尚未回滚时，可一键降回这些版本。这是软件包回滚，不是云盘/ECS 快照；仓库里没有旧版本时会失败。内核回滚后可能需要重启。

## 风险提示、使用注意事项与版权

- **授权与访问控制**：控制台默认不设登录认证，**严禁直接暴露到公网**，请配合内网防火墙或前置反向代理（HTTPS + 鉴权）使用；所有纳管主机扫描、修复与回滚必须获得明确授权。
- **变更风险**：一键修复与包回滚会调用目标主机包管理器（`yum`/`dnf`/`apt`），执行前请先评估业务影响并做好快照备份；漏洞检测与情报聚合结果仅供安全治理参考，不构成绝对安全保证。
- **数据安全**：`server/data/assets.db` 及连接器配置包含内网主机资产与凭据信息，请妥善保管并避免提交至公开仓库。
- **版权声明**：Copyright © 2026 EDR / CNAPP Asset Collector Project. All rights reserved. 仅供内部授权使用，按“现状（AS IS）”提供，完整说明见仓库根目录 [README.md](../README.md)。
