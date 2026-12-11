# 服务器运行时资产采集

<!-- collector-release -->当前发布：**1.6.12（2026-12-11）**。

`client/python/collect_server_info_v1.6.12_20261211.py` 在本机只读采集主机信息和已识别的软件资产，对齐云安全中心 / 火山引擎主机资产的入账口径。默认只输出企业应用场景，不把 cron、rsyslog、systemd 等系统守护进程当成资产行。

每次运行都会写一张 CSV；终端可以同时打表格、分组表格、CSV 或 JSON。

兼容 **Python 3.6+**。规则文件是 YAML 时需要 PyYAML。

## 采集范围

默认入账：

- 主机信封：操作系统、内核、CPU、内存、网卡
- 语言运行时：Java / Python / PHP / Node / Go 等
- Web 中间件：Nginx / Apache / Tomcat / WebLogic / TongWeb 等
- 数据库与缓存：MySQL / PostgreSQL / Redis / 人大金仓 等
- 消息与云原生：Kafka / Docker / Kubernetes / iSulad 等
- Java 应用组件：fastjson / log4j 等（从运行中 JVM 的 maps / classpath 识别，仅 Linux）
- SSH 服务端（sshd）
- 白名单开发工具：node / git / claude / codex 等（按已安装路径入账，进程不必在跑）
- Windows 白名单装机：IIS / .NET Framework / SQL Server（注册表）
- 主机安全 Agent、信创中间件

当前 205 条产品规则均具备安装态证据策略：192 条服务/程序规则支持程序文件、产品归档、服务定义或注册表证据，13 条库规则按安装包/共享库识别。已经运行的实例优先显示真实 PID、监听端口和运行路径；同机其他未运行版本继续保留为 `PID=null`。默认排除的系统守护进程仍不入账，`--all-processes` 可额外输出未匹配规则的运行进程。

脚本**不执行**业务二进制的 `--version`。`services.yaml` 里的 `version_commands` 仅作规则注释，不会被跑起来。

## 当前支持的软件与组件（1.6.4）

当前 `services.yaml` 共配置 **205** 条软件/组件规则，默认采集其中 **196** 种。所有规则都支持运行态识别；其中服务和程序类规则可综合程序文件、产品归档、服务定义、注册表或软件包识别“已安装但未运行”，系统库则通过软件包、共享库及 `.pc` 元数据识别。

### 编程语言运行环境（11）

Java、Python、PHP、Node.js、Go、.NET、.NET Framework、Gunicorn、uWSGI、Ruby、Perl。

### Web及应用中间件（30）

Nginx、Apache HTTP Server、OpenResty、PHP-FPM、IIS、Tomcat、TongWeb、TongHTTP、Primeton、宝兰德、WebLogic、JBoss、WildFly、Jetty、Spring Boot、Kibana、Solr、Tengine、Lighttpd、Caddy、Varnish、Squid、Resin、WebSphere、GlassFish、Apusic、LiteSpeed、InforSuite、WordPress、Discuz。

### 数据库及数据生态（34）

MySQL/MariaDB、SQL Server、PostgreSQL、Vastbase、达梦、人大金仓、GBase、Oracle、DB2、TDengine、神通数据库、ShardingSphere、Mycat、Canal、MongoDB、ClickHouse、TiDB、TiKV、OceanBase、openGauss、Cassandra、InfluxDB、Neo4j、CouchDB、瀚高、Trino、Presto、Spark、Flink、Hadoop、Hive、HBase、Doris、StarRocks。

### 缓存、消息队列与分布式协调（15）

Redis、Memcached、Kafka、RocketMQ、RabbitMQ、ActiveMQ、ZooKeeper、NATS、Pulsar、Mosquitto、EMQX、NSQ、IBM MQ、TongRDS、TongLINK/Q。

### 日志、监控、告警与链路追踪（17）

OpenSearch、Elasticsearch、Logstash、Filebeat、Fluentd、Prometheus、Grafana、Zabbix、Alertmanager、SkyWalking、Jaeger、OpenTelemetry Collector、Node Exporter、Telegraf、Loki、Fluent Bit、Vector。

### 云原生及容器组件（16）

Docker、iSulad、containerd、kubelet、kube-apiserver、kube-proxy、etcd、Harbor、kube-scheduler、kube-controller-manager、CoreDNS、CRI-O、Podman、Istio、Calico、Flannel。

### 网关、代理与调度服务（13）

Agent Service、APISIX、XXL-JOB、HAProxy、Envoy、Traefik、Kong、FRP服务端、FRP客户端、vsftpd、ProFTPD、Postfix、Dovecot。

### 分布式存储（8）

FastDFS、MinIO、Ceph MON、Ceph OSD、Samba、NFS-Ganesha、NFS Server、GlusterFS。

### 持续集成、配置中心及运维平台（18）

Jenkins、GitLab Runner、GitLab、Nexus、SonarQube、Consul、Nacos、Vault、Supervisor、Seata、Apollo、Gitea、Ollama、宝塔面板、1Panel、Sentinel、Eureka、Airflow。

### 系统库及高风险基础组件（13）

OpenSSL、glibc、libcurl、zlib、libxml2、libssh2、libssh、GnuTLS、NSS、sudo、Expat、SQLite、GMSSL。此类组件主要按系统软件包、共享库、`.pc` 文件及限定路径识别，不依赖进程运行。

### 主机安全与防护产品（8）

阿里云盾、HostGuard、奇安信、深信服EDR、aTrust、EasyConnect、火绒、腾讯云主机安全。

### 远程访问软件（4）

XRDP、向日葵、ToDesk、TeamViewer。

### 版本控制及开发工具（4）

Git、SVN、Claude、Codex。

### 系统基础与安全服务（14条规则）

默认入账：SSH服务端、Keepalived、SNMP、dnsmasq、BIND/named。

已配置规则但默认不入账：chronyd、ntpd、cron/crond、rsyslog、firewalld、iptables、systemd、auditd、SELinux。这9种普通系统守护组件默认排除，避免基础服务占据大量企业应用资产记录。

### 识别依据和范围边界

采集器综合使用运行进程及真实可执行文件、PID和监听端口、PATH和常见安装目录、`*_HOME`/`*_ROOT` 环境变量、systemd/launchd服务定义、Windows卸载注册表、rpm/dpkg软件包数据库、产品JAR/WAR及Manifest、Python安装元数据、共享库和 `.pc` 文件、成组产品文件，以及 `--install-root` 补充目录。

“支持识别”仅限上述205条规则，不会把任意未知程序自动猜测为某个产品。目录或单个残留配置不算安装证据；`PID=null` 只表示没有关联到运行进程，不表示服务已禁用或不能启动。

PID与端口不是一一对应关系。端口列只记录该PID实际创建的TCP监听套接字；PHP/Python/Java命令行任务、队列消费者、批处理、客户端和仅建立出站连接的进程可以有PID但没有监听端口，此时端口留空是正常结果。Linux读取权限不足、不同网络命名空间或扫描预算耗尽也可能导致端口不可见。

RPM软件版本只读取RPM的 `%{VERSION}`，不把发行版发布号 `%{RELEASE}`（例如 `3.2-25.el7`）混入产品版本；安装时间只读取RPM的 `INSTALLTIME` 和Windows卸载注册表的 `InstallDate`。dpkg没有统一安装时间字段，文件mtime只代表文件变更时间，因此这些场景保持为空，不再推测。配置路径优先读取进程参数中的 `-c`、`--config`、`--conf`、`-f`、`--defaults-file` 等参数，再检查产品常见配置位置和安装目录内的 `conf`/`config` 文件。无法用只读证据确认时保持为空，不猜测不存在的路径。

## 已安装但未运行的环境（1.3.0）

Python 与 Go 两版同步支持 Java、Python、PHP、PHP-FPM、Go、Node.js、.NET、Ruby、Perl、Gunicorn、uWSGI 的安装态检测。没有运行进程时 `PID=null`；找到有效程序文件但无法只读提取版本时，仍保留记录，版本字段留空。空目录不算安装证据，macOS 自带的 `/usr/bin/java` 启动器也不算已安装 JVM。

- 枚举 PATH、常见系统目录、Homebrew（包括带版本的 formula）和规则指定的路径。
- 覆盖当前用户的 pyenv、Conda、NVM、SDKMAN、rbenv、部分 asdf/mise 目录，以及 `JAVA_HOME`、`GOROOT`、`VIRTUAL_ENV`、`CONDA_PREFIX` 等环境变量指定的路径；包括若干 Windows 常见安装目录。
- Linux 同时读取 dpkg 已安装记录、只读查询 rpm 清单；仅纳入规则匹配的运行时包，不将头文件包泛化成语言运行时。只从包数据库确认的记录以 `package:dpkg:包名` 或 `package:rpm:包名` 标识来源，此值不是实际安装目录。
- 每个实际二进制路径分别保留，软链接解析后去重；运行实例只合并相同安装，不再隐藏其他路径下未运行的旧版本。容器与宿主机的路径分别处理。
- 不执行发现的程序。每条路径模式最多检查 4096 个目录条目，每条增强安装规则最多保留 128 条记录；rpm 查询限时 3 秒、读取输出上限 8 MiB，包匹配最多处理 20000 条记录。

这是有界的常见位置检测，不会遍历全盘、所有用户目录、任意项目虚拟环境或未启动容器的文件系统。非标准安装可在对应规则的 `install_binary_patterns` 中添加程序文件路径或单层通配模式；自定义规则也应提供 `install_binary_regex`，排除 `python-config`、`php-config` 等辅助文件。`.NET` 文件检测以宿主程序为单位，Linux 包记录可补充 SDK/运行时版本；不会据此声称枚举了所有 Windows/macOS .NET 并存运行时。

两份 `services.yaml`（`client/rules/services.yaml` 与 `client/go/services.yaml`）必须一致。`client/go/build.sh` 会先同步规则再编译，并输出到 `client/releases/v版本号_YYYYMMDD/`；部署时同时替换采集器及旁路规则文件，避免旧规则覆盖新内嵌规则。已有 ZIP 发布包不会自动更新。

验证与构建：

```bash
(cd client/go && go test ./...)
sh client/go/build.sh
```

## 核心服务及依赖检测（1.4.0）

在 1.3.0 的语言环境安装检测基础上，为 31 个已有核心组件增加安装态规则：

- 原生服务：Nginx、Apache HTTP Server、OpenResty、MySQL/MariaDB、PostgreSQL、Redis、MongoDB、ClickHouse、RabbitMQ、NATS、EMQX、Consul、Vault、Prometheus、Grafana、Docker（dockerd）、containerd、Podman、CRI-O、kubelet、etcd。
- Java 服务：Tomcat、Kafka、RocketMQ、ZooKeeper、Elasticsearch、OpenSearch、Jenkins、Nacos、Nexus、SonarQube。匹配真实的产品 JAR/WAR 或系统包；空目录、普通文本假 JAR 不记为安装。归档本身不足以提取版本时保留版本空值。

新增产品仅有 `vastbase`、`libssh2`：Vastbase 从独立的 `vastbase` 程序、安装包或限定目录识别，不把通用 `gaussdb`/`postgres` 自动认作 Vastbase。默认路径侧重 G100 常见 Linux 布局，其他布局需配置实际安装路径。libssh2 从 rpm/dpkg 包或共享库识别，已从原 `libssh` 的包名列表移除；不会把 `libssh2.so.1.0.1` 的 ABI 文件名误作产品版本。源码/Homebrew 安装可读取相邻 `libssh2.pc` 或 Cellar 版本；版本无法确认时保留空值。

两版 Java SCA 现在覆盖相同的 22 个组件标识（受原有模块文件名范围限制，不代表完整 Java SBOM）。读取 Maven `pom.properties`、Manifest 的产品名及版本；支持重命名 JAR，以及 Spring Boot 的 `BOOT-INF/lib` 和 WAR 的 `WEB-INF/lib` 内嵌 JAR。运行进程通过 `-jar`/classpath（包括有界 `lib/*`）关联 PID；限定目录中停机应用的依赖 `PID=null`，仅表示部署文件存在，不表示被加载或可达。嵌套位置表示为 `应用.jar!/BOOT-INF/lib/依赖.jar`，不向磁盘解压。

Python 通过 `*.dist-info/METADATA` 的 Name/Version 读取已安装包，不执行 pip、不导入包。当前只允许现有组件 `gunicorn`、`uwsgi`、`supervisord`（supervisor 包）、`airflow`（apache-airflow 包），不新增其他 Python 框架资产。它们以“应用组件”记录安装证据；服务进程记录与包记录可并存。

规则新增字段：

| 字段 | 用途 |
|---|---|
| 服务的 `install_artifact_patterns` | 产品 JAR/WAR 文件模式；需有效 ZIP 结构 |
| 服务的 `python_package_names` | Python 包名白名单及到现有组件名的映射 |
| 顶层 `dependency_scan.python_metadata_patterns` | 限定 Python 元数据扫描位置；也检查已发现的 Python 安装前缀 |
| 顶层 `dependency_scan.java_archive_patterns` | 限定停机 Java 应用及依赖归档位置 |

自定义部署目录应补充上述字段；不会扫描全部磁盘、全部用户目录或未启动容器。扫描上限：Python 元数据 200 个；Java 外层归档 32 个、单个归档 128 MiB、每个归档 4096 个条目、中央目录 2 MiB；嵌套最多两层、单个嵌套 JAR 8 MiB、每次依赖扫描读取/展开预算 32 MiB；Java 组件最多 200 条。超大归档、ZIP64、多卷归档、加密归档或超过预算的条目会跳过。这些限制可能导致部分依赖未列出，不能将未检出解释为未安装。

识别依据：[Python 安装元数据规范](https://packaging.python.org/en/latest/specifications/recording-installed-packages/)、[Spring Boot 归档结构](https://docs.spring.io/spring-boot/specification/executable-jar/nested-jars.html)、[Vastbase 文档](https://docs.vastdata.com.cn/)、[libssh2 官方项目](https://github.com/libssh2/libssh2)。本次 Vastbase、libssh2 和 Java/Python 元数据的验证使用隔离安装样本；真实 Linux/Windows 产品安装仍需对应环境验收。

## 安装未启动检测和版本发布（1.5.0）

进一步补充 PHP、PHP-FPM、Java、Nginx 的安装路径及发行版包名：支持 PHP 的 Apache 模块包、更多 JDK/Corretto 包名、Windows `.exe` 查找、`JAVA_HOME`/`JRE_HOME`/`NGINX_HOME` 等环境变量及常见自定义布局。修复 OpenResty 自带 `nginx` 文件被原文件名过滤器排除的问题，并避免把明确位于 OpenResty 路径的同一个程序同时标成普通 Nginx。

新增 `--install-root PATH`，可重复，适合 `/data/software`、`/opt/apps`、Windows 自定义安装盘符等位置：

```bash
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml --install-root /data/software -o /tmp/assets-python.csv
./client/releases/v1.6.12_20261211/collect-linux-amd64_v1.6.12_20261211 --install-root /data/software -o /tmp/assets-go.csv
```

默认还检查 `/opt`、`/usr/local`、`/www/server`、`/srv`、`/app` 中已配置产品的相对布局。每个安装根目录只检查本层及下两层目录中的已知 `bin`/`sbin`/JAR 路径，最多 16 个根目录，仍沿用单模式 4096 个目录条目和单组件 128 个安装候选上限。相对布局可通过 `install_relative_patterns`、`install_relative_artifacts` 配置，根目录通过顶层 `installation_scan.roots` 配置。只存在目录或残留配置不会被当成已安装。`PID=null` 表示未识别到运行进程；当前不据此判断 systemd/Windows 服务是否启用了开机启动。

Python 与 Go 源文件、所有新编译产物采用 `v版本号_YYYYMMDD` 后缀，内部版本号和发布日期必须相同。当前入口见 `client/collector_release.json`。Python CSV 和 Go CSV 都记录内部版本及发布日期；旧的 1.4.0 二进制保留了自己的版本后缀，部署时应选择当前版本。

每次完成下一次逻辑更新后，统一执行版本升级（日期省略时使用北京时间当天）：

```bash
python3 client/tools/release_collectors.py bump --version 1.6.13
python3 client/tools/release_collectors.py check
(cd client/go && go test ./...)
sh client/go/build.sh
```

`bump` 同时更新两版内部常量、重命名两个源文件并刷新文档/UI 中的入口；测试和 Ansible 从清单读取当前 Python 源文件，Docker 复制带版本的 Python 文件。构建会校验版本、日期、文件名与两份规则的一致性，成功后记录源码/规则 SHA-256。后续修改已发布的源码或规则却未升级版本时，校验和构建会拒绝执行，要求先运行 `bump`。Go 构建需要开发机上提供 Python 3 来运行这个发布工具；已编译的 Go 采集器独立运行。

## 自动安装发现与架构规范化（1.6.0—1.6.2）

- 1.6.2 起只保留 `系统架构` 字段；1.6.4 按架构名称展示：`amd64`/`x64`/`Intel 64` 统一为 `x86_64`，`aarch64`/`arm64v8` 统一为 `ARM64`，`riscv64` 显示为 `RISC-V`，`loong64` 显示为 `LoongArch`。
- 安装发现默认综合固定常见目录、`*_HOME`/`*_ROOT` 环境变量、systemd unit、macOS launchd plist 和 Windows 卸载注册表。`--install-root` 改为可重复的补充目录，而不是发现自定义安装的唯一方式。
- 自动目录扫描有硬上限：默认深度 4、512 个目录、20000 个条目、4 秒；跳过目录软链接、日志、缓存、数据目录和版本库。JSON 的 `discovery` 会显示根目录数、实际目录/条目数以及是否触发上限。
- 安装证据必须是规则限定的真实程序、有效产品 JAR/WAR、成组产品文件、软件包或注册表项；目录或单个残留配置不算安装。运行态只在实际可执行文件或启动参数文件与安装证据一致时绑定 PID/端口，避免按名称合并不同版本。
- 可执行 Spring Boot JAR 即使改名，也可通过 Manifest 的 Boot Loader 与 `Spring-Boot-Version` 识别。通用 `java`/`php` 解释器进程不会把同目录所有应用误报为运行中。

这里的“其他软件”指 `services.yaml` 已配置的 205 个组件，不代表任意未知软件的全盘盘点。默认扫描达到预算上限时可能漏掉更深位置，此时可用 `--install-root` 精确补充目录，或调整 `installation_scan` 的有界参数。

### macOS 进程路径修复（1.6.1）

Go 版在 macOS 上除 `ps` 外，批量只读解析 `lsof -d txt` 的首个程序映射，取得真实可执行文件路径。该修复解决应用自定义进程展示名（例如 `Raycast Backend`）遮蔽其内置 Node 路径的问题，并支持路径中的空格。采集器不执行目标程序；如果系统没有 `lsof` 或读取失败，仍回退到原有 `ps` 结果。

### 版本准确性与重复指纹优化（1.6.12）

- **去重**：对 `package:dpkg:*` / `package:rpm:*` 冗余子包与元包（如 `openjdk-11-jdk`/`-jdk-headless`/`-jre`、`python`/`python-minimal`/`python3-minimal`）按上游版本号与包家族去重，避免与磁盘已发现二进制重复入账。
- **Java 系与国产中间件隔离宿主 JDK**：`tongweb`、`tomcat`、`kafka`、`zookeeper`、`activemq` 等组件不再把启动它的 JVM 包版本或 `JAVA_VERSION` 误当成自身版本，支持从安装目录、命令行、受限 JAR/Manifest/`ServerInfo.properties` 只读提取版本；补充 `dmdbms`、`kingbase` 只读版本规则。
- **systemd 系统服务去假值**：修正正则锚点判断，防止 `([\d]+\.[\d.]+)`、`v([\d.]+)` 扫出 `GLIBC_2.17` / `1.0` / `1`；Go 侧补齐 ELF 节区读取与产品别名优先匹配（`OpenSSH`/`BIND`/`vsFTPd`/`Dovecot`），并增加系统路径包库回退。

## 支持的系统

按 `sys.platform` 分三类，不按发行版名单过滤：

| 平台 | `sys.platform` | 覆盖 |
|---|---|---|
| Linux | `linux` | CentOS / RHEL、银河麒麟 / 中标麒麟、Ubuntu / Debian、openEuler、UOS 等 |
| Windows | `win32` | 32 位和 64 位都走这条。Python 没有 `win64` |
| macOS | `darwin` | 含 `/Applications` 下的 `.app` 识别 |

Linux 主机名从 `/etc/os-release` 读取（麒麟会显示「银河麒麟 V10」这类名称）。CPU 识别覆盖 x86 以及飞腾 / 鲲鹏 / 龙芯。已装包同时查 rpm 和 dpkg，谁在用谁。

没有单独分支：AIX、Solaris、FreeBSD。

## 依赖

```bash
# 解析 YAML 规则需要
pip install pyyaml
```

规则也可以是 JSON（`--rules xxx.json`），此时不需要 PyYAML。

## 快速开始

在仓库根目录执行（指定 `client/rules/services.yaml`；若单独拷贝到目标主机部署，把 `services.yaml` 放在脚本同目录或 `rules/` 下即可省略 `-r`）：

```bash
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml
```

默认行为：

1. 读取 `-r` 指定的规则文件；未指定时依次查找脚本同目录 `rules/services.yaml` 或 `services.yaml`
2. 采集后写入 `server_info.csv`（UTF-8 BOM，方便 Excel 打开）
3. 终端打印一张扁平表格
4. 标准错误输出写入路径：`已写入: .../server_info.csv`

Windows：

```bat
python client\python\collect_server_info_v1.6.12_20261211.py -r client\rules\services.yaml
```

Windows Server 2003 必须使用专用遗留构建（可通过 `BUILD_WINDOWS2003_LEGACY=1 sh client/go/build.sh` 基于 Docker 生成到 `client/releases/v版本号_YYYYMMDD/`）：

- `collect-windows2003-386_v版本号_YYYYMMDD.exe`（32 位）
- `collect-windows2003-amd64_v版本号_YYYYMMDD.exe`（64 位）

该专用构建由 Go 1.10.8（Windows Server 2003 最后受支持的 Go 版本）编译，规则以 JSON 形式内嵌在单个可执行文件中；可选外部规则仅支持 `-rules services_windows2003.json`。为避免旧版 WMIC 的 `/format:csv` 产生 `TempWmicBatchFile.bat`，进程采集改用 `/value` 格式解析。不要在 2003 上使用常规的 `collect-windows-386_*` 或 `collect-windows-amd64_*`，它们由新版 Go 构建，仅适用于 Windows 10 / Windows Server 2016 及以上。

## 命令行

```text
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml [选项]
```

| 选项 | 说明 |
|---|---|
| `-r`, `--rules PATH` | 规则文件。仓库内推荐指定 `client/rules/services.yaml`；独立部署时默认读同目录 `rules/services.yaml` 或 `services.yaml` |
| `-o`, `--output PATH` | 输出 CSV 路径。默认脚本目录 `server_info.csv` |
| `-f`, `--format {table,grouped,csv,json}` | 终端格式。文件始终是 CSV。默认 `table` |
| `--category NAME` | 只输出某一类。可用 `category_id`（如 `database`）或中文名（如 `数据库及数据生态`） |
| `--all-processes` | 额外输出未匹配规则的运行进程 |
| `--install-root PATH` | 补充自动发现目录；可重复，仍受规则、深度和扫描预算限制 |
| `--submit URL` | 采集完成后 POST 到 CNAPP `/api/ingest` |
| `--token TOKEN` | API 连接器令牌，配合 `--submit` |

### 示例

```bash
# 默认：表格 + 写 server_info.csv
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml

# 按组件类型分组打印
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml -f grouped

# 终端也出 CSV
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml -f csv

# JSON（按类别聚合）
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml -f json

# 指定规则和输出文件
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml -o /tmp/host-assets.csv

# 只看数据库
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml --category database
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml --category 数据库及数据生态

# 把未规则命中的进程也列出来
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml --all-processes
```

## 输出字段

共 25 列。每台机器先出一行「主机」（`组件类型=主机`，`组件名称=host`，`PID=null`），再按组件各出一行。主机字段在每一行重复。

### 主机字段

| 字段 | 说明 |
|---|---|
| 本机IP | 主 IPv4 |
| 操作系统 | 如银河麒麟 V10、Windows 10 |
| 主机名 | |
| UUID | 机器标识 |
| 系统架构 | 标准架构名称：x86_64、ARM64、RISC-V、LoongArch |
| 内核版本 | |
| CPU型号 | |
| 内存容量 | 如 `16.0 GB` |
| IPv4地址 | 可多块网卡，换行分隔 |
| IPv6地址 | 可多块网卡 |
| MAC地址 | 可多块网卡 |
| 子网掩码 | |
| 默认网关 | |
| DNS服务器 | |
| 主机类型 | `硬件物理机` / `云服务器` / `Docker`。按 DMI、cgroup、云厂商特征只读识别，不是云 API 对账 |

### 组件字段

| 字段 | 说明 |
|---|---|
| 组件类型 | 分类中文名；主机行固定为 `主机` |
| 组件名称 | 如 nginx、java、openssl |
| 组件版本 | 只读提取，不跑 `--version` |
| 安装路径 | |
| 端口号 | PID实际创建的TCP监听端口；有PID但不监听时留空 |
| PID | 多个用逗号分隔；仅安装未运行时为 `null` |
| 发布商 | rpm / dpkg / Windows 卸载注册表 / 路径推断 |
| 安装时间 | RPM `INSTALLTIME`或Windows `InstallDate`；无法确认时留空 |
| 配置路径 | 从命令行参数、产品常见位置及安装目录只读确认 |
| 运行时路径 | 实际在跑的二进制 |

## 识别方式

同一条规则可以组合多种探测，按场景生效：

| 方式 | 规则字段 | 何时入账 |
|---|---|---|
| 运行进程 | `process_keywords` / `binary_names` | 进程在跑（中间件、数据库默认走这条） |
| 系统包 | `package_detect` + `package_names` | Linux 上 rpm / dpkg 已安装，或命中 `so_hints` |
| 已安装路径 | `install_detect` | PATH、Homebrew、npm、安装目录提示；进程不必在跑 |
| macOS App | `app_names` / `app_bundle_ids` | 仅 macOS，扫 `/Applications` 和 `~/Applications` |
| Windows 注册表 | `registry_preset` 等 | 仅 Windows，如 IIS / .NET Framework / SQL Server |

版本来源优先级大致为：操作系统包数据库或卸载注册表 → 二进制元数据（PE / ELF）→ 语言专用解析 → 规则里的 `version_pattern` → 旁路文件 / 路径上的版本号。

## 规则文件

默认读取 `services.yaml`。顶层是 `categories`，每类下有 `services` 列表。

```yaml
categories:
  database:
    name: 数据库及数据生态
    services:
      - name: mysql
        process_keywords: [mysqld]
        binary_names: [mysqld]
        version_pattern: '([\d]+\.[\d.]+)'
```

常用字段：

| 字段 | 作用 |
|---|---|
| `name` | 组件名称（输出「组件名称」） |
| `enterprise` | `true` / `false`。类或单条都可写。`false` 的不入账 |
| `process_keywords` | 命令行关键字 |
| `binary_names` | 可执行文件名 |
| `process_exclude_keywords` | 排除误匹配 |
| `version_pattern` | 从路径 / 元数据里抠版本的正则 |
| `install_detect` | 按已安装路径入账 |
| `install_binary_patterns` | 增强安装检测的文件路径模式，支持 `~`、`${变量}` 与有界通配 |
| `install_binary_names` / `install_binary_regex` | PATH 中查找的文件名模式 / 候选文件名的完整匹配正则 |
| `install_package_patterns` | Linux 安装包名称的完整匹配正则 |
| `package_detect` / `package_names` | 按 rpm / dpkg 入账 |
| `npm_packages` | 全局 npm 包 |
| `app_names` / `app_bundle_ids` | macOS `.app` |
| `install_path_hints` | 常见安装目录 |
| `so_hints` | `.so` 路径提示 |

`system_security`、`vcs` 两类默认 `enterprise: false`，只有显式标了 `enterprise: true` 的条目会入账（例如 sshd、git、svn）。cron、rsyslog、systemd 等默认不出现在结果里。

当前分类：

| category_id | 中文名 |
|---|---|
| system_security | 系统基础与安全服务 |
| system_libs | 高危系统组件 |
| runtime | 编程语言运行环境 |
| web_middleware | Web及应用中间件 |
| cache_mq | 缓存、消息队列与分布式协调 |
| database | 数据库及数据生态 |
| observability | 日志、监控、告警与链路追踪 |
| cloud_native | 云原生与容器全栈组件 |
| gateway_proxy | 网关、代理与调度服务 |
| distributed_storage | 分布式存储 |
| vcs | 版本控制工具 |
| devtools | 开发工具 |
| devops | 持续集成与配置中心 |
| host_security | 主机安全与防护 |
| remote_access | 远程访问 |

## 安全与资源限制

采集按「只读、限时、低优先级」设计，避免拖死业务机：

- 整次采集超时 45 秒（Linux / macOS 用 `SIGALRM`）。超时仍会尽量写出已拿到的主机信息
- 单条外部命令超时 3 秒
- 最多扫描 2000 个进程
- 监听端口只对规则命中的 PID 做 fd 关联，不扫全机
- Linux 上降低 nice，并限制地址空间 / CPU / 打开文件数
- 只打开普通文件，避开 FIFO / 设备导致的阻塞
- CSV 单元格会去掉开头的 `=` `+` `-` `@`，避免 Excel 当公式执行
- 采集过程不移动、不创建业务日志文件

需要 root / 管理员权限时：部分 `/proc/<pid>/exe`、部分包数据库、部分 Windows 注册表在普通用户下可能读不到。能读多少记多少，不会因此中止整次采集。

## 云原生安全平台（CNAPP）

控制台在 `server/`。按「从发现漏洞到修复」组织：攻击面（已上线的资产与暴露风险）→ 深入分析 → 漏洞治理（检测、优先级、一键修复）→ 检测和阻止。

```bash
docker compose up -d --build
# 浏览器打开 http://127.0.0.1:8088
python3 client/python/collect_server_info_v1.6.12_20261211.py -r client/rules/services.yaml --submit http://127.0.0.1:8088/api/ingest
```

详见 `server/README.md`。

## 目录

```text
EDR/
├── client/                                             # 端侧采集器（源码、规则、产物与发布工具）
│   ├── collector_release.json                          # 当前发布版本清单与封包校验
│   ├── rules/services.yaml                             # 组件指纹规则主文件
│   ├── python/
│   │   └── collect_server_info_v1.6.12_20261211.py     # Python 单文件采集器
│   ├── go/                                             # Go 采集器源码、单测与构建脚本
│   ├── releases/v1.6.12_20261211/                      # 按版本归档的各平台二进制产物
│   └── tools/                                          # 发布校验与构建辅助脚本
├── server/                                             # CNAPP 服务端控制台（含资产管理、漏洞治理、情报）
│   ├── server.py / store.py / vulns.py / intel.py / connectors.py / notify.py
│   ├── static/
│   ├── data/
│   └── README.md
├── Dockerfile / docker-compose.yml / .dockerignore
├── README.md                                           # 本文档
└── AGENTS.md                                           # 采集器开发与发布规范
```

运行后默认在脚本同目录生成 `server_info.csv`。

## 风险提示与使用注意事项

> [!WARNING]
> **合规与授权前提**：本工具（含客户端采集器与服务端控制台）仅限用于**已获得明确书面授权**的自有或纳管服务器资产盘点与安全治理。严禁用于任何未经授权的探测、信息收集或系统变更，因违规使用产生的一切法律责任与后果由使用者自行承担。

### 使用注意事项

1. **客户端采集注意事项**
   - **分批灰度执行**：虽然采集器采用只读、限时、低优先级设计，生产环境仍建议先在测试机或少量业务机验证，再通过 Ansible/运维平台分批下发，避开核心业务高峰期。
   - **规则与版本对齐**：部署时请使用 `client/releases/` 中与 `client/collector_release.json` 一致的最新版本；若使用旁路 `services.yaml`，务必同步更新，避免旧规则覆盖新内嵌规则。
   - **结果边界认知**：采集采用有界只读策略（不执行业务程序 `--version`、不遍历全盘），受运行权限（非 root 无法读取部分 `/proc/<pid>/exe`）、容器命名空间及扫描预算影响，结果仅供参考，**未检出不代表目标主机绝对未安装对应组件**。
2. **服务端控制台注意事项**
   - **严禁直接暴露公网**：控制台默认不内置登录认证，必须部署在内网受控区域，并通过防火墙白名单或前置反向代理（HTTPS + 身份认证）限制访问来源。
   - **变更与修复风险**：通过 Ansible 连接器执行漏洞修复或软件包回滚前，务必确认业务兼容性并做好系统快照/数据备份；内核与基础库更新可能要求重启并引发业务中断。
   - **敏感数据与资产保护**：采集产生的 CSV/JSON 及 `server/data/assets.db` 包含主机 IP、MAC、UUID、软件清单等内部资产信息，连接器配置涉及 SSH 凭据与通知令牌，请按企业数据安全规范加密传输与存储，**切勿将 `server/data/` 提交至公开代码仓库或对外泄露**。

### 免责声明

本软件按“现状（AS IS）”提供，不作任何明示或暗示的担保（包括但不限于适销性、特定用途适用性及非侵权性）。作者及维护者不对因使用或无法使用本软件（包括但不限于数据丢失、业务中断、误报/漏报或系统配置变更）所导致的任何直接或间接损失承担责任。

## 版权声明

Copyright © 2026 EDR / CNAPP Asset Collector Project. All rights reserved.

- 本项目源码、规则库及构建产物仅供内部授权安全运维与资产管理使用；未经版权方书面许可，不得用于商业转售或面向第三方的未授权分发。
- 项目依赖的第三方开源组件（如 Python `PyYAML`、Go `gopkg.in/yaml.v3` 等）其版权归各自原作者所有，并遵循对应的开源许可证。
# edr
