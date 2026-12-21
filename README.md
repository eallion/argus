# Argus - SSL 证书与域名到期监控系统

基于 Go 开发的轻量级、全功能 SSL 证书与域名到期监控系统。提供现代化 Web 控制台、单管理员账号安全鉴权、嵌入式 SQLite 数据持久化与多渠道告警通知。所有配置均直接在 Web 界面完成，无需任何繁琐的 YAML 配置文件。

> [!NOTE]
> Argus（阿耳戈斯）：希腊神话中的百眼巨人。  
> 全部代码基于 AI 构建 [b7a77ae](https://github.com/eallion/argus/commit/b7a77ae44233206d612bdcaebb44ba8a741ade8f)。  

---

## 核心特性

- **可视化 Web 控制台**：单二进制内嵌 React + TypeScript + Vite 前端，采用 Cloudflare Kumo 与 Base UI 组件体系，支持深浅色主题、SSE 实时刷新、服务端分页与手动任务完成通知。
- **开箱即用，零配置启动**：无需预先编写或挂载任何 YAML 文件，启动容器即可在 Web 界面完成域名增删、周期调整与通知配置。
- **安全与防护体系**：
  - 首次运行自动引导初始化管理员账号与高强度密码，基于 HTTP-Only Cookie 与安全 Session 鉴权。
  - **Passkey 无密码认证**：支持 Bitwarden 密码管理器插件、Touch ID、Windows Hello、YubiKey 等硬件生物识别凭证。
  - **两步验证 (2FA / TOTP)**：支持 Bitwarden、1Password、Google Authenticator 等动态 6 位口令二次防护。
  - **Cloudflare Turnstile 人机验证**：登录页智能防撞库防护，且验证通过后若密码输错免除重复验证。
- **SSL 证书巡检**：基于 Go 标准库 `crypto/tls` 与 `crypto/x509` 进行直连握手与验证，提取完整证书链、中间证书到期时间、TLS 版本/套件、OCSP 吊销状态、HSTS（可选）与证书指纹；证书非续期窗口内的指纹变化会触发安全告警。即使证书过期也可完整提取元数据并准确报告。
- **灵活的监控目标模式**：可单独开启 SSL 巡检、域名到期巡检，或同时关闭两者使用“不检查（仅记录目标）”模式，适用于 SMTP、DDNS 等仅需保留记录的目标；仅开启域名到期巡检时，SSL 列显示 `仅监控 RDAP`，两者都关闭时显示 `不监控`；域名过期巡检仅支持根域名（Apex Domain），子域名在编辑面板中不可开启。
- **列表排序、筛选与置顶**：主域名列表支持按主域名、域名注册到期排序；全部目标列表支持按监控目标、SSL 证书有效期排序，默认将不监控目标排在最后再按名称排序；各列支持类似 Excel 的可用项多选筛选：主域名与监控目标按列内徽标筛选（平台/NS 厂商、非标端口、计划、多主机、免打扰、自动续期等），RDAP 与 SSL 按状态筛选，子域名监控概况按概况徽标筛选；顶部“托管平台自动续期”卡片可直接筛选自动续期目标；两个列表均支持手动置顶多个主域名或目标，不再自动置顶根域名与 www 域名。
- **分区解析与多主机模式 (Multi-Host SNI)**：针对境内外不同 CDN、多机房独立申请维护证书的场景，支持为单个域名配置多个探测主机/IP 列表（含备注别名），也可开启自动探测全部 A/AAAA 记录；直连各节点独立完成 SNI 握手与证书巡检，告警精准定位到具体异常节点。
- **域名到期巡检 (RDAP)**：采用标准 RDAP 协议（RFC 7483 / 9083）解析注册到期时间，输入根域名时自动开启，子域（含 `www.` 域名）智能跳过；结果按可注册域名缓存 12 小时并复用 HTTP 连接。
- **托管平台 / 解析厂商识别**：通过 CNAME、NS 与 IP ASN 综合识别域名背后的 CDN、云厂商或 DNS 解析商；NS 接入可识别 EdgeOne（`qeodns.com`、`edgeone.ai`）与阿里云 ESA（`ns.atrustdns.com`）；实际权威 NS 优先于同步配置中的解析商，迁移解析平台后识别结果会随之更新；主域名列表展示 NS 解析厂商，监控目标列表展示托管平台；典型内网 IP（含 Tailscale/CGNAT `100.64.0.0/10`）标记为“内网”，家宽或未知厂商标记为“其他”。识别随目标自身的巡检周期执行，不额外增加定时任务；可在编辑目标时“锁定平台”手动指定名称，锁定后不再被自动识别覆盖，取消锁定即恢复自动识别。
- **阶梯式告警策略**：四级预警阶梯（30 天临期关注、15 天预警注意、7 天橙色警告、3 天红色极危告警）；支持按证书指纹聚合批量告警、失败通知持久化重试、全局维护窗口静默与通知消息头部的面板回跳链接；仅解析到内网地址的监控目标不会进入告警通知。
- **自动续期平台识别**：复用 DNS 提供商凭据（支持同一平台多账号），不单独保存自动续期 AccessKey；腾讯云 DNS / 阿里云 DNS 凭据在具备对应只读权限时也会尝试用于 EdgeOne / ESA 识别；仅依据平台 API 的权威结果判断是否自动续期：Cloudflare Universal/Advanced、阿里云 ESA 免费证书、EdgeOne 免费证书等；凭据无权限时在目标上明确提示 `续期凭据无权限`；未确认的平台不显示标签，多吉云暂不自动判定。成功识别结果缓存 24 小时，未识别或失败的尝试会在下次巡检重试；支持人工覆盖，识别为自动续期后只在续期窗口过期仍未换证时告警。
- **安全的 DNS 自动同步**：按声明式对账模型实现，仅删除同步规则创建/接管的域名；DNS 记录缺失先进入待删除状态（不发通知、不巡检），连续第二次同步仍缺失或超过宽限期才真正删除；具备空结果/异常骤降保护、批量删除阈值、单次同步互斥、重试退避与完整同步审计记录；同步规则列表支持按 API 凭据筛选。
- **可观测性**：内置 `/healthz`、`/readyz`、`/metrics`（Prometheus 文本格式）与 `/api/v1/status`（支持 API Token Bearer 鉴权）；记录检查历史并支持历史与通知数据自动保留清理。
- **批量导入与数据备份**：
  - **文本列表批量导入**：支持一行一个域名快速批量录入，自动剥离 URL 协议头、自动提取自定义端口、自动跳过重复已有项。
  - **全量配置备份 (JSON)**：一键导出所有监控目标与系统/通知/安全配置，支持备份文件上传一键恢复。
  - **纯文本域名导出 (TXT)**：导出干净的一行一个域名文本，便于二次整理与跨平台迁移。
- **多渠道通知服务**：
  - **下拉式便捷添加**：支持 Telegram、Bark (iOS)、Discord、Slack、SMTP 邮件、Ntfy、Gotify、PushPlus 及通用 Webhook，告别手写复杂 URL。
  - **扩展 Apprise 架构**：可选联动 Apprise API 扩展飞书、钉钉、企业微信等 100+ 渠道。
  - **无死角在线测试**：自带有效渠道前置校验，防止空跑误报。
- **嵌入式数据持久化**：采用纯 Go 驱动的嵌入式 SQLite（`modernc.org/sqlite`，无需 CGO），数据安全保存在单文件数据库中。
- **现代化多架构容器**：支持 `linux/amd64` 与 `linux/arm64`，利用 Buildx 原生交叉编译极速构建，内置健康检查探针。

---

## 快速开始

### 方式一：Docker Compose 运行（推荐）

1. **启动容器**：

   ```bash
   docker compose up -d
   ```

2. **访问控制台**：
   在浏览器中打开 `http://localhost:42905`，首次访问将引导创建管理员账号。

### 方式二：本地开发与调试 (Go 原生)

1. **构建前端**：

   ```bash
   cd frontend && npm install && npm run build && cd ..
   ```

2. **启动服务**：

   ```bash
   go run .
   ```

3. 服务将在本地 `http://localhost:42905` 启动，SQLite 数据库将自动创建在 `./data/argus.db`。

### 环境变量

- `PORT`：Web 服务端口，默认 `42905`
- `DB_PATH`：SQLite 数据库路径，默认 `data/argus.db`
- `TZ`：展示与定时通知使用的时区
- `ARGUS_PANEL_URL` / `PANEL_URL`：通知消息头部的 Argus 面板地址兜底（优先级低于界面设置中的“面板公网地址”）

### 平台凭据与权限

同一云平台同一账号只需在“设置 → API 凭据”保存一套凭据，DNS 自动同步与自动续期识别共用；同一平台可保存多个账号，识别时会依次尝试匹配。

| 平台 | 用途 | 所需权限 |
| --- | --- | --- |
| Cloudflare | DNS 同步 | `Zone:Read`、`DNS:Read` |
| Cloudflare | 自动续期识别 | `SSL and Certificates Read` |
| 阿里云 ESA | DNS 同步 | `AliyunESAReadOnlyAccess`（含 `ListSites`、`ListRecords`） |
| 阿里云 ESA | 自动续期识别 | `esa:ListCertificates` |
| 腾讯云 EdgeOne | DNS 同步 / 自动续期识别 | `QcloudTEOReadOnlyAccess`（含 `DescribeZones`、`DescribeAccelerationDomains`、`DescribeDnsRecords`） |
| 其他 DNS 提供商 | DNS 同步 | 以“API 凭据”表单中的权限说明为准 |

说明：

- 凭据权限不足时，目标列表会显示 `续期凭据无权限`，证书详情中展示具体错误。
- 腾讯 DNSPod（`tencent`）凭据可与 EdgeOne 共用同一 SecretId/SecretKey，阿里云 DNS（`aliyun`）凭据可与 ESA 共用同一 AccessKey；只要对应账号具备上述只读权限，无需重复添加。
- 多吉云 DogeCloud 暂不自动判定“证书无忧”，可手动覆盖自动续期状态。
- 其他通知渠道（Telegram、SMTP、PushPlus、Webhook 等）与 Cloudflare Turnstile 属于独立服务凭据，不能复用云平台 AccessKey。
- 同步规则中的 `Zone ID / Site ID` 为可选标识字段，不是密钥；留空时自动按域名匹配。

### API 扩展

- `GET /api/renewal/policies`：自动续期平台与默认续期窗口
- `POST /api/domains/{id}/renewal`：手动覆盖/重置单目标自动续期识别
- `GET /api/dns/sync-runs`、`GET /api/dns/sync-runs/{id}/changes`：DNS 同步运行与变更审计
- `GET /api/history`、`GET /api/events`：单目标检测历史与 SSE 实时事件
- `GET /healthz`、`GET /readyz`、`GET /metrics`：健康检查与 Prometheus 指标
- `GET /api/v1/status`：只读状态摘要，支持 `Authorization: Bearer <api_token>`

---

## 目录结构

```
.
├── .github/
│   └── workflows/
│       └── docker-publish.yml  # 多架构 Docker 镜像自动构建与发布工作流
├── auth/                       # 安全与鉴权防护模块
│   ├── totp.go                 # TOTP (RFC 6238) 算法与 OTP 验证
│   ├── turnstile.go            # Cloudflare Turnstile 验证与防重试签名
│   └── webauthn.go             # WebAuthn / Passkey 凭证管理与反向代理适配
├── checker/                    # 网络巡检引擎
│   ├── ssl.go                  # SSL 证书 TLS 握手与 x509 解析
│   └── domain.go               # 域名 RDAP 到期查询与根域名智能识别
├── db/
│   └── db.go                   # SQLite 数据库管理模块（modernc.org/sqlite 纯 Go）
├── notifier/
│   └── notifier.go             # 统一通知调度器（Shoutrrr + Apprise）
├── dns_provider/               # Cloudflare / 阿里云 / 腾讯云 / AWS 等 DNS API 适配
├── hostinfo/                   # CNAME / NS / IP ASN 平台与解析厂商识别
├── server/
│   ├── server.go               # HTTP API 服务端、鉴权中间件与备份恢复路由
│   ├── extras.go               # SSE 事件中心、限流与审计中间件
│   ├── monitor_endpoints.go    # 健康检查、指标、状态摘要与历史接口
│   └── renewal_handlers.go     # 续期识别手动覆盖与同步审计接口
├── frontend/                   # React + TypeScript + Vite 前端源码 (Cloudflare Kumo + Base UI)
├── monitor/                    # 巡检服务、告警引擎、并发调度、历史与重试
├── renewal/                    # 自动续期平台识别、续期窗口与告警策略
├── web/                        # 前端构建产物 (由 Vite 输出并嵌入 Go 二进制)
│   ├── index.html              # 控制台入口页面
│   ├── assets/                 # 带哈希的 JS/CSS 静态资源
│   └── favicon.svg             # 项目矢量图标
├── .gitignore                  # Git 忽略配置
├── compose.yml                 # Docker 编排配置（映射 42905 端口与 ./data 目录）
├── Dockerfile                  # 多阶段跨架构轻量镜像构建文件
├── go.mod                      # Go 模块定义
├── go.sum                      # Go 依赖校验和锁文件
├── main.go                     # 主守护进程、调度引擎与 Web 服务整合
└── README.md                   # 项目说明文档
```
