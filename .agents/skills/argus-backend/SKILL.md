---
name: argus-backend
description: >-
  Argus Go 后端开发与已遇到 Bug 的修复技巧。修改 db、monitor、hostinfo、renewal、server、dns_provider、通知逻辑或数据库同步逻辑时使用。
---

# Argus 后端开发与避坑指南

模块：`db`（SQLite 持久化）、`monitor`（巡检与告警）、`hostinfo`（平台/NS/内网识别）、`renewal`（自动续期识别）、`server`（HTTP API 与 DNS 同步）、`notifier`、`dns_provider`。

## 已遇到 Bug 与修复技巧

### 1. SQLite 游标嵌套查询死锁

- SQLite 驱动对同一连接不能在被 `rows` 占用的同时再执行 `QueryRow`/`Exec`，否则测试会卡死。
- 正确模式：遍历 `rows` 时先只收集数据，随后 `rows.Close()`，再执行后续查询或更新。
- 已修复案例：`db.AdoptOrphanDNSDomains`；不要在处理 `rows` 的循环内部直接再查数据库。

### 2. 内网与私有 IP 判断

- `hostinfo.isPrivateIP` 覆盖：
  - RFC 1918（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）
  - IPv6 ULA `fc00::/7`
  - 回环、链路本地、未指定地址
  - `100.64.0.0/10`（Tailscale / CGNAT）
- IPv4-mapped IPv6 先通过 `ip.To4()` 判断。
- `hostinfo.ContainsPrivateIP(text)` 用于识别错误文本中的私有 IP，例如 `dial tcp 192.168.0.2:443: i/o timeout`。
- `hostinfo.IsPrivateHost(ctx, host)` 要求解析到的全部地址都是私有地址。

### 3. 内网目标不应发送告警

- `monitor.processDomainAlert` 必须同时检查：
  - `PlatformSource == "private"` 或 `PlatformName == "内网"`
  - `SSLError` / `SSLDetails` 中出现私有 IP
  - 当前 DNS 解析结果为私有地址
  - 命中内网则直接跳过，不修改告警状态、不写入通知中心或待发送队列。
- `FlushAggregated` 合并通知刷新时还要对已有待发送告警重复过滤，防止升级前遗留或 DNS 变化导致泄漏；过滤后清理对应 pending 记录。
- 对应测试在 `monitor/alert_test.go`、`hostinfo/hostinfo_test.go`。

### 4. 平台、NS 与解析商识别优先级

- `hostinfo.Detect` 顺序：
  1. CNAME 品牌
  2. IP ASN/ORG
  3. 实际权威 NS 品牌
  4. DNS 同步配置中的解析商兜底
  5. 其他
- 实际权威 NS 必须优先于同步配置，否则迁移解析平台后平台徽标会显示旧解析商。
- 已补充 NS 后缀：
  - 腾讯云 EdgeOne：`qeodns.com`、`edgeone.ai`、`*.eo.dnse*`
  - 阿里云 ESA：`ns.atrustdns.com`
- 主域名列表展示 NS 厂商（`DetectNS`），监控目标列表展示托管平台（`Detect`）。

### 5. 自动续期识别

- `detectRenewalIfNeeded` 的平台提示从 `PlatformName` 与 `NSProvider` 组合推导，修复 DNSPod/EdgeOne NS 接入和阿里云 ESA NS 接入的凭据复用。
- `prioritizeRenewalCreds` 把匹配当前平台的凭据放前面，避免两个平台都有证书时先命中错误平台。
- 凭据复用规则：`tencent` 仅在提示为 `edgeone` 时映射到 EdgeOne，`aliyun` 仅在提示为 `aliyun_esa` 时映射到 ESA；DNS Zone ID 不能当作 TEO/ESA 的 zone/site ID 使用。
- 成功结果缓存 24 小时；空结果或失败下次巡检重试；权限错误写入 `renewal_error`，且只对匹配平台提示的错误上报。

### 6. DNS 同步归属与迁移

- 同一主域名通过应用层去重只保留一条同步规则；后保存的解析商会覆盖前一条。
- `domains.host` 唯一，`BatchAddDomains` 遇到已存在目标直接跳过（先到先得）。
- 删除权归属：`source = dns_sync` 且 `sync_config_id` 匹配当前规则（或为 0）才允许缺失标记/删除。
- 保存规则时调用 `AdoptOrphanDNSDomains` 接管旧规则已删除的孤儿目标，避免删除旧规则后重建导致目标永久失去归属。
- 根域名且开启 RDAP 时有删除保护。

### 7. 数据库结构变更

- 当前项目在 `db.InitDB` 中通过 `CREATE TABLE` + `ALTER TABLE ADD COLUMN ... NOT NULL DEFAULT ...` 做增量字段；新增字段必须同步修改：
  - `Domain`/相关结构体字段
  - 建表与 `ALTER TABLE`
  - `GetAllDomains` 与 `GetDomainByID` 的 SELECT 列表和 `Scan` 参数
  - `UpdateDomain...` 方法
- 变更后运行 `go test ./...` 验证旧数据库打开与扫描不报错。

### 8. 发版与测试

- 后端改动至少执行：

```bash
go vet ./...
go test -race ./...
```

- 前端有改动时额外执行 `cd frontend && npm run build`。
- 发布流程遵循项目 AGENTS.md：每次修复生成 `release: vX.Y.Z` 提交与 lightweight tag；最新 tag 未推送到 `origin` 时用 `git commit --amend` + `git tag -f` 合并；禁止自动 `git push`，不要自动执行 `git rebase` / `git reset`。

## 关键文件

- `hostinfo/hostinfo.go`、`hostinfo/hostinfo_test.go`：平台/NS/内网识别。
- `monitor/service.go`、`monitor/alert.go`、`monitor/check.go`：巡检、续期、告警过滤。
- `db/db.go`、`db/db_test.go`：SQLite 与同步归属。
- `renewal/renewal.go`、`renewal/api.go`：自动续期 API 检测。
- `server/server.go`、`server/renewal_handlers.go`：DNS 同步执行与 API。
