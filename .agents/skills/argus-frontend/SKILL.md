---
name: argus-frontend
description: >-
  Argus 前端开发与已遇到 Bug 的修复技巧。修改 frontend/src、Dashboard、DomainModal、登录/设置弹窗、列表筛选、徽标、表格布局或构建前端静态资源时使用。
---

# Argus 前端开发与避坑指南

技术栈：React + TypeScript + Vite + @cloudflare/kumo。源码在 `frontend/src`，构建产物输出到 `web/`。

## 构建与提交

- 修改前端后必须执行：

```bash
cd frontend && npm run build
```

- 构建会执行 `tsc --noEmit` 与 `vite build`，并更新 `web/index.html` 与 `web/assets/` 下的哈希文件；提交时必须包含这些构建产物。
- 当前 `web/index.html` 不再使用 `?v=X.Y.Z` 静态资源版本参数，不要依赖旧脚本按 `?v=` 解析版本。
- 没有前端单元测试，至少执行 `npm run build`，并对关键交互做手动核对。

## 已遇到 Bug 与修复技巧

### 1. 徽标不居中 / 基线偏移

- 在 `flex` 行内，不要把 `<Badge>` 放在普通 `<span>` 中直接作为 flex item；带图标与纯文本徽标的基线不同，会导致 `免打扰` 这类徽标上下偏移。
- 徽标外层统一使用：

```tsx
<span title={...} className="inline-flex items-center">
  <Badge variant={...} icon={...}>{label}</Badge>
</span>
```

- 已修复位置：`HostTargetCell` 平台/状态/更多徽标、主域名 NS 徽标、RDAP 到期徽标、SSL 状态徽标。

### 2. 表格内筛选或菜单被裁剪

- 表格外层有 `overflow-x-auto`，普通绝对定位下拉会被裁剪。
- 使用 Kumo `Popover.Root / Trigger / Portal / Positioner / Popup`，通过 Portal 渲染到页面外层。
- 参考 `ColumnFilter` 实现。

### 3. 表格列宽与换行

- `全部目标` 与子域名列表使用固定列宽：`<Table layout="fixed" className="min-w-[900px]">`，并在表头写宽度（当前约 Host 33%、SSL 39%、最近巡检 12%、操作 16%）。
- 表头排序/筛选按钮和徽标容器使用 `whitespace-nowrap`；主域名列表的首列使用 `flex-nowrap`。
- 顶部统计卡片标题使用 `text-sm`；不要用 `text-xs` 导致过小，也不要用更大字号导致换行。
- 长列表内容必须设置最大宽度并截断，悬停 `title` 展示完整内容。

### 4. Host 列域名压缩与“更多”徽标

- `HostTargetCell` 使用隐藏测量层 + `ResizeObserver` 动态计算：
  - 徽标增多时优先压缩域名，域名最少保留 5 个字符加省略号（如 `asdfs…`）。
  - 域名到最小宽度后仍放不下的尾部徽标，统一折叠为 `更多`，不换行。
  - 域名悬停显示完整域名；`更多` 悬停列出被折叠徽标的说明。
- `HostTargetCell` 中可见徽标和筛选用的 `hostBadgeLabels` 必须保持标签一致；被折叠到 `更多` 的徽标仍应能被筛选匹配。

### 5. 列级筛选规则

- 筛选选项来自“该列显示的徽标/状态”，不是唯一域名值：
  - `主域名 (Apex Domain)`：NS/平台厂商徽标、`计划: ...` 徽标。
  - `子域名监控概况`：`需注意`、`正常`、`等待巡检`、`共用证书`。
  - `监控目标 (Host)`：`非标端口`（所有非 443 端口统一归入这一项）、平台厂商、`多主机`、`多节点`、`计划: ...`、`免打扰`、`待删除`、`自动续期 · 平台`、`续期凭据无权限`。
  - `域名注册到期 (RDAP)` 与 `SSL 证书有效期`：状态分类筛选。
- 多选为 OR 语义；文本列支持搜索；显示每个选项的数量；支持全选与清除。
- 切换视图或进入子域名页面时重置列筛选，避免旧筛选导致空列表。

### 6. 状态徽标与编辑限制

- `check_ssl=false` 且 `check_domain=true`：SSL 列显示 `仅监控 RDAP`。
- `check_ssl=false` 且 `check_domain=false`：显示 `不监控`。
- 子域名或 `www` 域名在 `DomainModal` 中禁用 `检查域名过期`，提交时强制 `check_domain=false`。
- 编辑参数只在显式解除平台锁定时清空平台字段，普通编辑不要误清空自动识别结果。

### 7. 排序与置顶

- 置顶项始终排在最前，不因点击列排序被覆盖。
- 默认排序：`不监控` 目标置底，再按名称升序。
- 点击 `主域名`、`域名注册到期`、`监控目标`、`SSL 证书有效期` 表头切换升降序，并显示排序指示。
- 根域名与 `www` 不再自动置顶；只保留手动置顶。

### 8. 删除与覆盖确认

- 持久化删除操作必须使用 `requestConfirm` 二次确认，包括删除监控目标、Passkey、DNS 凭据、DNS 同步规则、单条通知、清空通知、通知渠道、备份恢复覆盖设置。
- 仅修改本地未保存表单的删除（例如删除多主机节点、清空导入文本框）可不加确认。

## 关键文件

- `frontend/src/components/Dashboard.tsx`：列表、排序、筛选、`HostTargetCell`、列级筛选器、状态徽标。
- `frontend/src/components/DomainModal.tsx`：目标编辑、子域名 RDAP 限制、平台锁定、删除目标。
- `frontend/src/components/NotificationCenter.tsx`、`ChannelsPanel.tsx`、`ImportModal.tsx`：删除与恢复确认。
- `frontend/src/App.tsx`：全局确认弹窗 `requestConfirm` 与各弹窗连接。
- `frontend/src/utils.ts`：`sslStatusInfo`、`domainExpiryInfo` 等状态分类。
