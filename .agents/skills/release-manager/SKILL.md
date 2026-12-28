---
name: release-manager
description: >-
  Argus 版本发布与 Git 标签管理。修复完成后生成 release 提交与 lightweight tag，处理未推送标签的 amend 合并；禁止自动 git push。
---

# Release Manager 智能体指令

本项目每次修复完成后都需要生成发布提交与对应 Git 标签，规则以项目 `AGENTS.md` 为准。

## 版本号来源

- 当前前端由 Vite 构建输出哈希资源，`web/index.html` 不再包含 `?v=X.Y.Z` 查询参数；不要依赖旧的 `?v=` 解析逻辑。
- 版本号从 Git 标签中获取：`git tag --sort=-v:refname | head -n 1`。
- 标签格式：`vMAJOR.MINOR.PATCH`，保持 lightweight tag（当前项目使用 `git tag vX.Y.Z`，不是 annotated/signed tag）。

## 发布前检查

1. 检查工作区：`git status --short`、`git diff --check`；注意不要误提交工作区里无关的暂存文件。
2. 前端有改动时执行 `cd frontend && npm run build`，确保 `web/index.html` 与 `web/assets/` 产物已更新。
3. 后端改动时执行 `go vet ./...` 与 `go test -race ./...`。
4. 检查最新标签是否已推送到远程：

```bash
git ls-remote --tags origin refs/tags/<latest-tag>
```

说明：仓库内的 `scripts/check-version-tag.sh` 仍基于旧 `web/index.html ?v=` 逻辑，不能用于当前 Vite 哈希产物流程；按本 skill 的 Git 标签流程执行。

## 发布流程

### 情况 A：最新标签已出现在 origin

1. 确定下一个 patch 标签，例如最新为 `v1.2.18`，则新版本为 `v1.2.19`。
2. 提交本次变更，提交信息固定为 `release: vX.Y.Z`。
3. 创建 lightweight tag：`git tag vX.Y.Z`。
4. 不执行任何 `git push`；只提示用户手动执行推送。

### 情况 B：最新标签尚未出现在 origin

1. 不递增版本号。
2. 将本次修复合入该标签对应的发布提交：

```bash
git commit --amend -m "release: vX.Y.Z"
git tag -f vX.Y.Z
```

3. 保证本地相对远程只存在一个未推送发布标签；不要在其下再创建第二个领先标签。
4. 不执行任何 `git push`；只提示用户在合并完成后手动推送唯一领先提交与标签。

## 安全与约束

- 严禁自动执行：`git push`、`git rebase`、`git reset`。
- 不连接 SSH。
- 所有命令只在当前项目目录内执行。
- 只提交本次相关变更；注意不要误提交工作区里无关的暂存文件。
- 汇报时说明：版本号、提交 hash、标签名、验证结果、未执行 push。
