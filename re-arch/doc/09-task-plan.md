# 09 — 实施计划 (Task Plan)

按依赖顺序排期。每个任务给出**前置校验**（避免瞎猜）与**完成判据**。标 ⚠️ 的任务含"必须先用真实环境验证接口"的前置项。

## 阶段 0 — 前置验证（✅ 全部完成 2026-05-23）

| ID | 任务 | 结果 |
|---|---|---|
| T0 | 验证 Authentik API："按组分页取用户"端点/字段 | ✅ `GET /core/users/?groups_by_name=<g>&page=&page_size=` 可用；`?username=` 取单用户 `groups_obj[].name` |
| T1 | 验证 OIDC claims：`preferred_username`、`groups` | ✅ `preferred_username` 确认；token **不含 groups**（scopes=openid/profile/email）→ 改为经核心 API 解析组（02 §4.1） |
| T2 | 验证 sqlc 解析 schema 并对真实库可用 | ✅ `sqlc generate` 产出 dbgen，`go build/vet` 绿；`cmd/dbcheck` 连真实 MySQL（172.23.91.133）跑通 CountNas/Radcheck/Radacct + ListRadacct，类型正确 |

> 阶段 0 产物：`go.mod`、`sqlc.yaml`、`sql/schema.sqlc.sql`、`sql/queries/*.sql`、`internal/db/dbgen/*`、`cmd/dbcheck`、`config.json`(gitignored)、`config.sample.json`。

## 阶段 1 — 骨架与数据层

| ID | 任务 | 依赖 | 完成判据 |
|---|---|---|---|
| T3 | `go mod init`、目录骨架、Makefile、sqlc.yaml | T2 | `make gen` 通过 |
| T4 | `internal/config`：加载+默认+校验 + `config.sample.json` | — | 单测覆盖校验分支 |
| T5 | `internal/db`：连接池、`dbgen` 集成、`WithTx` | T3 | Ping 成功，启动 fail-fast |
| T6 | `sql/queries/*.sql`：各表 CRUD + List/Count + 同步查询 | T2 | sqlc 生成全部 querier |
| T7 | `internal/httputil`：响应信封、错误码、分页、排序白名单 | — | 单测 |
| T8 | `internal/i18n`：后端错误信息多语言 | — | — |

## 阶段 2 — 认证与授权

| ID | 任务 | 依赖 | 完成判据 |
|---|---|---|---|
| T9 | `internal/auth`：OIDC 登录/回调/登出（go-oidc + oauth2） | T1,T4 | 能完成一次真实登录拿到 claims |
| T10 | 加密 cookie session + 静默刷新 | T9 | 会话持久、过期/刷新生效 |
| T11 | 角色判定 + 中间件（RequireSession/RequireAdmin/CanWrite） | T10 | 权限矩阵单测/集成测 |
| T12 | `/api/me` | T11 | 返回正确角色 |

## 阶段 3 — 自助板块（用户价值最先可用）

| ID | 任务 | 依赖 | 完成判据 |
|---|---|---|---|
| T13 | 个人中心 API：GET/PUT password（强度校验、空=清空、事务 upsert） | T6,T11 | 设/改/清口令端到端 |
| T14 | 上网记录 API：summary/timeseries/sessions（仅本人） | T6,T11 | 数据正确、越权被拒 |

## 阶段 4 — 管理板块

| ID | 任务 | 依赖 | 完成判据 |
|---|---|---|---|
| T15 | 通用 CRUD handler（泛型）+ 排序/过滤/分页 | T7 | 复用就绪 |
| T16 | nas / radcheck / radreply / radgroupcheck / radgroupreply / radusergroup CRUD | T15 | 七资源 CRUD 通过 |
| T17 | radacct 检索 + CRUD + 管理员跨用户 usage | T15 | 过滤/聚合正确 |
| T18 | 仪表板聚合 API | T6 | 各卡片/图表数据正确 |
| T19 | radpostauth / nasreload 只读 | T6 | — |

## 阶段 5 — 用户同步

| ID | 任务 | 依赖 | 完成判据 |
|---|---|---|---|
| T20 | `internal/authentik` 客户端（分页取组成员） | T0 | 拉取并集去重正确 |
| T21 | `internal/sync`：diff + 批量清理 + 安全闸/熔断 + 互斥 | T20,T6 | 误删防护生效；只清认证表保留 radacct |
| T22 | 调度（ticker + runOnStartup + 优雅关闭）+ 手动触发/状态 API | T21 | 周期运行、可手动、可观测 |

## 阶段 6 — 前端

| ID | 任务 | 依赖 | 完成判据 |
|---|---|---|---|
| T23 | `web/` 脚手架，移植 auth42 SCSS + 通用组件 + apiClient + i18n | — | 布局/主题/语言可用 |
| T24 | 个人中心 + 上网记录页（含 echarts） | T13,T14,T23 | 端到端可用 |
| T25 | `CrudTable`/`AttrRuleEditor` + 七管理 CRUD 页 | T16,T23 | 复用、CRUD 可用 |
| T26 | 仪表板页（图表卡片）+ 同步状态页 | T18,T22,T23 | — |
| T27 | 路由守卫、401/403 处理、按角色导航 | T12,T23 | 权限 UX 正确 |

## 阶段 7 — 集成、嵌入、交付

| ID | 任务 | 依赖 | 完成判据 |
|---|---|---|---|
| T28 | `config.webRoot` 托管 dist + SPA history fallback | T23 | 二进制 + dist 跑通全栈 |
| T29 | Dockerfile 多阶段 + compose | T28 | 镜像可运行 |
| T30 | 端到端联调 + 关键路径测试 + README | 全部 | 主路径与边界验证、UI 实测 |

## 实施纪律（呼应需求"八荣八耻"）

- **接口先查后写**：T0/T1/T2 未过，不写依赖其结果的代码。
- **主动测试**：每阶段交付前自测（单测 + 真实环境联调），不跳过验证。
- **复用优先**：CRUD/规则编辑/表格组件做成通用件，不重复造轮子。
- **遵循架构**：handler 仅依赖 querier/httputil/i18n/config；internal 封装；DTO 与 dbgen 解耦。
- **诚实无知**：遇到 schema/API/业务不确定，停下来问人，不臆想。

## 建议的人确认点

1. 阶段 0 验证结果（尤其 Authentik API 实际形态）。
2. 完成设计评审（REVIEW.md）后，是否按本计划开始编码。
3. 是否需要数据库迁移工具（如 golang-migrate）管理 schema（当前假设 schema 已由 DBA/FreeRADIUS 维护，本系统只读取结构）。
```
