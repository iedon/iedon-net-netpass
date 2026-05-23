# NetPass 重写 — 设计文档索引

FreeRADIUS SQL 管理平台（Go + Vue 3 SPA），替代旧的 Authentik LDAP 认证链路。

| 文档 | 内容 |
|---|---|
| [00-overview.md](00-overview.md) | 架构总览、技术选型、关键业务决策、仓库布局、数据流 |
| [01-config.md](01-config.md) | `config.json` 完整 schema 与校验规则 |
| [02-auth-session.md](02-auth-session.md) | OIDC 登录、加密 cookie 会话、角色判定、中间件、CSRF |
| [03-data-layer.md](03-data-layer.md) | sqlc + MySQL、查询清单、连接池、动态查询、并发 |
| [04-api.md](04-api.md) | REST 契约、统一信封/错误码、分页、端点清单 |
| [05-modules.md](05-modules.md) | 各功能板块业务规则、数据映射、权限 |
| [06-user-sync.md](06-user-sync.md) | Authentik 用户同步：性能、不阻塞、竞态、安全闸 |
| [07-frontend.md](07-frontend.md) | Vue 3 SPA、路由、i18n、echarts、组件复用、静态托管 |
| [08-deployment.md](08-deployment.md) | 构建管线、webRoot 静态托管、Docker |
| [09-task-plan.md](09-task-plan.md) | 实施排期、前置验证、人确认点 |
| [REVIEW.md](REVIEW.md) | 高级评审：需求覆盖核对、发现项与处置 |
| [AGENT.md](AGENT.md) | 原始需求 prompt（存档） |

## 已确认决策摘要

- 栈：Go + **chi** + **sqlc** + MySQL；前端 **Vue 3 SPA**（无 SSR），Go 经 `config.server.webRoot` 直接托管 dist（不用 embed，前后端解耦）。
- RADIUS 身份 = Authentik `preferred_username`（claim 可配）。
- 口令 = 每用户一个统一 `Cleartext-Password`（明文、用户可见）；空保存 = 清空本人 radcheck。
- 同步只减不增：用户离开同步组/消失 → 清 radcheck/radreply/radusergroup，**保留 radacct**；radusergroup 日常手动 CRUD。

## 实施进度

- ✅ **阶段 0** 验证：Authentik API / OIDC claims / sqlc 解析 schema（对真实系统）。
- ✅ **阶段 1** 基础层：`internal/{config,db,httputil,i18n}`，含单测，真实库联调。
- ✅ **阶段 2** 认证：`internal/{authentik,auth}` — OIDC 登录/回调/登出、加密 cookie 会话、静默刷新、角色判定（组经核心 API 解析）、中间件、CSRF；服务器启动链与 `/auth/login` 302、`/api/me` 401 实测通过。**浏览器端到端登录待人工实测。**
- ✅ **阶段 3** 自助：`internal/api/{account,usage}` — 口令 GET/PUT（空=清空、事务 upsert、强度校验）、用量 summary/timeseries/sessions（仅本人）；真实库数值实证。
- ✅ **阶段 4** 管理板块：`internal/api/{crud,admin,acctdto}` — 泛型通用 CRUD + 六资源板块（nas/radcheck/radreply/radgroupcheck/radgroupreply/radusergroup）+ 仪表板聚合 + radacct 检索/Get/Update/Delete（Create 由 FreeRADIUS 负责，故略）+ radpostauth/nasreload 只读 + 跨用户 Top/在线；HTTP+真实库全程验证。
- ✅ **阶段 5** 用户同步：`internal/usersync` — diff（L−S）+ 批量事务清理（radcheck/radreply/radusergroup，保留 radacct）+ 安全闸（空远端中止）+ 熔断（删除比例 > maxDeleteRatio）+ 单实例互斥 + 调度（ticker + runOnStartup + 优雅停止）；`POST /api/admin/sync/run`、`GET /api/admin/sync/status`。对真实 Authentik+DB 验证（熔断/正常删除/历史保留/启动自动同步）。
- ✅ **阶段 6** Vue 3 SPA 前端：`web/`（Vite + vue-router + vue-i18n + echarts），复用 auth42 设计系统（`style.scss` 直接移植）。infra：apiClient（信封/CSRF 头/401→登录）、i18n（en/zh-CN/zh-TW/ja）、路由守卫（按 /api/me 角色）、主题/toast。布局 AppNav+AppSidebar。复用组件 CrudTable（配置驱动，六资源共用）+Modal+Pagination。页面：Account（口令）、Usage（echarts 时序+会话）、Dashboard（卡片+图表）、6 资源 CRUD、Radacct、Sync、404。`vue-tsc` 类型检查 + `vite build` 通过。**浏览器视觉效果待人工确认。**
- ✅ **静态托管**（原阶段 7 的一部分）：`config.server.webRoot` 让 Go 直接托管 `web/dist`（`httputil.SPAHandler`，`http.Dir` 防穿越 + history 回退）；实测 `/`、`/account` 回退、`/assets/*`、`/api`、`/auth` 均正确。`chimw.RealIP`（已弃用）替换为配置驱动的 `httputil.RealIP`。
- ✅ **阶段 7** 打包：`Makefile`（gen/web/build/run/dev/lint/test/docker）、多阶段 `Dockerfile`（bun 构建 dist + golang 构建二进制 + distroless 运行时含 `/web/dist`）、`docker-compose.yml`（挂载 config.json，外部 MySQL）、`.dockerignore`。`go build` 本地验证通过（`make`/`docker build` 未在本机执行）。

> **实现计划（阶段 0–7）全部完成。**
> 验证工具：`cmd/{dbcheck,authcheck,acctcheck,crudcheck,dashcheck,synccheck}`（开发期联调用）。
> 待人工实测：浏览器端到端 OIDC 登录、前端视觉效果、`docker build`。
> 待办增强：列表动态过滤（radacct/规则表按字段检索）目前为基础分页，后续用 squirrel 补；NAS secret 在列表是否脱敏。

## 本地运行（开发）

```
# 后端（:8080）
go run ./cmd/netpass -config config.json
# 前端（:5173，代理 /api 与 /auth 到 :8080）
cd web && bun run dev
# 或单进程：先 bun run build 产出 web/dist，config.webRoot 指向它，仅起后端，浏览器开 :8080
```
