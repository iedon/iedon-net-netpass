# 00 — 架构总览 (Architecture Overview)

> 本文档是 iEdon-Net NetPass 重写版（Go）的总纲。其余 `0x-*.md` 为各子系统详设，`09-task-plan.md` 为实施排期，`REVIEW.md` 为评审记录。

## 1. 项目定位

一个**稍加定制的 FreeRADIUS SQL 管理平台**，替代旧的 `Authentik LDAP Outpost` 认证链路。

- 旧链路：`用户 → OIDC → Authentik`（密码存 Authentik Attributes）；`FreeRADIUS → Authentik Outpost LDAP → Authentik`（PEAP/MS-CHAPv2）。痛点：LDAP 慢、强耦合 Authentik、旧代码简陋。
- 新链路：`用户 → OIDC → Authentik`（仅用于登录鉴权）；**口令与认证规则全部落 MySQL（FreeRADIUS 公版 schema）**；`FreeRADIUS → MySQL` 直接跑 `radcheck`。本系统是这套 MySQL 数据的管理面板 + 用户自助门户 + Authentik 用户同步器。

认证本质：NAS 发起认证 → FreeRADIUS 跑一遍 `radcheck`（按 `attribute/op/value`） → `Access-Accept` / `Access-Reject`。本系统不参与实时认证，只管理 FreeRADIUS 读取的数据。

## 2. 技术选型（已与人确认）

| 维度 | 选择 | 理由 |
|---|---|---|
| 后端语言 | Go | 需求指定 |
| Web 框架 | **chi** | 基于 `net/http`、轻量、无魔法、中间件生态成熟 |
| DB 访问 | **sqlc** | 由 SQL 生成类型安全代码，零运行时反射，静态安全，性能最佳；schema 固定最适用 |
| 前端 | **Vue 3 SPA**（Vite，无 SSR） | 内网登录后工具无 SEO 需求；复用参考项目 auth42 设计系统与组件；echarts 图表板块友好 |
| 前后端边界 | Go 提供 **JSON API**，Vue 为纯 SPA | 低耦合、高内聚 |
| 打包/部署 | **Go 二进制 + dist 目录**（`config.server.webRoot` 直接托管，不用 `embed.FS`） | 前后端解耦构建；`webRoot` 留空则纯 API（前端可交 Nginx/CDN） |
| 配置 | **集中式 `config.json`** | 需求强制；不用 `.env` |
| i18n | 前端 vue-i18n + 后端轻量 i18n（错误信息） | 复用参考项目 i18n 资产 |

> 设计语言参考：`C:\Users\iedon\Projects\iedon-net-frontend`（Vue 3 + Vite SSR + Hono + vue-i18n + vue-router + echarts，自研 "auth42" SCSS 设计系统：暖铜色 accent、明暗主题、玻璃导航、卡片辉光、data-table、modal、toast、pagination、sidebar 布局）。本项目复用其设计系统与通用组件，但**改为 SPA、后端换 Go**。

## 3. 已确认的关键业务决策

1. **RADIUS 身份** = Authentik `preferred_username`（即用户连 Wi-Fi/VPN 时输入的登录名，如 `guest`）。具体取哪个 OIDC claim 在 `config.json` 配置。`radcheck.username` / `radacct.username` / `radusergroup.username` 均使用该身份。
2. **上网口令** = 每用户**一个统一** `Cleartext-Password`（`radcheck` 中 `attribute='Cleartext-Password'`, `op=':='`），Wi-Fi/VPN/Proxy 共用。明文存储、用户可见（需求明确）。
3. **用户同步删除语义** = 仅当用户不再属于任一配置组（或从 Authentik 消失）时，清除其 `radcheck` / `radreply` / `radusergroup` 行（断网）；**保留 `radacct` 计费历史**供审计与用户查阅。
4. **radusergroup** = 管理员**纯手动 CRUD** 板块。同步器**从不新增/映射** `radusergroup`；仅在清理"消失用户"时顺带删除其遗留 `radusergroup` 行（孤儿清理）。日常归组由管理员手动完成。

## 4. 权限模型（两层）

OIDC 登录成功后，依据返回的组信息判定角色（组名/字段均在 `config.json` 配置）：

- **管理员**：属于 `config.adminGroups` 中任一组。可见并 CRUD 所有管理板块；无视"写权限组"限制。
- **普通用户**：非管理员。
  - 属于 `config.userGroups`（如 `["Wi-Fi Users","VPN Users"]`）任一组 → 可对**个人中心**做 CUD（设/改/清自己的口令）。
  - 不属于任何 `userGroups`（被剥夺权限）→ 仍可登录，仅可**只读**查阅自己的上网记录，不能写口令。

权限是 API 层强制（middleware + handler 校验），前端仅做展示隐藏。

## 5. 功能板块 → 表 → 可见性

| 板块 | 主表 | 可见/可操作 |
|---|---|---|
| 个人中心（用户首页） | `radcheck`(本人 Cleartext-Password) | 所有登录用户可见；仅 `userGroups` 成员可 CUD |
| 上网记录查询 | `radacct`(本人) | 所有登录用户只读查自己 |
| 仪表板（管理员首页） | 多表聚合 | 仅管理员 |
| NAS（接入控制器） | `nas` | 仅管理员 CRUD |
| 记账信息 | `radacct` | 仅管理员 CRUD |
| 验证规则 | `radcheck` | 仅管理员 CRUD |
| 响应规则 | `radreply` | 仅管理员 CRUD |
| 用户组验证规则 | `radgroupcheck` | 仅管理员 CRUD |
| 用户组响应规则 | `radgroupreply` | 仅管理员 CRUD |
| 用户组绑定 | `radusergroup` | 仅管理员 CRUD（手动） |

> `nasreload` / `radpostauth` 为 FreeRADIUS 内部表：`nasreload` 只读（用于 NAS 板块显示最近 reload 时间）；`radpostauth` 可在仪表板/记录中只读展示认证审计。

## 6. 仓库布局（目标）

```
re-arch/
├── config.json                # 运行配置（gitignore；提交 config.sample.json）
├── config.sample.json
├── go.mod / go.sum
├── sqlc.yaml                  # sqlc 配置
├── Makefile                   # build/dev/gen/lint/test
├── Dockerfile / docker-compose.yml
├── sql/
│   ├── schema.sql             # FreeRADIUS DDL（已有，sqlc 读取）
│   └── queries/               # sqlc 输入：每表一份 *.sql
├── cmd/netpass/main.go        # 入口：装配 config/db/router/scheduler
├── internal/
│   ├── config/                # config.json 加载与校验
│   ├── db/                    # sqlc 生成代码 (gen/) + 连接池封装
│   ├── auth/                  # OIDC、session、角色判定、中间件
│   ├── authentik/             # Authentik REST 客户端
│   ├── sync/                  # 用户同步器 + 调度
│   ├── api/                   # chi 路由 + 各板块 handler
│   │   ├── nas/ radacct/ radcheck/ radreply/
│   │   ├── radgroupcheck/ radgroupreply/ radusergroup/
│   │   ├── dashboard/ usage/ account/
│   ├── httputil/              # 统一响应、分页、错误、校验
│   └── i18n/                  # 后端错误信息 i18n
├── web/                       # Vue 3 SPA 源码（Vite）
│   ├── src/ ...               # 复用 auth42 设计系统
│   └── dist/                  # 构建产物（由 config.server.webRoot 托管）
└── doc/                       # 本设计文档目录
```

> `internal/` 强制封装，外部不可导入，符合低耦合。各板块 handler 仅依赖 `db` 生成的 querier 接口与 `httputil`，互不依赖。

## 7. 数据流总图

```
                    ┌────────────────────────────┐
   浏览器 (Vue SPA) │  /            -> SPA 静态资源 │
        │           │  /api/*       -> JSON API    │
        │  Cookie   │  /auth/*      -> OIDC 流程    │
        ▼           └────────────────────────────┘
   ┌─────────────────────── Go 单一二进制 ───────────────────────┐
   │  chi router                                                 │
   │   ├─ auth middleware (session→user→role)                    │
   │   ├─ api handlers ── sqlc querier ──► MySQL (freeradius)     │
   │   └─ webRoot(web/dist) 静态资源 + SPA 回退                   │
   │  scheduler ── sync ── Authentik REST API                    │
   │                          │                                  │
   │                          └─ diff & cleanup ─► MySQL          │
   └─────────────────────────────────────────────────────────────┘
            ▲                                   ▲
   OIDC 登录 │                                   │ FreeRADIUS 直接读 radcheck/radgroup*
   Authentik ┘                          NAS ──► FreeRADIUS (独立部署，非本系统)
```

## 8. 横切关注点

- **线程/并发安全**：DB 经 `*sql.DB` 连接池（并发安全）；sqlc 生成的 `Queries` 无共享可变状态；同步器单实例、用 context + 取消、与 HTTP 请求互不阻塞（详见 06）。
- **静态安全**：sqlc 编译期类型检查；config 启动时校验并 fail-fast。
- **统一错误/响应**：所有 API 走 `httputil` 统一信封与错误码（详见 04）。
- **安全**：沿用旧系统安全响应头；OIDC state/nonce 校验；口令明文为需求强制（仅此处例外，文档显著标注）。
```
