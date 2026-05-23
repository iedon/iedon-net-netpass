# 04 — REST API 契约

`internal/api`。前缀 `/api`。所有响应 JSON，统一信封与错误码。前端 SPA 仅消费这些端点。

## 1. 统一响应信封

成功：
```json
{ "ok": true, "data": <payload>, "meta": { "page": 1, "pageSize": 20, "total": 137 } }
```
失败：
```json
{ "ok": false, "error": { "code": "VALIDATION", "message": "本地化后的信息", "fields": {"value": "必填"} } }
```

错误码（`httputil`）：`UNAUTHENTICATED`(401)、`FORBIDDEN`(403)、`NOT_FOUND`(404)、`VALIDATION`(422)、`CONFLICT`(409)、`INTERNAL`(500)、`UPSTREAM`(502，Authentik/DB 故障)。`message` 经后端 i18n 按请求 locale 本地化。

## 2. 通用查询参数（列表类）

- 分页：`page`(默认1)、`pageSize`(默认20，上限100)。
- 排序：`sort`(字段名，白名单校验)、`order`(asc|desc)。
- 搜索/过滤：各端点声明（见下）。所有过滤值参数化绑定。

## 3. 端点清单

### 3.1 会话 / 自助（登录即可）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/me` | 当前用户 { username, displayName, email, groups, role, canWrite } |
| GET | `/api/account/password` | 取本人已设口令（明文，需求要求可见）+ 强度规则 |
| PUT | `/api/account/password` | 设/改本人口令；body `{ "password": "..." }`；空字符串=清空。**需 canWrite，否则 403** |
| GET | `/api/usage/summary` | 本人用量概览（今日/本月流量、在线状态、最近会话） |
| GET | `/api/usage/timeseries` | 本人时序用量；params `granularity=hour\|day\|month`、`from`、`to` |
| GET | `/api/usage/sessions` | 本人 radacct 会话列表（分页、过滤 nas/ip/mac/service/时间段） |

> `PUT /api/account/password`：空 → `ClearUserPassword`（删本人所有 radcheck）；非空 → 校验强度 → 事务 upsert `Cleartext-Password`（见 05）。

### 3.2 管理 — 仪表板（仅管理员）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/admin/dashboard` | 聚合：totalUsers、totalNas、currentlyOnline、todayAuthAttempts(成功/失败)、最近连接、近30天 Top 用户、流量趋势 |

### 3.3 管理 — 资源 CRUD（仅管理员）

对以下资源提供 RESTful 标准集（`L`ist/`G`et/`C`reate/`U`pdate/`D`elete）：

| 资源 | 基路径 | 列表过滤 | 备注 |
|---|---|---|---|
| NAS | `/api/admin/nas` | nasname/shortname/type 模糊 | secret 写入；列表脱敏可选 |
| 记账 radacct | `/api/admin/radacct` | username/nasip/framedip/mac/service/online/时间段 | 含 Create/Update/Delete（需求要求） |
| 验证规则 radcheck | `/api/admin/radcheck` | username/attribute | 全量（含口令行） |
| 响应规则 radreply | `/api/admin/radreply` | username/attribute | |
| 组验证 radgroupcheck | `/api/admin/radgroupcheck` | groupname/attribute | |
| 组响应 radgroupreply | `/api/admin/radgroupreply` | groupname/attribute | |
| 用户组绑定 radusergroup | `/api/admin/radusergroup` | username/groupname | 手动管理（priority） |

标准动词：
```
GET    /api/admin/{res}            列表 (分页/排序/过滤)
GET    /api/admin/{res}/{id}       单条
POST   /api/admin/{res}            新建  → 201 + data
PUT    /api/admin/{res}/{id}       全量更新
DELETE /api/admin/{res}/{id}       删除  → 204
```

### 3.4 管理 — 跨用户用量 / 辅助（仅管理员）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/admin/usage/top` | Top 用户（流量/时长），params `period`、`metric`、`limit` |
| GET | `/api/admin/usage/online` | 当前在线会话列表 |
| GET | `/api/admin/postauth` | radpostauth 认证审计（只读、分页） |
| GET | `/api/admin/nasreload` | nasreload 最近 reload 时间（只读） |
| POST | `/api/admin/sync/run` | 手动触发一次用户同步（异步，返回任务状态） |
| GET | `/api/admin/sync/status` | 最近一次同步结果（开始/结束/新增删除计数/错误） |

## 4. 校验

- 入参用结构体 + 校验（`go-playground/validator` 或手写）；attribute/op/value 字段：`op` 必须 ∈ FreeRADIUS 合法操作符白名单（`==`,`:=`,`+=`,`=`,`!=`,`>`,`>=`,`<`,`<=`,`=~`,`!~`,`=*`,`!*`）。
- 口令强度按 `config.password.*` 校验，错误信息走 i18n。
- 删除/更新前校验存在性 → 404。

## 5. handler 组织

- 每资源一个子包，内含 `routes.go`(注册)、`handler.go`、`dto.go`。
- handler 仅依赖：`dbgen.Querier`、`httputil`、`i18n`、`config`（只读）。彼此不依赖 → 低耦合。
- 通用 CRUD 用泛型/小工具减少重复（Go 1.22 泛型封装 `crud.Handler[T]`），但保持可读，不过度抽象。

## 6. 安全

- 所有写操作校验角色/CanWrite。
- radacct/radcheck 跨用户数据**仅** `/api/admin/*` 暴露；自助端点强制 `WHERE username = session.Username`，杜绝越权查他人。
- 速率限制（可选，后续）：登录与口令写入端点。
```
