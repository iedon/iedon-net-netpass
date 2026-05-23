# 02 — 认证、会话与授权 (Auth / Session / Authz)

`internal/auth`。所有用户必须经 Authentik OIDC 登录方可使用。

## 1. 库选型

- OIDC/OAuth2：`github.com/coreos/go-oidc/v3/oidc` + `golang.org/x/oauth2`。
  - 标准、维护良好、支持 discovery、ID Token 验签、UserInfo。
- 会话：自实现**加密 cookie session**（`gorilla/securecookie` 或基于 `config.session.secret` 的 AEAD 封装）。不引入服务端 session 存储（无状态、单二进制友好、横向扩展无需共享存储）。

> 不复用旧系统的 `@hono/oidc-auth`（JS 库），但沿用其交互模型（cookie 会话 + refresh）。

## 2. 登录流程

```
GET /auth/login
  → 生成 state, nonce, PKCE verifier，存入临时加密 cookie
  → 302 重定向到 Authentik authorize 端点

GET /auth/callback?code&state
  → 校验 state；用 code 换 token；验 ID Token 签名与 nonce
  → 解析 claims：username(=usernameClaim=preferred_username), displayName, email
  → 经 Authentik 核心 API 解析该用户的组（见 §4.1；OIDC token 默认不含 groups）
  → 计算角色（见 §4），写入会话 cookie
  → 302 回到 SPA 首页（按角色落地：管理员→仪表板，用户→个人中心）

GET /auth/logout
  → 清除会话 cookie；可选触发 Authentik end-session
  → 302 回首页

GET /api/me
  → 返回当前会话用户 { username, displayName, email, groups, role, canWrite }
```

## 3. 会话内容（加密 cookie payload）

```go
type Session struct {
    Username    string    // = preferred_username（RADIUS 身份）
    DisplayName string
    Email       string
    Groups      []string  // 来自 groups claim
    Role        Role      // admin | user
    CanWrite    bool      // 是否属于 userGroups（管理员恒 true）
    IssuedAt    time.Time
    ExpiresAt   time.Time
    RefreshAt   time.Time
    // OIDC refresh token（加密存储）用于静默续期
    RefreshToken string
}
```

- Cookie 经 `config.session.secret` 加密+签名（AEAD），客户端不可读改。
- 过期（`ExpiresAt`）→ 要求重新登录。
- 到达 `RefreshAt` 且持有 refresh token → 后台静默刷新 claims（含组信息），重算角色，重写 cookie。**这保证组变更（被剥夺权限）在 ≤refreshInterval 内于本系统生效**。

## 4. 角色与授权判定

### 4.1 组来源（已实证）

当前 OIDC scopes 为 `openid profile email`，**token 不含 groups**。Authentik 默认也不在 token 输出 groups（需额外 scope/property mapping）。为避免改动 Authentik OIDC 配置，**组信息统一经 Authentik 核心 API 解析**（与同步器复用同一服务账号 token）：

- 登录回调与会话刷新时：`GET /core/users/?username=<preferred_username>` → 取 `results[0].groups_obj[].name`。
- 已实证：精确用户名查询返回单条，含完整组名数组（如 `["Users","Wi-Fi Users","VPN Users"]`）。
- 该调用走 `internal/authentik` 客户端，`auth` 与 `sync` 共用之。

```go
isAdmin   = intersects(session.Groups, config.authz.adminGroups)
canWrite  = isAdmin || intersects(session.Groups, config.authz.userGroups)
role      = isAdmin ? Admin : User
```

授权三档：

| 能力 | 管理员 | 用户(在 userGroups) | 用户(被剥夺) |
|---|---|---|---|
| 登录、看自己的上网记录 | ✓ | ✓ | ✓ |
| 个人中心 设/改/清口令 | ✓ | ✓ | ✗ |
| 所有管理板块 CRUD | ✓ | ✗ | ✗ |

## 5. 中间件链（chi）

```
RequestID → Logger → Recoverer → SecurityHeaders → Locale
  → /api/*      : RequireSession            (401 若未登录/过期)
  → /api/admin/*: RequireSession + RequireAdmin (403 若非管理员)
  → /auth/*     : 公开
  → /, /assets/*: 公开（SPA 静态资源，config.webRoot 托管）
```

- `RequireSession`：解析+校验 cookie；按需静默刷新；将 `*Session` 注入 `context`。
- `RequireAdmin`：从 context 取 session，`role==admin` 否则 403。
- 个人中心"写"操作（口令 CUD）：在 handler 内额外校验 `session.CanWrite`，否则 403。
- `SecurityHeaders`：沿用旧系统 `X-Content-Type-Options/X-Frame-Options/X-XSS-Protection/Cache-Control` 等。
- `Locale`：解析 `?lang` 或 `Accept-Language`，匹配 `supportedLocales`，注入 context（供后端 i18n 错误信息）。

## 6. API 鉴权边界总览

- 公开：`/auth/login`、`/auth/callback`、`/auth/logout`、SPA 静态资源。
- 登录即可：`/api/me`、`/api/account/*`（个人中心，写操作再查 CanWrite）、`/api/usage/*`（仅查自己）。
- 仅管理员：`/api/admin/*`（nas、radacct、radcheck、radreply、radgroupcheck、radgroupreply、radusergroup、dashboard、用户级 usage 跨用户查询）。

## 7. CSRF 防护

Cookie 会话 + 写 API（PUT/POST/DELETE）须防 CSRF：
- 会话 cookie 设 `SameSite=Lax`（默认）或 `Strict`；登录回调跳转用 GET，Lax 兼容。
- SPA 同源调用：所有写请求强制带自定义头 `X-Requested-With: fetch`（或双提交 CSRF token）。后端中间件对状态变更方法校验该头存在，缺失 → 403。跨站表单无法设置自定义头，故可挡 CSRF。
- 配合 `Origin`/`Referer` 校验（与 `config.server.baseURL` 同源）作为兜底。

## 8. Authentik 侧依赖（须确认）

- OIDC Provider 须配置 **scope mapping 输出 `groups`**（默认 Authentik 不在 ID Token/UserInfo 带 groups，需要建 groups scope 或 property mapping）。`config.oidc.scopes` 须含对应 scope。**T1 验证项**。
- `preferred_username` 由 `profile` scope 提供，对应 Authentik 用户名。
- 服务账号（如 `netpwdmgr`）token 需 `Can view users` + `Can view groups` 权限（沿用旧系统）。

## 9. 反代与 Cookie 注意

- 旧系统备注：`@hono/oidc-auth` 用 `c.req.url` 固定 http scheme，反代下须用 http。新系统用 `config.server.baseURL` **显式**拼 redirectURI，规避 scheme 推断问题。
- `session.secure=true` 时 cookie 仅 HTTPS 下发；反代终止 TLS 时通过 `baseURL` 判定外部 scheme。
```
