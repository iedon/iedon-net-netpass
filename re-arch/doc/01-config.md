# 01 — 配置 (config.json)

所有环境相关配置集中于 `config.json`。**不使用 `.env`**。启动时一次性加载并**严格校验**，任何缺失/非法字段直接 `fatal` 退出（fail-fast）。提交 `config.sample.json` 作模板，`config.json` 进 `.gitignore`。

## 1. 完整 schema

```jsonc
{
  "server": {
    "listen": "0.0.0.0:8080",        // tcp 监听地址
    "unixSocket": "",                 // 非空则用 unix socket（优先于 listen）
    "baseURL": "https://netpass.iedon.net", // 对外基址，用于拼 OIDC redirect 等
    "tls": {                          // 可选；为空走纯 HTTP（反代场景）
      "certFile": "",
      "keyFile": ""
    },
    "trustedProxyHeader": "X-Forwarded-For", // 取真实 IP；为空不信任
    "webRoot": "web/dist",            // 前端构建产物目录；非空则由 Go 托管(含 SPA 回退)，为空则不托管静态
    "shutdownTimeoutSec": 15
  },

  "branding": {
    "networkName": "iEdon-Net",
    "footerText": "Copyright © 2026 iEdon. All rights reserved.",
    "defaultLocale": "en-US",
    "supportedLocales": ["en-US", "zh-CN", "zh-TW", "ja-JP"]
  },

  "database": {
    "dsn": "user:pass@tcp(127.0.0.1:3306)/freeradius?parseTime=true&loc=Local&charset=utf8mb4",
    "maxOpenConns": 25,
    "maxIdleConns": 10,
    "connMaxLifetimeSec": 1800,
    "connMaxIdleTimeSec": 300
  },

  "oidc": {
    "issuer": "https://authentik/application/o/netpass/",
    "clientID": "xxx",
    "clientSecret": "xxx",
    "redirectPath": "/auth/callback",   // 与 baseURL 拼成完整 redirectURI
    "scopes": ["openid", "profile", "email"],
    "usernameClaim": "preferred_username", // ← RADIUS 身份取此 claim（已实证）
    // 注：组信息不经 OIDC token，统一经 Authentik 核心 API 解析（见 02 §4.1）
    "displayNameClaim": "name",
    "emailClaim": "email"
  },

  "session": {
    "cookieName": "netpass_session",
    "secret": "must-be-32+-bytes-random-secret-value",  // 加密/签名 cookie
    "secure": true,                  // 仅 HTTPS 下发 cookie
    "httpOnly": true,
    "sameSite": "Lax",
    "path": "/",
    "ttlSec": 86400,                 // 会话有效期
    "refreshIntervalSec": 900        // 刷新 token / 续期间隔
  },

  "authz": {
    "adminGroups": ["NetPass Admins"],          // 命中任一 → 管理员
    "userGroups": ["Wi-Fi Users", "VPN Users"]  // 命中任一 → 可写口令
  },

  "authentik": {
    "basePath": "https://authentik/api/v3",
    "token": "service-account-api-token",  // netpwdmgr：可读用户/组
    "syncGroups": ["Wi-Fi Users", "VPN Users"], // 同步范围：拉取这些组的成员并集
    "pageSize": 100,                            // 分页拉取
    "requestTimeoutSec": 30
  },

  "sync": {
    "intervalSec": 300,        // 0 = 关闭定时同步；默认 5min
    "runOnStartup": true,      // 启动时先跑一次
    "batchSize": 500,          // 批量比对/删除批大小
    "lockTimeoutSec": 600      // 单次同步整体超时
  },

  "password": {
    "minLength": 6,
    "requireLower": true,
    "requireUpper": true,
    "requireDigit": true,
    "requireSymbol": false,
    "attribute": "Cleartext-Password",
    "op": ":="
  },

  "log": {
    "level": "info",           // debug|info|warn|error
    "format": "json"           // json|text
  }
}
```

## 2. 字段说明与决策映射

- `oidc.usernameClaim` —— 落实"RADIUS 身份 = Authentik username"。默认 `preferred_username`。RADIUS 相关写操作（口令、组绑定）均以此值为 `username`。
- `authz.adminGroups` / `authz.userGroups` —— 落实两层权限模型（见 02）。
- `authentik.syncGroups` —— 同步器拉取范围。**与 `authz.userGroups` 解耦**：允许同步范围 ≠ 写权限组（例如同步更多组用于清理判定）。默认二者一致。
- `password.*` —— 落实口令强度与 `radcheck` upsert 规则（见 05 个人中心）。需求示例文字含"最少六位/至少英文大小写和数字"，故默认 `minLength=6`、大小写+数字必需、符号可选。
- `sync.intervalSec=0` —— 关闭定时器；`runOnStartup` 独立控制启动首跑。

## 3. 校验规则（启动期，fail-fast）

1. `server.listen` 与 `server.unixSocket` 至少一个有效；`tls` 若给则两文件都须存在可读。
2. `database.dsn` 非空；建立连接并 `Ping` 成功，否则退出。
3. `oidc` 五个核心字段（issuer/clientID/clientSecret/redirectPath/usernameClaim）非空；`issuer` OIDC discovery 可达。
4. `session.secret` 长度 ≥ 32 字节。
5. `authz.adminGroups` 非空（否则无人能管理，告警但允许）；`userGroups` 可空（则无人能写口令，仅告警）。
6. `authentik.basePath` + `token` 非空且可达（`runOnStartup` 或定时启用时）。
7. 数值字段范围校验（如 `sync.intervalSec >= 0`，`password.minLength >= 1`）。

## 4. 加载实现要点（`internal/config`）

- 结构体 + `encoding/json`，所有字段带默认值（`applyDefaults`）后再 `validate`。
- 配置**只读**：加载后注入各子系统（依赖注入），不提供运行时热重载（避免并发可变状态；如需改配置则重启）。
- 敏感字段（secret/token/clientSecret）禁止进日志；提供 `String()` 脱敏。
```
