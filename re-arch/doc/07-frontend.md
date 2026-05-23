# 07 — 前端 (Vue 3 SPA)

`web/`。Vue 3 + Vite，纯 SPA（无 SSR），复用参考项目 `iedon-net-frontend` 的 **auth42 设计系统**与通用组件。构建产物 `web/dist` 由 Go 经 `config.server.webRoot` 直接托管（不用 `embed.FS`）。

## 1. 技术栈

| 项 | 选择 | 来源 |
|---|---|---|
| 框架 | Vue 3 (`<script setup>`) | 参考项目 |
| 构建 | Vite | 参考项目 |
| 路由 | vue-router | 参考项目 |
| i18n | vue-i18n | 参考项目 |
| 图表 | echarts + vue-echarts（按需引入） | 参考项目 |
| 时间 | dayjs | 参考项目 |
| 样式 | 复用 `style.scss`（auth42 设计系统） | 直接移植 |
| HTTP | 轻封装 `fetch`（统一信封解析、错误 toast、401→跳登录） | 新写 |

> 不引入重型 UI 组件库；直接复用参考项目已有的 SCSS 组件类（`.card/.btn/.data-table/.modal/.toast/.tab-bar/.pagination/.sidebar-*/.badge/.field` 等）与若干 `.vue` 组件（`ConfirmDialog`、`SessionTable`、`EChartsLoader`、`LayoutHeader/Footer`、toast 机制）。能复用就不重写。

## 2. 布局与导航

沿用参考项目 sidebar 布局（`.sidebar-layout` + `.sidebar` + `.sidebar-content`）+ 顶部玻璃导航（`.nav-bar`）。导航项按角色动态渲染：

- **用户可见**：个人中心、上网记录。
- **管理员附加**：仪表板、NAS、记账信息、验证规则、响应规则、组验证规则、组响应规则、用户组绑定、同步状态。
- 主题切换（明/暗，沿用 `data-theme`）、语言切换（supportedLocales）、用户 chip（用户名/登出）。

## 3. 路由表

```
/                     → 按角色重定向（admin→/dashboard, user→/account）
/account              → 个人中心（口令设置 + 用户信息）        [登录]
/usage                → 上网记录查询（概览/时序/会话表）        [登录]
/dashboard            → 仪表板                                  [admin]
/admin/nas            → NAS CRUD                                [admin]
/admin/radacct        → 记账信息                                [admin]
/admin/radcheck       → 验证规则                                [admin]
/admin/radreply       → 响应规则                                [admin]
/admin/radgroupcheck  → 组验证规则                              [admin]
/admin/radgroupreply  → 组响应规则                              [admin]
/admin/radusergroup   → 用户组绑定                              [admin]
/admin/sync           → 同步状态 + 手动触发                     [admin]
/login                → 跳 /auth/login（后端 OIDC）
*                     → 404
```

- 路由守卫：进入前 `GET /api/me` 获取角色；未登录 401 → 跳 `/auth/login`；非 admin 访问 admin 路由 → 403 页/重定向。
- 前端守卫仅 UX；真正权限由后端 API 强制。

## 4. 通用组件（复用 + 新增）

- **复用**：toast 容器、`ConfirmDialog`、modal、`EChartsLoader`（懒加载 echarts）、分页器、data-table 样式。
- **新增通用**：
  - `CrudTable.vue` —— 配置驱动的管理表格（列定义、过滤、分页、排序、行操作），radcheck/radreply/radgroupcheck/radgroupreply/radusergroup/nas/radacct 共用，**避免每个板块重复造表**。
  - `AttrRuleEditor.vue` —— `attribute/op/value` 三元组编辑（op 下拉用合法操作符），radcheck/radreply/radgroup* 共用。
  - `apiClient.ts` —— 统一请求/信封/错误处理。
  - `useUsageCharts.ts` —— 时序数据 → echarts option。

## 5. i18n

- 复用参考项目 i18n 组织（`i18n/messages.ts`），新增本系统文案键。
- 支持 `en-US/zh-CN/zh-TW/ja-JP`（与 `config.branding.supportedLocales` 对齐）。
- 后端错误信息已本地化返回，前端直接展示 `error.message`；前端静态文案走 vue-i18n。
- 语言来源优先级：URL `?lang` → localStorage → `navigator.language` → 默认。

## 6. 构建与托管（Go 直接 host dist，不用 embed）

```
web/  →  vite build  →  web/dist/{index.html, assets/*}
Go: config.server.webRoot = "web/dist"
    httputil.SPAHandler(webRoot)：用 http.Dir(防穿越) 直接服务静态文件；
    未命中文件的路径回退到 index.html（SPA history 模式）。
    chi 路由：/api、/auth 优先匹配；其余 "/*" 交给 SPAHandler。
```

- `webRoot` 为空则不托管静态（仅 API），便于纯前后分离部署（前端交给 Nginx/CDN）。
- `vite build` 产物为相对路径资源；history fallback 由 `SPAHandler` 处理。
- 开发模式：`vite dev`（:5173）+ proxy `/api`、`/auth` 到 Go(:8080)；生产把 `dist` 目录路径写入 `webRoot`。
- Go 二进制与前端 dist **解耦**：分别构建、各自部署；无需在 `go build` 前生成 dist。

## 7. 与后端契约一致性

- 所有列表消费 `{ ok, data, meta:{page,pageSize,total} }`；错误消费 `{ ok:false, error:{code,message,fields} }`。
- 401 → 清前端态、跳登录；403 → 提示无权限；422 → 表单字段错误回填（`error.fields`）。
```
