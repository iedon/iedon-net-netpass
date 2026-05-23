# 设计评审 (Senior Review)

以"高级评审专家"身份，将 00–09 设计文档与原始需求（`AGENT.md`）逐条比对。下表为发现项、严重度、处置。已在相应文档应用修正。

## A. 需求覆盖核对（逐板块）

| 原始需求点 | 覆盖文档 | 状态 |
|---|---|---|
| Go 管理系统 / config.json 集中配置 | 00,01 | ✓ |
| FreeRADIUS 弃 LDAP 改 MySQL，DDL 复用 | 00,03 | ✓ |
| 认证核心基于 radcheck | 03,05 | ✓ |
| OIDC 登录 + 管理员组/用户组判定（可配） | 01,02 | ✓ |
| 被剥夺权限者仍可登录只读查记录 | 02,04 | ✓ |
| NAS / radacct / radcheck / radreply / radgroupcheck / radgroupreply 管理员 CRUD | 04,05 | ✓ |
| 上网记录查询（自助、本人、ISP 级多维） | 04,05 | ✓ |
| 个人中心（明文口令、可见、空=清空、强度、upsert Cleartext-Password） | 04,05 | ✓ |
| 仪表板（Total Users/NAS/Online/Top 等） | 05 | ✓ |
| i18n | 01,07 | ✓ |
| 设计风格参考 iedon-net-frontend | 07 | ✓ |
| 用户同步（拉组并集去重、diff、删除、性能、不阻塞、竞态、定时器可配 0=关） | 06 | ✓ |
| 第一步设计文档、第二步自评审 | doc/* + 本文 | ✓ |

## B. 发现项与处置

### B1 [设计取舍] "模板放 templates 下" 与 SPA 决策冲突 — 已澄清
原文要求 "模板请放在 templates 下，做到业务和模板分离"，但同段明确允许"前后分离，比如 Vue"。用户已选 **Vue 3 SPA**。
→ **处置**：以 `web/`（Vue 源码）替代 Go `templates/`；业务/视图分离由 SPA 组件化达成，符合原意。无 Go html 模板。已在 00/07 记录。

### B2 [一致性] 同步删除 vs radusergroup 手动 CRUD 的张力 — 已调和
Q3 选"清 radcheck/radreply/radusergroup"，Q4 选"radusergroup 纯手动"。
→ **处置**：同步**只减不增**——仅在用户从 Authentik 消失/退出所有同步组时，连带删除其遗留 radusergroup 行（孤儿清理）；日常归组全手动。已在 00/05/06 明确。

### B3 [安全·已修复] 缺 CSRF 防护
Cookie 会话 + 写 API 原文档未提 CSRF。
→ **处置**：02 §7 增加 CSRF 方案（SameSite + 自定义头强制 + Origin/Referer 校验）。

### B4 [依赖·已修复] Authentik groups claim 非默认
Authentik 默认不在 token 输出 groups，需 scope/property mapping。
→ **处置**：02 §8 + 01 标注为 T1 验证项与 Authentik 侧配置依赖。

### B5 [构建·已废弃] embed.FS 占位问题
原设计用 `embed.FS` 嵌入 dist，存在"dist 缺失则编译失败"的坑。
→ **处置（方案变更 2026-05-23）**：应需求改为 **Go 经 `config.server.webRoot` 直接托管 dist**，不再用 embed，前后端构建解耦，此坑自然消失。

### B6 [指标定义·已修复] Total Users / Currently Online 口径模糊
→ **处置**：05 明确 Total Users = 已设口令用户数（并列同步用户数）；Online 加 `acctupdatetime` 新鲜度阈值规避僵尸会话。

### B7 [数据语义] 用户名大小写/排序规则
schema 用 `utf8mb4_0900_ai_ci`（大小写+重音不敏感）。`WHERE username=?` 不区分大小写，理论上 `Guest`/`guest` 会被视作同一人（影响"查自己记录"与口令归属）。
→ **处置（待实施期确认）**：Authentik 用户名唯一且通常规范化；风险低。实施时：(a) 统一以会话内 `usernameClaim` 原值写入；(b) 如需严格区分，可对相关列改 `utf8mb4_bin` 比较或应用层规范化。**列为实施期注意项**，不改公版 schema 默认。

### B8 [性能] radacct 大表 offset 分页退化
ISP 级 radacct 行数巨大，`LIMIT/OFFSET` 深翻页慢。
→ **处置**：当前用 offset（简单、够用）；文档（03 §6）记录，后续可对会话列表引入 keyset 分页（按 `acctstarttime,radacctid` 游标）。**非阻塞项**。

### B9 [合理性] radacct 管理员 Create 罕见
FreeRADIUS 拥有 radacct 写入；管理员手工 Create 少见，Update/Delete（订正/清理）更现实。需求要求 CRUD，故仍提供，但 UI 应弱化 Create。已在 05 注明。

### B10 [安全·需求例外] 口令明文存储且用户可见
属需求强制（明文 + 可见）。
→ **处置**：标注为**有意的、需求驱动的例外**。缓解：仅 HTTPS；明文仅返回给本人与管理员；禁止进日志；DB 访问最小权限。已在 00 §8 / 05 体现。

### B11 [范围] 数据库迁移工具未定
当前假设 schema 由 FreeRADIUS/DBA 维护，本系统只读取结构（sqlc）。是否引入 golang-migrate 待定。
→ 列为 09 的人确认点 #3。

## C. 评审结论

- 需求覆盖完整，无遗漏板块。
- 关键修正（CSRF、Authentik groups 依赖、embed 占位、指标口径）已落文档。
- 三处需在**实施期/真实环境**确认（B7 大小写、Authentik API 形态 T0/T1、迁移工具），均已在 09 阶段 0 与人确认点列出，符合"以认真查询为荣、以人类确认为荣"。
- 设计可进入实施。建议先完成 09 阶段 0（T0/T1/T2）验证，再启动编码。
```
