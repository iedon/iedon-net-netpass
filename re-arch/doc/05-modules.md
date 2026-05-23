# 05 — 功能板块详设

逐板块说明业务规则、数据映射、权限。前端实现见 07，API 见 04。

## 1. 个人中心（用户首页）

**可见**：所有登录用户。**可写（CUD）**：仅 `canWrite`（userGroups 成员或管理员）。

显示：
- 当前用户信息（来自会话：username、displayName、email、groups、role）。
- 当前已设上网口令（**明文**，从 `radcheck` 取 `username=session.Username AND attribute='Cleartext-Password'` 的 `value`）。需求明确口令明文且用户可见。
- 口令强度规则提示（来自 `config.password`）。

设置口令逻辑（`PUT /api/account/password`）：
```
若 password 为空字符串：
    ClearUserPassword(username)  // DELETE FROM radcheck WHERE username=?
    （清空该用户所有 radcheck 行 —— 符合需求"为空保存则清空"）
否则：
    校验强度（minLength/大小写/数字/符号，按 config）
    事务：
        DELETE FROM radcheck WHERE username=? AND attribute='Cleartext-Password'
        INSERT INTO radcheck(username, attribute, op, value)
               VALUES(?, 'Cleartext-Password', ':=', ?)
```
- 一个用户一个统一口令（已确认），Wi-Fi/VPN/Proxy 共用同一 RADIUS 身份与口令。
- 非 `canWrite` 用户：GET 可看（只读），PUT → 403。

## 2. 上网记录查询（自助）

**可见**：所有登录用户，仅限**本人**记录（`WHERE username=session.Username`）。

基于 `radacct` 的高级查询（参考 ISP 级设计）：
- **概览**（`/api/usage/summary`）：今日流量（上/下/合计）、本月流量、当前是否在线（存在 `acctstoptime IS NULL` 的会话）、会话总数、最近一次连接。
- **时序**（`/api/usage/timeseries`）：按 `granularity` 分桶（hour/day/month）聚合 `acctinputoctets`/`acctoutputoctets`/会话时长，前端 echarts 折线/柱状。
- **会话列表**（`/api/usage/sessions`）：分页表格，列：起止时间、时长、上/下流量、framedip(v4/v6)、callingstationid(MAC)、nasipaddress、servicetype、framedprotocol、terminatecause。支持按时间段、NAS、IP、MAC、服务类型过滤。
- 流量单位在 DTO 层格式化（bytes → KB/MB/GB），时间按 locale。

## 3. 仪表板（管理员首页）

**可见**：仅管理员。聚合卡片 + 图表（参考 daloRADIUS）：
- 计数卡：Total Users（`COUNT(DISTINCT radcheck.username)`）、Total NAS、Currently Online、Today Auth（成功/失败，来自 radpostauth 或 radacct）。
- Last connection attempts：最近 N 条 radacct/radpostauth。
- Last month Top users：按流量/时长排行。
- 流量趋势：近 30 天每日总流量折线。
- 在线分布：按 NAS / servicetype 分组。

均为只读聚合查询（03 §5）。

指标定义（避免歧义）：
- **Total Users**：已设口令的用户数 = `COUNT(DISTINCT username) FROM radcheck WHERE attribute='Cleartext-Password'`。另可并列展示"同步用户数"（最近同步集大小）。
- **Currently Online**：`acctstoptime IS NULL` **且** `acctupdatetime >= now()-阈值`（阈值可配，默认 2×Interim-Update，规避从未收到 Stop 的僵尸会话）。仪表板说明该口径。

## 4. NAS（接入控制器）

**仅管理员 CRUD**。`nas` 表替代 `clients.conf`，FreeRADIUS 加载。
- 字段：nasname(IP/CIDR)、shortname、type、ports、secret、server、community、description。
- 列表附 `nasreload` 最近 reload 时间（LEFT JOIN by nasipaddress，只读展示）。
- secret 为敏感字段：列表默认遮蔽，详情/编辑可见。

## 5. 记账信息 radacct

**仅管理员**，可 CRUD（需求要求）+ 高级检索。
- 列表：全字段，多条件过滤（同 §2 但跨所有用户）+ 在线/离线筛选。
- 优化显示：流量人性化、时长格式化、在线行高亮、MAC/IP 等宽字体。
- CRUD：管理员可手工增改删（少用，但需求要求提供）。

## 6. 验证规则 radcheck（仅管理员 CRUD）

- `username, attribute, op, value` 四元组。涵盖口令行（Cleartext-Password）与其他用户级检查项（如 `Auth-Type`, `Expiration`, `Simultaneous-Use` 等）。
- `op` 下拉用 FreeRADIUS 合法操作符白名单。
- 提供按 username 聚合视图（可选）便于看某用户全部规则。

## 7. 响应规则 radreply（仅管理员 CRUD）

- 用户级 reply 属性（如 `Framed-IP-Address`, `Session-Timeout`, `Mikrotik-Rate-Limit` 等），`username/attribute/op/value`。

## 8. 用户组验证规则 radgroupcheck（仅管理员 CRUD）

- `groupname/attribute/op/value`。需求强调"我们所有的控制操作都基本在该表配置"——组级策略（如带宽、并发数、有效期）主要在此。

## 9. 用户组响应规则 radgroupreply（仅管理员 CRUD）

- `groupname/attribute/op/value`。组级 reply（连接成功后下发属性）。

## 10. 用户组绑定 radusergroup（仅管理员，手动 CRUD）

- `username/groupname/priority`。把用户归入 RADIUS 组，使 radgroupcheck/radgroupreply 生效。
- **手动管理**（已确认）：同步器不自动写入。
- 同步器仅在"用户从 Authentik 消失/退出所有同步组"时，连带删除其遗留 radusergroup 行（孤儿清理，见 06）。

## 11. 表与认证关系小结（供 UI 文案/帮助）

```
用户连接 → NAS → FreeRADIUS：
  1) 查 radcheck（用户级 check，含 Cleartext-Password 比对）
  2) 查 radusergroup → 得到组 → radgroupcheck（组级 check）
  3) 通过 → 下发 radreply + radgroupreply 属性 → Access-Accept
  4) 会话过程写 radacct；认证结果写 radpostauth
```
本系统管理上述所有"数据"，不参与实时认证。
```
