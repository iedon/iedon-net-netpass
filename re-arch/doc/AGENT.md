/init 准备重写。新项目所有东西请放到 ./re-arch。

## 背景
./ 下面是一个非常简易的网页程序，用于给用户设置网络访问口令。
用户 -- OAuth2 OIDC --> Authentik --> 设置的密码存在 Authentik Attributes 里。
然后 FreeRADIUS --> Authentik Outpost LDAP --> Authentik 进行各种高级认证（如 PEAP, MS-CHAPv2）。
但是 Authentik 的 LDAP 太慢，以及既有系统太烂并且高度依赖 Authentik。
现在重写设计架构，想要用 go 写一个大型综合的管理系统。

## 整体需求
- 以瞎猜接口为耻，以认真查询为荣。
- 以模糊执行为耻，以寻求确认为菜。
- 以臆想业务为耻，以人类确认为荣。
- 以创造接口为耻，以复用现有为荣。
- 以跳过验证为耻，以主动测试为荣。
- 以破坏架构为耻，以遵循规范为菜。
- 以假装理解为耻，以诚实无知为菜。
- 以盲目修改为耻，以谨慎重构为荣。

## 代码要求
- 美观、简洁、易懂、最佳性能、最佳实践、线程和静态安全、低耦合、高内聚、尽量复用你已经写的代码而不是持续造重复的垃圾

## 任务说明
用 Go 写一个管理系统。这个系统负责对内网 Wi-Fi, VPN 的各种网络访问用户提供密码(口令)的查询与设置。
所有环境相关的东西应该使用 config.json 进行集中管理。
FreeRADIUS 弃用 LDAP，改用 MySQL。DDL 在 ./re-arch/sql/schema.sql。你可以考虑用 ORM。
所以，基于用户的认证核心是基于 `radcheck` 表（attribute, op, value 字段的组合可以设置 RADIUS 运行的过程值）
NAS 用 FreeRADIUS 认证本质上就是 FreeRADIUS 跑一遍 radcheck, 最后 Access-Accept / Accept-Reject。

核心本质：稍加定制的 FreeRADIUS SQL 管理平台。类似的东西应该有很多，比如 DaloRADIUS(https://github.com/lirantal/daloradius) 。

## 界面和 UI
- 需要支持 i18n
- 设计风格请参考 "C:\Users\iedon\Projects\iedon-net-frontend"
- 模板请放在 templates 下，做到业务和模板分离
- 给的风格只是参考，如有必要，你也能考虑用前后分离，比如 Vue 什么的，因为下文的板块设计个别板块还挺复杂的，或你也能选用前端界面库

## 登录逻辑
所有用户都必须登录（只能通过 Authentik OIDC）才能使用。
- 用户判定：通过 Authentik OIDC 登录（再次强调：如前文所述，所有环境相关的东西应该使用 config.json 进行集中管理），通过返回的资讯得到用户的组别信息，如果是指定的组(config.json 设置管理员组)之一里的用户，则为管理员帐户，能看到并操作管理员资源。如果不是，则为一般用户。字段可以在 config.json 设置。
- 登录时，用户必须是以下组别的成员之一才可进入此系统进行**写**操作。（可在 config.json 配置用户组别）参考组别： ["Wi-Fi Users", "VPN Users"] 。也就是当某用户被剥夺权限后，他仍能登录此系统查阅上网记录。管理员无视此限制。

## 表介绍
1. nas 表主要是用于代替FreeRadius原本的文件加载client信息，原本的文件加载路径在/etc/freeradius/clients.conf，现在我们用nas表来配置client，配置的client将被FreeRadius加载。
2. radacct 主要是存放用户连接过程中产生的信息，包括登录时间，退出时间，连接时长、上传所花费的流量、下载所花费的流量等，这个表我们将用于控制用户流量。
3. radcheck 表主要是用户管理的表，在这里可以设置 VPN/Wi-Fi 用户登录的用户名和密码，原本在/etc/ppp/chap-secrets管理的用户表已失效。
4. radgroupcheck 表：我们所有的控制操作都基本在该表配置
5. radgroupreply 表主要是设置用户组下的用户连接成功后返回的响应信息。
6. radusergroup 表主要是将用户和组绑定在一起，即将用户设置到某一个用户组上。用户在登录连接时，首先会获取用户所在组的验证配置，若验证通过，则允许连接，并返回响应信息。

## 板块
因为使用公版 FreeRADIUS 的 MySQL 的表结构，所以理论网络上有大量可以参考的案例和信息，如有需要参考，你可以检索网络。
- NAS (接入控制器，`nas` 表）仅管理员可见和可操作(CRUD)
- 记账信息（`radacct` 表）仅管理员可见和可操作(CRUD)，请参考 schema.sql，可以合理发挥，优化显示效果。
- 上网记录查询，所有登录用户都能看自己的上网记录信息。（基于 `radacct` 表做高级查询）。比如小时流量，日流量，月流量，IP， MAC， 服务类型，某一天的具体上网时段和流量信息 等等，你可以参考 ISP 级别的系统设计和网络资料，来设计和开发这个板块。
- 个人中心（用户首页）。所有登录用户都能 CRUD，但非用户组别的不能CUD。显示当前用户情况及当前已设置的上网口令。提供上网(Wi-Fi, VPN, Proxy 等)口令设置。为空点击保存则清空（清空 `radcheck` 中所有 username 字段为登录用户ID的数据）。注意此处是明文密码。用户可以看到当前已设置的密码。密码要求：最少六位数，至少需要英文和大小写和数字。设置密码其实就是在 `radcheck` 中 upsert 一个 username 为已登录用户名，attribute 是 "Cleartext-Password"的记录。
- 仪表板（管理员首页）。仅管理员可见。可参考 DaloRADIUS 或网上既有实现，比如 Total Users, Total NAS,Last connection attempts, currently online, last month top users 等等，自由发挥
- 验证规则 `radcheck` 仅管理员可见和可操作(CRUD)，可参考 DaloRADIUS 或网上既有实现
- 响应规则 `radreply` 仅管理员可见和可操作(CRUD)，可参考 DaloRADIUS 或网上既有实现
- 用户组验证规则 `radgroupcheck` 仅管理员可见和可操作(CRUD)，可参考 DaloRADIUS 或网上既有实现
- 用户组响应规则  `radgroupreply` 仅管理员可见和可操作(CRUD)，可参考 DaloRADIUS 或网上既有实现
- 你可以参考： https://www.freeradius.org/documentation/freeradius-server/4.0.0/howto/modules/sql/index.html 以查看 FreeRADIUS 的一些玩法及官方说明。

## 用户同步
类似现在 ./ 里面，使用 Authentik API 拉取所有用户组别里的**所有**用户然后去重。再对比本系统 RADIUS 数据库里各个表的数据，如果用户被删除，那么删除则各个表里面此用户所有相关数据。
此处有坑，要确保性能好，还要不阻塞双边任一系统。并且可能有竞泰陷阱。
Authentik API 相关设置依然 config.json 里面存放。
config.json 应该放一个定时器，来设置同步任务的周期。为 0 不启用。 单位秒。 设想是 5min 一次。

## 其他要求
第一步，你应该仔细阅读本文件/prompt，仔细设计每一个功能模块，拆分好计划，并保存到 ./re-arch/doc 里面，方便以后 track。
第二步，然后你变成高级评审专家，你要对这些 task 文档和本原始需求对比，对设计书进行一一评审，角色切换进行修正，直到设计满意，确保没有疏漏和任何问题为止。
然后你再依次做开发任务。
