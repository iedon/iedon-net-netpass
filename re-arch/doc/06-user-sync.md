# 06 — 用户同步 (Authentik → RADIUS)

`internal/authentik`（API 客户端）+ `internal/sync`（同步器与调度）。需求重点："性能好、不阻塞双边任一系统、注意竞态陷阱"。

## 1. 目标与语义

定时从 Authentik 拉取**同步组**（`config.authentik.syncGroups`）的**所有成员并集**（去重），与本系统 RADIUS 库的用户集合比对：

- **同步集 (S)** = Authentik 中仍属于任一 syncGroup 的用户（取 `usernameClaim` 对应字段，通常 `username`）。
- **本地认证用户集 (L)** = `radcheck ∪ radreply ∪ radusergroup` 的 distinct `username`。
- **待清理 (L − S)** = 本地存在但已不在同步集（被删除或退出所有同步组）的用户 → **删除其 `radcheck`/`radreply`/`radusergroup` 行**（断网）。
- **保留 `radacct`**（计费历史，供审计与用户自助查阅）。
- 同步器**不新增**任何认证数据（不创建口令、不建 radusergroup）。仅做"减法清理"。新用户的口令由本人在个人中心设置。

> 这与"radusergroup 手动 CRUD"一致：同步只删消失用户的孤儿行，从不增。

## 2. Authentik API 客户端 (`internal/authentik`)

旧系统用 `@goauthentik/api`（JS）。Go 侧**直接调 Authentik REST API**（`config.authentik.basePath` + Bearer token），不引第三方生成客户端（减少依赖、复用现有 HTTP）。

需要的端点（Authentik core API）：
需要的端点（**已实证 @ id.iedon.com**）：
- 按组取成员：`GET /core/users/?groups_by_name=<组名>&page=<n>&page_size=<N>`（分页）。已验证返回 `pagination{next,count,total_pages}` + `results[].username`。
- 分页遍历直到 `pagination.next` 为 `0`/null。
- 响应字段：`username`、`pk`、`num_pk`、`is_active`、`groups`(UUID 数组)、`groups_obj[].name`。同步只取 `username`。

客户端要点：
- 复用单个 `*http.Client`（连接池、超时 `requestTimeoutSec`）。
- 所有请求带 `context`（可取消，配合 `lockTimeoutSec`）。
- 失败重试（指数退避，有限次）；整体失败则本轮放弃并记录，**绝不**因 Authentik 故障而误删本地数据（见 §5 安全闸）。

> ✅ **T0 已完成**：上述端点/字段已在真实 Authentik（`https://id.iedon.com/api/v3`，服务账号 token）验证通过：`groups_by_name` 分页取成员、`?username=` 取单用户组均可用。

## 3. 不阻塞与性能

- **单实例运行**：进程内同步器，`sync.Mutex` + 原子标志保证同一时刻仅一轮同步（定时触发与手动触发互斥；正在跑则跳过/排队一次）。
- **不阻塞 Authentik**：分页 + 限流（页间小延迟可选）+ 超时，只读拉取。
- **不阻塞本系统 DB**：
  - 比对在内存做（用 `map[string]struct{}` / 集合）。
  - 删除**分批**（`batchSize`），每批独立短事务，`DELETE ... WHERE username IN (...)`，批间让出，避免长事务与锁堆积。
  - 全程 `context` 超时（`lockTimeoutSec`）。
- **不阻塞 HTTP 请求**：同步在独立 goroutine；与在线读写共享连接池但操作短小、行级锁，InnoDB 下互不阻塞。

## 4. 竞态陷阱与处理

1. **同步删除 vs 用户正在设口令**：用户刚在个人中心设了口令，但同步快照里他已不在组 → 可能被误删。
   - 缓解：以"**拉取那一刻的 Authentik 真值**"为准 + §5 安全闸（变化比例熔断）。被剥夺权限的用户本就该断网，删其口令是预期行为；但若是误判（API 抖动），熔断兜底。
2. **重复触发**：互斥锁 + "正在运行则本次跳过"。
3. **分页期间成员变动**：接受最终一致；下轮同步纠正。不追求强一致。
4. **大集合**：批量化 + 流式处理，内存可控（仅存 username 集合）。

## 5. 安全闸（防误删，关键）

绝不能因 Authentik 暂时故障/返回空而清空本地：
- 若本轮拉取**失败或同步集为空**（而本地非空）→ **中止本轮**，不删任何数据，记录 error。
- **熔断阈值**：若 `len(L−S) / len(L)` 超过阈值（如 50%，可配 `sync.maxDeleteRatio`，默认 0.5）→ 视为异常，**中止删除**并告警，需人工确认或手动同步。
- 所有删除前写审计日志（计数 + 受影响 username 列表，debug 级）。

## 6. 调度

- `config.sync.intervalSec`：`0` 关闭定时；>0 用 `time.Ticker` 周期触发。
- `runOnStartup`：进程启动后异步先跑一次（不阻塞启动）。
- 手动：`POST /api/admin/sync/run`（管理员），异步执行；`GET /api/admin/sync/status` 查最近结果。
- 优雅关闭：进程收到 SIGTERM → cancel context → 等当前批结束 → 退出。

## 7. 同步流程伪码

```go
func (s *Syncer) RunOnce(ctx context.Context) (Result, error) {
    if !s.tryLock() { return Result{Skipped:true}, nil }
    defer s.unlock()
    ctx, cancel := context.WithTimeout(ctx, lockTimeout); defer cancel()

    remote, err := s.authentik.UsernamesInGroups(ctx, cfg.syncGroups) // set S
    if err != nil { return res, err }                  // 安全闸：失败不删
    if len(remote) == 0 { return res, ErrEmptyRemote } // 安全闸：空不删

    local, err := s.q.ListAllRadiusUsernames(ctx)      // set L
    if err != nil { return res, err }

    toDelete := difference(local, remote)              // L − S
    if ratio(len(toDelete), len(local)) > maxDeleteRatio {
        return res, ErrTooManyDeletes                  // 熔断
    }
    for _, batch := range chunk(toDelete, batchSize) {
        if err := ctx.Err(); err != nil { return res, err }
        tx, _ := s.db.BeginTx(ctx, nil)
        s.q.WithTx(tx).DeleteUserAuthData(ctx, batch)  // radcheck/radreply/radusergroup
        tx.Commit()
        res.Deleted += len(batch)
    }
    return res, nil
}
```

## 8. 可观测性

- 每轮记录：开始/结束时间、远端用户数、本地用户数、删除数、跳过/熔断原因、错误。
- 暴露 `GET /api/admin/sync/status` 给仪表板展示。
```
