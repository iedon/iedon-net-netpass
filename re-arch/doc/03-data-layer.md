# 03 — 数据层 (sqlc + MySQL)

`internal/db`。schema 固定为 FreeRADIUS 公版（`sql/schema.sql`）。用 **sqlc** 由 SQL 生成类型安全 Go 代码。

## 1. sqlc 配置 (`sqlc.yaml`)

```yaml
version: "2"
sql:
  - engine: "mysql"
    schema: "sql/schema.sql"
    queries: "sql/queries/"
    gen:
      go:
        package: "dbgen"
        out: "internal/db/dbgen"
        emit_interface: true          # 生成 Querier 接口（便于 mock/解耦）
        emit_json_tags: true
        emit_prepared_queries: false
        emit_empty_slices: true
        overrides:
          - db_type: "datetime"
            go_type: "database/sql.NullTime"
          - db_type: "bigint"
            go_type: { type: "int64" }
```

> **已实证（T2 通过，sqlc v1.31.1）**：保留 `sql/schema.sql` 为权威 Navicat 导出；另建 **`sql/schema.sqlc.sql`**（DDL-only、规范化 `int(0)`→`int` 等）作为 sqlc 输入，二者随 schema 变更保持同步。
> - 聚合列（`SUM(...)`）若仅 `COALESCE` 包裹，sqlc 推断为 `interface{}`；**统一用 `CAST(COALESCE(SUM(x),0) AS SIGNED)`** 让其推断为 `int64`（见 `sql/queries/usage.sql`、`dashboard.sql`）。
> - 表 `nas` 经 sqlc 单数化为 `Na`，在 `sqlc.yaml` 用 `rename: { na: "Nas" }` 修正为 `Nas`。
> - 生成物在 `internal/db/dbgen/`，`go build ./...` 通过。

## 2. 连接池封装 (`internal/db/db.go`)

```go
func Open(cfg config.Database) (*sql.DB, error) {
    db, err := sql.Open("mysql", cfg.DSN)        // go-sql-driver/mysql
    db.SetMaxOpenConns(cfg.MaxOpenConns)
    db.SetMaxIdleConns(cfg.MaxIdleConns)
    db.SetConnMaxLifetime(...); db.SetConnMaxIdleTime(...)
    db.PingContext(ctx)                          // fail-fast
    return db
}
```

- `*sql.DB` 是并发安全连接池，全局单例，注入各 handler。
- `dbgen.New(db)` 得到 `*Queries`（无可变共享状态，并发安全）。
- 事务：`q.WithTx(tx)`；需要原子性的写操作（口令 upsert、同步清理）用事务。

## 3. 查询清单（`sql/queries/*.sql`，每表一份）

按 sqlc 注解（`-- name: Xxx :one|:many|:exec`）。以下为**必备查询**，复杂筛选用动态条件的在 04/05 说明（sqlc 不擅长动态 WHERE，复杂查询见 §5）。

### radcheck.sql（验证规则 + 口令）
- `GetUserPassword :one` — `WHERE username=? AND attribute=?`（取本人 Cleartext-Password）
- `UpsertUserPassword :exec` — 先 `DELETE WHERE username=? AND attribute=?` 再 `INSERT`（或 `INSERT ... ON DUPLICATE KEY` 不可用，因无唯一键，故用 删+插，包事务）
- `ClearUserPassword :exec` — `DELETE WHERE username=?`（清空个人中心：删该用户**所有** radcheck 行，符合需求"为空保存则清空 username 为登录用户的数据"）
- 管理员 CRUD：`ListRadcheck`(分页) / `GetRadcheck` / `CreateRadcheck` / `UpdateRadcheck` / `DeleteRadcheck` / `CountRadcheck`

### radreply.sql / radgroupcheck.sql / radgroupreply.sql / radusergroup.sql
- 每表标准 CRUD + 分页 List + Count（结构同上：id, (username|groupname), attribute/op/value 或 priority）

### nas.sql
- 标准 CRUD + List/Count；`GetNasByName :one`

### radacct.sql（只读为主）
- `ListRadacctByUser :many`（本人，分页，按 acctstarttime desc）
- `ListRadacct :many`（管理员，分页 + 过滤）
- 管理员 CRUD（需求要求 radacct 可 CRUD）：`CreateRadacct`/`UpdateRadacct`/`DeleteRadacct`
- 聚合查询见 §5（仪表板 / 用量分析）

### radpostauth.sql / nasreload.sql（只读）
- `ListRecentAuth :many`、`GetNasReload :one`

### sync.sql（同步用）
- `ListRadcheckUsernames :many`（distinct username）—— 用于 diff
- `ListAllRadiusUsernames :many`（radcheck ∪ radreply ∪ radusergroup 的 distinct username）
- `DeleteUserAuthData`（事务内多表删：radcheck/radreply/radusergroup）—— **不动 radacct**

## 4. 模型与类型

- sqlc 生成 struct（如 `dbgen.Radcheck`），字段 `NullTime`/`sql.NullString` 等按列可空性。
- API 层用独立 DTO（`internal/api/.../dto.go`）做出入参，**不直接暴露 dbgen 结构**（解耦 DB 与 API 契约；时间格式化、流量单位换算在 DTO 层）。

## 5. 复杂/聚合查询策略

仪表板与用量分析需要分组聚合与动态过滤，分两类处理：

1. **固定形状聚合** → 写成具名 sqlc 查询（参数化）。例：
   - `DashboardCounts`：`SELECT (SELECT COUNT(*) FROM nas), (SELECT COUNT(DISTINCT username) FROM radcheck), ...`
   - `CurrentlyOnline`：`COUNT(*) FROM radacct WHERE acctstoptime IS NULL`
   - `TopUsersByTraffic`：`SELECT username, SUM(acctinputoctets+acctoutputoctets) AS bytes FROM radacct WHERE acctstarttime >= ? GROUP BY username ORDER BY bytes DESC LIMIT ?`
   - 用量按时间桶：`SELECT DATE(acctstarttime) d, SUM(...) FROM radacct WHERE username=? AND acctstarttime BETWEEN ? AND ? GROUP BY d`（小时桶用 `DATE_FORMAT(...,'%Y-%m-%d %H:00')`）
2. **动态过滤列表**（管理员 radacct 多条件检索、用量查询多维度）→ sqlc 无法表达可选 WHERE。采用 **`squirrel`（Masterminds/squirrel）安全构建器** 或手写参数化 SQL（绝不字符串拼接用户输入，全部 `?` 占位 + 参数数组），放 `internal/db/dynamic/` 单独封装，与 sqlc 生成代码并存。

> 决策：默认 sqlc 覆盖 80% 简单 CRUD/聚合；动态检索用 squirrel。两者都参数化，杜绝 SQL 注入。

## 6. 分页与排序约定

- 统一 `limit/offset` 分页；`List*` 查询带 `LIMIT ? OFFSET ?`，配套 `Count*` 返回总数。
- 排序白名单：handler 校验 `sort` 字段∈允许列集合，再映射到固定 SQL（防注入）。

## 7. 并发与一致性

- 口令 upsert：事务（删旧+插新），避免并发下重复行。
- 同步清理：分批事务删除（见 06），与在线读写不互斥（行级，InnoDB）。
- radacct 由 FreeRADIUS 高频写入；本系统对其只读 + 管理员低频 CRUD，查询走索引（schema 已为 username/acctstarttime/acctstoptime/nasipaddress 等建索引）。
```
