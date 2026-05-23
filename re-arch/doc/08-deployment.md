# 08 — 构建与部署

目标：交付 **Go 二进制 + 前端 `dist` 目录 + `config.json`**。Go 经 `config.server.webRoot` 直接托管 `dist`（不使用 `embed.FS`），前后端各自构建、解耦部署。

## 1. 构建管线 (Makefile)

```makefile
gen:        # 生成 sqlc 代码
	sqlc generate

web:        # 构建前端
	cd web && bun install && bun run build   # → web/dist

build: gen
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/netpass ./cmd/netpass

dev-api:    # 后端热重载（air / 直接 go run）
	go run ./cmd/netpass -config config.json

dev-web:    # 前端热重载
	cd web && bun run dev

lint:
	go vet ./... && golangci-lint run

test:
	go test ./...
```

- `go build` **不依赖** `web/dist`（无 embed）；后端与前端可独立构建。运行时由 `config.server.webRoot` 指向 dist 目录。
- `webRoot` 为空时仅提供 API（前端可交给 Nginx/CDN，纯前后分离）。
- `CGO_ENABLED=0` → 纯静态二进制（go-sql-driver/mysql 为纯 Go，无 CGO）。
- 版本信息经 `-ldflags -X` 注入。

## 2. 运行

```
./netpass -config /etc/netpass/config.json
```

- 启动序列：加载+校验 config → 连 DB(Ping) → 验证 Authentik → 初始化 OIDC(discovery) → 启动同步调度 → 装配 chi 路由（含 webRoot 静态托管）→ 监听（TCP 或 unix socket，按 config）。
- 优雅关闭：SIGINT/SIGTERM → 停止接收新请求 → 等待在途请求与当前同步批 → `shutdownTimeoutSec` 超时强退。

## 3. Docker（多阶段）

参考 `iedon-net-frontend` 现有 Dockerfile/compose 与本仓 `./Dockerfile`。

```dockerfile
# stage 1: web
FROM oven/bun:latest AS web
WORKDIR /web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build            # → /web/dist

# stage 2: go (不需要 dist，无 embed)
FROM golang:1.25 AS go
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /netpass ./cmd/netpass

# stage 3: runtime — 二进制 + dist 目录
FROM gcr.io/distroless/static-debian12
COPY --from=go /netpass /netpass
COPY --from=web /web/dist /web/dist
EXPOSE 8080
ENTRYPOINT ["/netpass", "-config", "/config/config.json"]
```

- 运行时镜像同时含二进制与 `/web/dist`；`config.json` 里 `webRoot` 设为 `/web/dist`。
- 纯前后分离时可省略 stage 1 与 dist 拷贝，`webRoot` 留空，前端单独部署。
- `config.json` 经 volume/secret 挂载到 `/config`。
- TLS：生产建议反代终止 TLS（`config.server.tls` 留空，`baseURL` 为 https）；或直接给 cert/key。
- compose：app + （可选）mysql；mysql 用既有 freeradius 库，schema 由 `sql/schema.sql` 初始化（去掉样本 INSERT，或 seed 单独）。

## 4. 配置与密钥

- `config.json` 含敏感项（DB 密码、clientSecret、authentik token、session secret）→ 不入镜像、不入仓库；用挂载/密钥管理。
- 提交 `config.sample.json`。

## 5. 数据库准备

- 目标库 `freeradius`，导入 `sql/schema.sql`（DDL）。样本 `INSERT` 移除或放 `sql/seed.sql` 仅测试用。
- FreeRADIUS 侧配置 `sql` 模块指向同库（本系统与 FreeRADIUS 共享该 MySQL）。
```
