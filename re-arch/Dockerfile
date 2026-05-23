# syntax=docker/dockerfile:1

# --- stage 1: build the frontend SPA ---
FROM oven/bun:1 AS web
WORKDIR /web
COPY web/package.json web/bun.lock* ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build            # -> /web/dist

# --- stage 2: build the Go binary (no embed; dist not needed here) ---
FROM golang:1.25 AS go
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /netpass ./cmd/netpass

# --- stage 3: minimal runtime (binary + dist) ---
FROM gcr.io/distroless/static-debian12
COPY --from=go /netpass /netpass
COPY --from=web /web/dist /web/dist
EXPOSE 8080
# config.json is mounted at /config; set "webRoot": "/web/dist" inside it.
ENTRYPOINT ["/netpass", "-config", "/config/config.json"]
