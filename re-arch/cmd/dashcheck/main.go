// Command dashcheck live-verifies the admin dashboard and read-only boards
// over HTTP against the real database (read-only; no data is modified).
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/iedon/netpass/internal/api/admin"
	"github.com/iedon/netpass/internal/config"
	"github.com/iedon/netpass/internal/db"
)

func main() {
	cfg, err := config.Load("config.json")
	must(err)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, err := db.Open(ctx, cfg.Database)
	must(err)
	defer store.Close()

	r := chi.NewRouter()
	admin.New(store).Register(r)
	srv := httptest.NewServer(r)
	defer srv.Close()

	for _, path := range []string{
		"/dashboard",
		"/usage/top?period=month",
		"/usage/online",
		"/postauth?pageSize=2",
		"/nasreload",
		"/radacct?pageSize=2",
	} {
		status, body := get(srv.URL + path)
		fmt.Printf("%-26s -> %d %s\n", path, status, truncate(body, 220))
	}
}

func get(url string) (int, string) {
	resp, err := http.Get(url)
	must(err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
