// Command crudcheck live-verifies the generic admin CRUD handler over HTTP
// against the real database using a throwaway radusergroup row. It mounts the
// admin router without auth middleware (auth is verified separately).
package main

import (
	"bytes"
	"context"
	"encoding/json"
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
	base := srv.URL + "/radusergroup"

	// CREATE
	status, body := do(http.MethodPost, base, `{"username":"zzz_selftest","groupname":"Wi-Fi Users","priority":5}`)
	fmt.Printf("CREATE  -> %d %s\n", status, body)
	id := extractID(body)

	url := fmt.Sprintf("%s/%d", base, id)

	// GET
	status, body = do(http.MethodGet, url, "")
	fmt.Printf("GET     -> %d %s\n", status, body)

	// UPDATE
	status, body = do(http.MethodPut, url, `{"username":"zzz_selftest","groupname":"VPN Users","priority":9}`)
	fmt.Printf("UPDATE  -> %d %s\n", status, body)

	// LIST
	status, body = do(http.MethodGet, base+"?pageSize=1", "")
	fmt.Printf("LIST    -> %d %s\n", status, truncate(body, 160))

	// VALIDATION (missing username)
	status, body = do(http.MethodPost, base, `{"groupname":"X"}`)
	fmt.Printf("INVALID -> %d %s\n", status, body)

	// DELETE
	status, _ = do(http.MethodDelete, url, "")
	fmt.Printf("DELETE  -> %d\n", status)

	// GET after delete (expect 404)
	status, body = do(http.MethodGet, url, "")
	fmt.Printf("GET-404 -> %d %s\n", status, body)
}

func do(method, url, body string) (int, string) {
	var rdr io.Reader
	if body != "" {
		rdr = bytes.NewBufferString(body)
	}
	req, _ := http.NewRequest(method, url, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	must(err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(bytes.TrimSpace(b))
}

func extractID(body string) int64 {
	var env struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(body), &env)
	return env.Data.ID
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
