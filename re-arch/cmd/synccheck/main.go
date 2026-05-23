// Command synccheck live-verifies the user-sync reconciliation against the real
// Authentik + database: the circuit breaker, normal deletion of vanished users,
// preservation of present users, and radacct preservation. It seeds clearly
// named throwaway rows and cleans up; it refuses to run if auth tables are not
// initially empty.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/iedon/netpass/internal/authentik"
	"github.com/iedon/netpass/internal/config"
	"github.com/iedon/netpass/internal/db"
	"github.com/iedon/netpass/internal/db/dbgen"
	"github.com/iedon/netpass/internal/usersync"
)

// realMembers must be actual members of the configured sync groups.
var realMembers = []string{"acgotaku311", "chicunic", "guest", "hshuang", "iedon", "imlonghao"}
var ghosts = []string{"zzz_ghost1", "zzz_ghost2"}

func main() {
	cfg, err := config.Load("config.json")
	must(err)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	store, err := db.Open(ctx, cfg.Database)
	must(err)
	defer store.Close()

	// Safety: only run against an empty auth-table state.
	if existing, _ := store.ListAllRadiusUsernames(ctx); len(existing) != 0 {
		fmt.Printf("ABORT: auth tables not empty (%d usernames present); refusing to run.\n", len(existing))
		os.Exit(1)
	}
	acctBefore, _ := store.CountRadacct(ctx)

	ak := authentik.New(cfg.Authentik)
	syncer := usersync.New(store, ak, cfg.Sync, cfg.Authentik.SyncGroups)

	// Scenario 1: only ghosts present -> ratio 1.0 -> circuit breaker aborts.
	for _, u := range ghosts {
		seed(ctx, store, u)
	}
	r1 := syncer.RunOnce(ctx)
	fmt.Printf("S1 breaker:  status=%s deleted=%d err=%q (expect error/0)\n", r1.Status, r1.Deleted, r1.Error)
	after1, _ := store.ListAllRadiusUsernames(ctx)
	fmt.Printf("   local after S1 = %d (expect 2, ghosts kept)\n", len(after1))

	// Scenario 2: add real members so ratio drops below max -> ghosts deleted.
	for _, u := range realMembers {
		seed(ctx, store, u)
	}
	r2 := syncer.RunOnce(ctx)
	fmt.Printf("S2 normal:   status=%s remote=%d local=%d deleted=%d (expect ok/2)\n",
		r2.Status, r2.RemoteUsers, r2.LocalUsers, r2.Deleted)
	after2, _ := store.ListAllRadiusUsernames(ctx)
	fmt.Printf("   local after S2 = %d (expect %d, ghosts gone)\n", len(after2), len(realMembers))
	fmt.Printf("   remaining = %v\n", after2)

	// radacct must be untouched.
	acctAfter, _ := store.CountRadacct(ctx)
	fmt.Printf("radacct: before=%d after=%d (expect equal)\n", acctBefore, acctAfter)

	// Cleanup: remove all seeded rows.
	for _, u := range append(append([]string{}, realMembers...), ghosts...) {
		_ = store.ClearUserRadcheck(ctx, u)
	}
	final, _ := store.ListAllRadiusUsernames(ctx)
	fmt.Printf("cleanup: local now %d (expect 0)\n", len(final))
}

func seed(ctx context.Context, store *db.Store, username string) {
	_, err := store.CreateRadcheck(ctx, dbgen.CreateRadcheckParams{
		Username: username, Attribute: "Cleartext-Password", Op: ":=", Value: "Seed123"})
	must(err)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
