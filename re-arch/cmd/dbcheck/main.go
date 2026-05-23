// Command dbcheck is a phase-0/1 verification tool: it loads the real
// config.json, opens the MySQL pool, and exercises the sqlc-generated layer.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/iedon/netpass/internal/config"
	"github.com/iedon/netpass/internal/db"
	"github.com/iedon/netpass/internal/db/dbgen"
)

func main() {
	cfg, err := config.Load("config.json")
	must(err)
	fmt.Println("config: loaded & validated ok")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	store, err := db.Open(ctx, cfg.Database)
	must(err)
	defer store.Close()
	fmt.Println("db: connected & pinged ok")

	nas, err := store.CountNas(ctx)
	must(err)
	fmt.Printf("nas count: %d\n", nas)

	rc, err := store.CountRadcheck(ctx)
	must(err)
	fmt.Printf("radcheck count: %d\n", rc)

	acct, err := store.CountRadacct(ctx)
	must(err)
	fmt.Printf("radacct count: %d\n", acct)

	rows, err := store.ListRadacct(ctx, dbgen.ListRadacctParams{Limit: 2, Offset: 0})
	must(err)
	fmt.Printf("sample radacct rows: %d\n", len(rows))
	for _, r := range rows {
		fmt.Printf("  user=%s nas=%s in=%d out=%d start=%v\n",
			r.Username, r.Nasipaddress, r.Acctinputoctets.Int64, r.Acctoutputoctets.Int64, r.Acctstarttime.Time)
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
