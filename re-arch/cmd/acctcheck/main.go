// Command acctcheck live-verifies the account/usage store operations against
// the real database: password upsert/read/clear (transactional) and usage
// aggregates. It uses a clearly-named throwaway username and cleans up.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/iedon/netpass/internal/config"
	"github.com/iedon/netpass/internal/db"
	"github.com/iedon/netpass/internal/db/dbgen"
)

const testUser = "zzz_netpass_selftest"

func main() {
	cfg, err := config.Load("config.json")
	must(err)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, err := db.Open(ctx, cfg.Database)
	must(err)
	defer store.Close()

	attr := cfg.Password.Attribute

	// 1) upsert (tx: delete + insert)
	must(store.InTx(ctx, func(q *dbgen.Queries) error {
		if err := q.DeleteUserPassword(ctx, dbgen.DeleteUserPasswordParams{Username: testUser, Attribute: attr}); err != nil {
			return err
		}
		return q.InsertUserPassword(ctx, dbgen.InsertUserPasswordParams{
			Username: testUser, Attribute: attr, Op: cfg.Password.Op, Value: "Abc123"})
	}))
	row, err := store.GetUserPassword(ctx, dbgen.GetUserPasswordParams{Username: testUser, Attribute: attr})
	must(err)
	fmt.Printf("upsert: value=%q op=%q (want Abc123 / %s)\n", row.Value, row.Op, cfg.Password.Op)

	// 2) idempotent re-upsert should not duplicate
	must(store.InTx(ctx, func(q *dbgen.Queries) error {
		if err := q.DeleteUserPassword(ctx, dbgen.DeleteUserPasswordParams{Username: testUser, Attribute: attr}); err != nil {
			return err
		}
		return q.InsertUserPassword(ctx, dbgen.InsertUserPasswordParams{
			Username: testUser, Attribute: attr, Op: cfg.Password.Op, Value: "Xyz789"})
	}))
	row, err = store.GetUserPassword(ctx, dbgen.GetUserPasswordParams{Username: testUser, Attribute: attr})
	must(err)
	fmt.Printf("re-upsert: value=%q (want Xyz789, single row)\n", row.Value)

	// 3) clear
	must(store.ClearUserRadcheck(ctx, testUser))
	_, err = store.GetUserPassword(ctx, dbgen.GetUserPasswordParams{Username: testUser, Attribute: attr})
	if errors.Is(err, sql.ErrNoRows) {
		fmt.Println("clear: ok (no rows)")
	} else {
		fmt.Printf("clear: UNEXPECTED err=%v\n", err)
	}

	// 4) usage aggregates for an existing user with radacct data ("guest")
	wide := dbgen.UserTrafficBetweenParams{
		Username:          "guest",
		FromAcctstarttime: sql.NullTime{Time: time.Now().AddDate(-1, 0, 0), Valid: true},
		ToAcctstarttime:   sql.NullTime{Time: time.Now().AddDate(1, 0, 0), Valid: true},
	}
	tr, err := store.UserTrafficBetween(ctx, wide)
	must(err)
	fmt.Printf("guest traffic: in=%d out=%d sessions=%d\n", tr.InputOctets, tr.OutputOctets, tr.Sessions)

	day, err := store.UserTimeseriesByDay(ctx, dbgen.UserTimeseriesByDayParams{
		Username: "guest", FromAcctstarttime: wide.FromAcctstarttime, ToAcctstarttime: wide.ToAcctstarttime})
	must(err)
	fmt.Printf("guest day-buckets: %d\n", len(day))
	for _, b := range day {
		fmt.Printf("  %s in=%d out=%d sessions=%d\n", b.Bucket.Format("2006-01-02"), b.InputOctets, b.OutputOctets, b.Sessions)
	}

	cnt, err := store.CountRadacctByUser(ctx, "guest")
	must(err)
	fmt.Printf("guest session count: %d\n", cnt)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
