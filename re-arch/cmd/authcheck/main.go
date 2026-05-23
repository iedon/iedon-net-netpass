// Command authcheck live-verifies the Authentik client against the real API.
package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/iedon/netpass/internal/authentik"
	"github.com/iedon/netpass/internal/config"
)

func main() {
	cfg, err := config.Load("config.json")
	must(err)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	c := authentik.New(cfg.Authentik)

	must(c.Verify(ctx))
	fmt.Println("authentik: verify ok")

	const sample = "acgotaku311"
	groups, err := c.UserGroups(ctx, sample)
	must(err)
	fmt.Printf("UserGroups(%q) = %v\n", sample, groups)
	fmt.Printf("  isAdmin=%v canWrite=%v\n", cfg.IsAdminGroup(groups), cfg.CanWriteGroup(groups))

	set, err := c.UsernamesInGroups(ctx, cfg.Authentik.SyncGroups)
	must(err)
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Printf("UsernamesInGroups(%v) = %d unique\n", cfg.Authentik.SyncGroups, len(names))
	fmt.Printf("  %v\n", names)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
