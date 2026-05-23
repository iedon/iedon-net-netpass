// Package db owns the MySQL connection pool and exposes the sqlc-generated
// querier plus a transaction helper.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/iedon/netpass/internal/config"
	"github.com/iedon/netpass/internal/db/dbgen"
)

// Store bundles the pool and the querier. It is safe for concurrent use.
type Store struct {
	DB *sql.DB
	*dbgen.Queries
}

// Open creates the pool, applies tuning, and verifies connectivity (fail-fast).
func Open(ctx context.Context, cfg config.Database) (*Store, error) {
	pool, err := sql.Open("mysql", cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}
	pool.SetMaxOpenConns(cfg.MaxOpenConns)
	pool.SetMaxIdleConns(cfg.MaxIdleConns)
	pool.SetConnMaxLifetime(time.Duration(cfg.ConnMaxLifetimeSec) * time.Second)
	pool.SetConnMaxIdleTime(time.Duration(cfg.ConnMaxIdleTimeSec) * time.Second)

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.PingContext(pingCtx); err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf("ping mysql: %w", err)
	}
	return &Store{DB: pool, Queries: dbgen.New(pool)}, nil
}

// Close closes the pool.
func (s *Store) Close() error { return s.DB.Close() }

// InTx runs fn inside a transaction, committing on success and rolling back on
// error or panic.
func (s *Store) InTx(ctx context.Context, fn func(q *dbgen.Queries) error) (err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = fn(s.Queries.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit()
}
