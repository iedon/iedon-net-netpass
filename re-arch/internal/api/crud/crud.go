// Package crud provides a generic, configuration-driven CRUD handler so the
// admin resource boards (nas, radcheck, radreply, radgroup*, radusergroup)
// share one implementation instead of repeating HTTP plumbing.
package crud

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/iedon/netpass/internal/httputil"
)

// Ops adapts a resource's storage operations and DTO mapping. Row is the
// sqlc row type; In is the request payload shared by create and update.
type Ops[Row any, In any] struct {
	List   func(ctx context.Context, limit, offset int32) ([]Row, error)
	Count  func(ctx context.Context) (int64, error)
	Get    func(ctx context.Context, id int64) (Row, error)
	Create func(ctx context.Context, in In) (int64, error)
	Update func(ctx context.Context, id int64, in In) error
	Delete func(ctx context.Context, id int64) error
	ToDTO  func(Row) any
	// Validate optionally returns field->messageKey violations; nil/empty = ok.
	Validate func(in In) map[string]string
}

// Register mounts the standard REST verbs under base (e.g. "/nas").
func (o Ops[Row, In]) Register(r chi.Router, base string) {
	r.Get(base, o.list)
	r.Post(base, o.create)
	r.Get(base+"/{id}", o.get)
	r.Put(base+"/{id}", o.update)
	r.Delete(base+"/{id}", o.delete)
}

func (o Ops[Row, In]) list(w http.ResponseWriter, r *http.Request) {
	page := httputil.ParsePage(r)
	total, err := o.Count(r.Context())
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	rows, err := o.List(r.Context(), page.Limit(), page.Offset())
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	out := make([]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, o.ToDTO(row))
	}
	httputil.OKPage(w, out, page, total)
}

func (o Ops[Row, In]) get(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	row, err := o.Get(r.Context(), id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		httputil.Fail(w, r, httputil.NotFound())
	case err != nil:
		httputil.Fail(w, r, httputil.Internal())
	default:
		httputil.OK(w, o.ToDTO(row))
	}
}

func (o Ops[Row, In]) create(w http.ResponseWriter, r *http.Request) {
	in, ok := o.decode(w, r)
	if !ok {
		return
	}
	id, err := o.Create(r.Context(), in)
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	row, err := o.Get(r.Context(), id)
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	httputil.Created(w, o.ToDTO(row))
}

func (o Ops[Row, In]) update(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	in, ok := o.decode(w, r)
	if !ok {
		return
	}
	if _, err := o.Get(r.Context(), id); errors.Is(err, sql.ErrNoRows) {
		httputil.Fail(w, r, httputil.NotFound())
		return
	} else if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	if err := o.Update(r.Context(), id, in); err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	row, err := o.Get(r.Context(), id)
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	httputil.OK(w, o.ToDTO(row))
}

func (o Ops[Row, In]) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if err := o.Delete(r.Context(), id); err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	httputil.NoContent(w)
}

func (o Ops[Row, In]) decode(w http.ResponseWriter, r *http.Request) (In, bool) {
	var in In
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httputil.Fail(w, r, httputil.Validation(map[string]string{"_": "invalid body"}))
		return in, false
	}
	if o.Validate != nil {
		if fields := o.Validate(in); len(fields) > 0 {
			httputil.Fail(w, r, httputil.Validation(fields))
			return in, false
		}
	}
	return in, true
}

func parseID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 0 {
		httputil.Fail(w, r, httputil.Validation(map[string]string{"id": "invalid id"}))
		return 0, false
	}
	return id, true
}

// ValidOp reports whether op is a FreeRADIUS attribute operator.
func ValidOp(op string) bool {
	switch op {
	case "==", ":=", "+=", "=", "!=", ">", ">=", "<", "<=", "=~", "!~", "=*", "!*":
		return true
	}
	return false
}
