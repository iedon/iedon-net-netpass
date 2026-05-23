package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/iedon/netpass/internal/api/acctdto"
	"github.com/iedon/netpass/internal/db/dbgen"
	"github.com/iedon/netpass/internal/httputil"
)

// registerRadacct mounts the admin accounting board. Create is intentionally
// omitted: radacct rows are written by FreeRADIUS; admins may correct (PUT) or
// remove (DELETE) rows.
func (h *Handler) registerRadacct(r chi.Router) {
	r.Get("/radacct", h.listRadacct)
	r.Get("/radacct/{id}", h.getRadacct)
	r.Put("/radacct/{id}", h.updateRadacct)
	r.Delete("/radacct/{id}", h.deleteRadacct)
}

func (h *Handler) listRadacct(w http.ResponseWriter, r *http.Request) {
	page := httputil.ParsePage(r)
	total, err := h.store.CountRadacct(r.Context())
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	rows, err := h.store.ListRadacct(r.Context(), dbgen.ListRadacctParams{Limit: page.Limit(), Offset: page.Offset()})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	out := make([]acctdto.RadacctView, 0, len(rows))
	for _, row := range rows {
		out = append(out, acctdto.FromRadacct(row))
	}
	httputil.OKPage(w, out, page, total)
}

func (h *Handler) getRadacct(w http.ResponseWriter, r *http.Request) {
	id, ok := radacctID(w, r)
	if !ok {
		return
	}
	row, err := h.store.GetRadacct(r.Context(), id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		httputil.Fail(w, r, httputil.NotFound())
	case err != nil:
		httputil.Fail(w, r, httputil.Internal())
	default:
		httputil.OK(w, acctdto.FromRadacct(row))
	}
}

type radacctUpdateIn struct {
	StopTime       *time.Time `json:"stopTime"`
	SessionTime    *int32     `json:"sessionTime"`
	InputOctets    *int64     `json:"inputOctets"`
	OutputOctets   *int64     `json:"outputOctets"`
	TerminateCause string     `json:"terminateCause"`
}

func (h *Handler) updateRadacct(w http.ResponseWriter, r *http.Request) {
	id, ok := radacctID(w, r)
	if !ok {
		return
	}
	var in radacctUpdateIn
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httputil.Fail(w, r, httputil.Validation(map[string]string{"_": "invalid body"}))
		return
	}
	if _, err := h.store.GetRadacct(r.Context(), id); errors.Is(err, sql.ErrNoRows) {
		httputil.Fail(w, r, httputil.NotFound())
		return
	} else if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	err := h.store.UpdateRadacct(r.Context(), dbgen.UpdateRadacctParams{
		Acctstoptime:       nullTime(in.StopTime),
		Acctsessiontime:    nullInt32(in.SessionTime),
		Acctinputoctets:    nullInt64(in.InputOctets),
		Acctoutputoctets:   nullInt64(in.OutputOctets),
		Acctterminatecause: in.TerminateCause,
		Radacctid:          id,
	})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	row, err := h.store.GetRadacct(r.Context(), id)
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	httputil.OK(w, acctdto.FromRadacct(row))
}

func (h *Handler) deleteRadacct(w http.ResponseWriter, r *http.Request) {
	id, ok := radacctID(w, r)
	if !ok {
		return
	}
	if err := h.store.DeleteRadacct(r.Context(), id); err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	httputil.NoContent(w)
}

func radacctID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 0 {
		httputil.Fail(w, r, httputil.Validation(map[string]string{"id": "invalid id"}))
		return 0, false
	}
	return id, true
}

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *t, Valid: true}
}

func nullInt32(v *int32) sql.NullInt32 {
	if v == nil {
		return sql.NullInt32{}
	}
	return sql.NullInt32{Int32: *v, Valid: true}
}

func nullInt64(v *int64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *v, Valid: true}
}
