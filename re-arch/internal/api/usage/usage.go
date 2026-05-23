// Package usage implements self-service network usage queries over radacct,
// scoped to the current user only.
package usage

import (
	"database/sql"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/iedon/netpass/internal/api/acctdto"
	"github.com/iedon/netpass/internal/auth"
	"github.com/iedon/netpass/internal/db"
	"github.com/iedon/netpass/internal/db/dbgen"
	"github.com/iedon/netpass/internal/httputil"
)

// onlineWindow: a session with no stop time and a recent update is "online".
const onlineWindow = 15 * time.Minute

type Handler struct {
	store *db.Store
}

func New(store *db.Store) *Handler { return &Handler{store: store} }

func (h *Handler) Register(r chi.Router) {
	r.Get("/usage/summary", h.summary)
	r.Get("/usage/timeseries", h.timeseries)
	r.Get("/usage/sessions", h.sessions)
}

func nt(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: true} }

type summaryResponse struct {
	TodayInput  int64                  `json:"todayInput"`
	TodayOutput int64                  `json:"todayOutput"`
	MonthInput  int64                  `json:"monthInput"`
	MonthOutput int64                  `json:"monthOutput"`
	Online      bool                   `json:"online"`
	OnlineCount int64                  `json:"onlineCount"`
	Recent      []acctdto.RadacctView  `json:"recent"`
}

func (h *Handler) summary(w http.ResponseWriter, r *http.Request) {
	s, _ := auth.FromContext(r.Context())
	ctx := r.Context()
	now := time.Now()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())

	today, err := h.store.UserTrafficBetween(ctx, dbgen.UserTrafficBetweenParams{
		Username: s.Username, FromAcctstarttime: nt(todayStart), ToAcctstarttime: nt(now)})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	month, err := h.store.UserTrafficBetween(ctx, dbgen.UserTrafficBetweenParams{
		Username: s.Username, FromAcctstarttime: nt(monthStart), ToAcctstarttime: nt(now)})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	online, err := h.store.UserOnlineSessions(ctx, dbgen.UserOnlineSessionsParams{
		Username: s.Username, Acctupdatetime: nt(now.Add(-onlineWindow))})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	recentRows, err := h.store.ListRadacctByUser(ctx, dbgen.ListRadacctByUserParams{
		Username: s.Username, Limit: 5, Offset: 0})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	recent := make([]acctdto.RadacctView, 0, len(recentRows))
	for _, row := range recentRows {
		recent = append(recent, acctdto.FromRadacct(row))
	}
	httputil.OK(w, summaryResponse{
		TodayInput: today.InputOctets, TodayOutput: today.OutputOctets,
		MonthInput: month.InputOctets, MonthOutput: month.OutputOctets,
		Online: online > 0, OnlineCount: online, Recent: recent,
	})
}

type bucketDTO struct {
	Bucket       string `json:"bucket"`
	InputOctets  int64  `json:"inputOctets"`
	OutputOctets int64  `json:"outputOctets"`
	Sessions     int64  `json:"sessions"`
}

func (h *Handler) timeseries(w http.ResponseWriter, r *http.Request) {
	s, _ := auth.FromContext(r.Context())
	ctx := r.Context()
	gran := r.URL.Query().Get("granularity")
	if gran == "" {
		gran = "day"
	}
	from, to := parseRange(r, gran)

	var out []bucketDTO
	switch gran {
	case "hour":
		rows, err := h.store.UserTimeseriesByHour(ctx, dbgen.UserTimeseriesByHourParams{
			Username: s.Username, FromAcctstarttime: nt(from), ToAcctstarttime: nt(to)})
		if err != nil {
			httputil.Fail(w, r, httputil.Internal())
			return
		}
		out = make([]bucketDTO, 0, len(rows))
		for _, b := range rows {
			out = append(out, bucketDTO{b.Bucket, b.InputOctets, b.OutputOctets, b.Sessions})
		}
	case "month":
		rows, err := h.store.UserTimeseriesByMonth(ctx, dbgen.UserTimeseriesByMonthParams{
			Username: s.Username, FromAcctstarttime: nt(from), ToAcctstarttime: nt(to)})
		if err != nil {
			httputil.Fail(w, r, httputil.Internal())
			return
		}
		out = make([]bucketDTO, 0, len(rows))
		for _, b := range rows {
			out = append(out, bucketDTO{b.Bucket, b.InputOctets, b.OutputOctets, b.Sessions})
		}
	default: // day
		rows, err := h.store.UserTimeseriesByDay(ctx, dbgen.UserTimeseriesByDayParams{
			Username: s.Username, FromAcctstarttime: nt(from), ToAcctstarttime: nt(to)})
		if err != nil {
			httputil.Fail(w, r, httputil.Internal())
			return
		}
		out = make([]bucketDTO, 0, len(rows))
		for _, b := range rows {
			out = append(out, bucketDTO{b.Bucket.Format("2006-01-02"), b.InputOctets, b.OutputOctets, b.Sessions})
		}
	}
	httputil.OK(w, out)
}

func (h *Handler) sessions(w http.ResponseWriter, r *http.Request) {
	s, _ := auth.FromContext(r.Context())
	ctx := r.Context()
	page := httputil.ParsePage(r)

	total, err := h.store.CountRadacctByUser(ctx, s.Username)
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	rows, err := h.store.ListRadacctByUser(ctx, dbgen.ListRadacctByUserParams{
		Username: s.Username, Limit: page.Limit(), Offset: page.Offset()})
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

// parseRange returns [from,to] from query params with granularity-appropriate
// defaults: hour→last 24h, day→last 30d, month→last 12 months.
func parseRange(r *http.Request, gran string) (time.Time, time.Time) {
	now := time.Now()
	to := parseTime(r.URL.Query().Get("to"), now)
	var defFrom time.Time
	switch gran {
	case "hour":
		defFrom = to.Add(-24 * time.Hour)
	case "month":
		defFrom = to.AddDate(-1, 0, 0)
	default:
		defFrom = to.AddDate(0, 0, -30)
	}
	from := parseTime(r.URL.Query().Get("from"), defFrom)
	return from, to
}

func parseTime(s string, def time.Time) time.Time {
	if s == "" {
		return def
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t
		}
	}
	return def
}
