package admin

import (
	"database/sql"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/iedon/netpass/internal/api/acctdto"
	"github.com/iedon/netpass/internal/db/dbgen"
	"github.com/iedon/netpass/internal/httputil"
)

// onlineWindow mirrors the self-service definition: a session with no stop time
// and a recent update is considered online.
const onlineWindow = 15 * time.Minute

// clearTextAttr is the radcheck attribute counted as "has password".
const passwordAttr = "Cleartext-Password"

func nt(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: true} }

// registerDashboard mounts dashboard, cross-user usage and read-only boards.
func (h *Handler) registerDashboard(r chi.Router) {
	r.Get("/dashboard", h.dashboard)
	r.Get("/usage/top", h.topUsers)
	r.Get("/usage/online", h.online)
	r.Get("/postauth", h.postauth)
	r.Get("/nasreload", h.nasreload)
}

type authStats struct {
	Total    int64 `json:"total"`
	Accepted int64 `json:"accepted"`
	Rejected int64 `json:"rejected"`
}

type topUser struct {
	Username     string `json:"username"`
	InputOctets  int64  `json:"inputOctets"`
	OutputOctets int64  `json:"outputOctets"`
	TotalOctets  int64  `json:"totalOctets"`
}

type dailyTraffic struct {
	Date         string `json:"date"`
	InputOctets  int64  `json:"inputOctets"`
	OutputOctets int64  `json:"outputOctets"`
}

type dashboardResponse struct {
	TotalUsers      int64                 `json:"totalUsers"`
	TotalNas        int64                 `json:"totalNas"`
	OnlineCount     int64                 `json:"onlineCount"`
	TodayAuth       authStats             `json:"todayAuth"`
	TopUsers        []topUser             `json:"topUsers"`
	DailyTraffic    []dailyTraffic        `json:"dailyTraffic"`
	RecentSessions  []acctdto.RadacctView `json:"recentSessions"`
}

func (h *Handler) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	last30 := now.AddDate(0, 0, -30)

	resp := dashboardResponse{}
	var err error

	if resp.TotalUsers, err = h.store.CountTotalUsersWithPassword(ctx, passwordAttr); err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	if resp.TotalNas, err = h.store.CountTotalNas(ctx); err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	if resp.OnlineCount, err = h.store.CountCurrentlyOnline(ctx, nt(now.Add(-onlineWindow))); err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	if auth, aerr := h.store.CountAuthSince(ctx, todayStart); aerr == nil {
		resp.TodayAuth = authStats{auth.Total, auth.Accepted, auth.Rejected}
	} else {
		httputil.Fail(w, r, httputil.Internal())
		return
	}

	tops, err := h.store.TopUsersByTrafficSince(ctx, dbgen.TopUsersByTrafficSinceParams{Acctstarttime: nt(last30), Limit: 10})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	resp.TopUsers = make([]topUser, 0, len(tops))
	for _, t := range tops {
		resp.TopUsers = append(resp.TopUsers, topUser{t.Username, t.InputOctets, t.OutputOctets, t.TotalOctets})
	}

	daily, err := h.store.DailyTrafficSince(ctx, nt(last30))
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	resp.DailyTraffic = make([]dailyTraffic, 0, len(daily))
	for _, d := range daily {
		resp.DailyTraffic = append(resp.DailyTraffic, dailyTraffic{d.Bucket.Format("2006-01-02"), d.InputOctets, d.OutputOctets})
	}

	recent, err := h.store.RecentConnections(ctx, 10)
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	resp.RecentSessions = make([]acctdto.RadacctView, 0, len(recent))
	for _, row := range recent {
		resp.RecentSessions = append(resp.RecentSessions, acctdto.FromRadacct(row))
	}

	httputil.OK(w, resp)
}

func (h *Handler) topUsers(w http.ResponseWriter, r *http.Request) {
	since := time.Now().AddDate(0, 0, -30)
	switch r.URL.Query().Get("period") {
	case "day":
		since = time.Now().AddDate(0, 0, -1)
	case "week":
		since = time.Now().AddDate(0, 0, -7)
	}
	limit := int32(10)
	rows, err := h.store.TopUsersByTrafficSince(r.Context(), dbgen.TopUsersByTrafficSinceParams{Acctstarttime: nt(since), Limit: limit})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	out := make([]topUser, 0, len(rows))
	for _, t := range rows {
		out = append(out, topUser{t.Username, t.InputOctets, t.OutputOctets, t.TotalOctets})
	}
	httputil.OK(w, out)
}

func (h *Handler) online(w http.ResponseWriter, r *http.Request) {
	page := httputil.ParsePage(r)
	rows, err := h.store.OnlineSessions(r.Context(), dbgen.OnlineSessionsParams{
		Acctupdatetime: nt(time.Now().Add(-onlineWindow)), Limit: page.Limit(), Offset: page.Offset()})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	out := make([]acctdto.RadacctView, 0, len(rows))
	for _, row := range rows {
		out = append(out, acctdto.FromRadacct(row))
	}
	httputil.OK(w, out)
}

type postauthView struct {
	ID       int64     `json:"id"`
	Username string    `json:"username"`
	Reply    string    `json:"reply"`
	AuthDate time.Time `json:"authDate"`
	Class    string    `json:"class"`
}

func (h *Handler) postauth(w http.ResponseWriter, r *http.Request) {
	page := httputil.ParsePage(r)
	total, err := h.store.CountRadpostauth(r.Context())
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	rows, err := h.store.ListRadpostauth(r.Context(), dbgen.ListRadpostauthParams{Limit: page.Limit(), Offset: page.Offset()})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	out := make([]postauthView, 0, len(rows))
	for _, p := range rows {
		out = append(out, postauthView{ID: int64(p.ID), Username: p.Username, Reply: p.Reply, AuthDate: p.Authdate, Class: p.Class.String})
	}
	httputil.OKPage(w, out, page, total)
}

type nasreloadView struct {
	NasIPAddress string    `json:"nasIpAddress"`
	ReloadTime   time.Time `json:"reloadTime"`
}

func (h *Handler) nasreload(w http.ResponseWriter, r *http.Request) {
	rows, err := h.store.ListNasreload(r.Context())
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	out := make([]nasreloadView, 0, len(rows))
	for _, n := range rows {
		out = append(out, nasreloadView{n.Nasipaddress, n.Reloadtime})
	}
	httputil.OK(w, out)
}
