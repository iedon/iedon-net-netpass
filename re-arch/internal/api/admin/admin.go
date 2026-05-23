// Package admin wires the admin-only resource CRUD boards on top of the
// generic crud package. Each table is exposed as a standard REST resource.
package admin

import (
	"context"
	"database/sql"

	"github.com/go-chi/chi/v5"

	"github.com/iedon/netpass/internal/api/crud"
	"github.com/iedon/netpass/internal/db"
	"github.com/iedon/netpass/internal/db/dbgen"
)

type Handler struct {
	store *db.Store
}

func New(store *db.Store) *Handler { return &Handler{store: store} }

// Register mounts all admin resource boards. The caller is responsible for
// applying the admin authorization middleware to this router.
func (h *Handler) Register(r chi.Router) {
	h.radcheck().Register(r, "/radcheck")
	h.radreply().Register(r, "/radreply")
	h.radgroupcheck().Register(r, "/radgroupcheck")
	h.radgroupreply().Register(r, "/radgroupreply")
	h.radusergroup().Register(r, "/radusergroup")
	h.nas().Register(r, "/nas")
	h.registerRadacct(r)
	h.registerDashboard(r)
}

// --- request payloads ---

type ruleIn struct {
	Username  string `json:"username"`
	Attribute string `json:"attribute"`
	Op        string `json:"op"`
	Value     string `json:"value"`
}

type groupRuleIn struct {
	Groupname string `json:"groupname"`
	Attribute string `json:"attribute"`
	Op        string `json:"op"`
	Value     string `json:"value"`
}

type userGroupIn struct {
	Username  string `json:"username"`
	Groupname string `json:"groupname"`
	Priority  int32  `json:"priority"`
}

type nasIn struct {
	Nasname     string `json:"nasname"`
	Shortname   string `json:"shortname"`
	Type        string `json:"type"`
	Ports       *int32 `json:"ports"`
	Secret      string `json:"secret"`
	Server      string `json:"server"`
	Community   string `json:"community"`
	Description string `json:"description"`
}

// --- response DTOs ---

type ruleDTO struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	Attribute string `json:"attribute"`
	Op        string `json:"op"`
	Value     string `json:"value"`
}

type groupRuleDTO struct {
	ID        int64  `json:"id"`
	Groupname string `json:"groupname"`
	Attribute string `json:"attribute"`
	Op        string `json:"op"`
	Value     string `json:"value"`
}

type userGroupDTO struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	Groupname string `json:"groupname"`
	Priority  int32  `json:"priority"`
}

type nasDTO struct {
	ID          int64  `json:"id"`
	Nasname     string `json:"nasname"`
	Shortname   string `json:"shortname"`
	Type        string `json:"type"`
	Ports       *int32 `json:"ports"`
	Secret      string `json:"secret"`
	Server      string `json:"server"`
	Community   string `json:"community"`
	Description string `json:"description"`
}

// --- validation ---

func validateRuleFields(username, attribute, op string) map[string]string {
	f := map[string]string{}
	if username == "" {
		f["username"] = "required"
	}
	if attribute == "" {
		f["attribute"] = "required"
	}
	if !crud.ValidOp(op) {
		f["op"] = "invalid operator"
	}
	return f
}

// --- null helpers ---

func ns(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }
func np(p *int32) sql.NullInt32 {
	if p == nil {
		return sql.NullInt32{}
	}
	return sql.NullInt32{Int32: *p, Valid: true}
}
func nip(n sql.NullInt32) *int32 {
	if !n.Valid {
		return nil
	}
	v := n.Int32
	return &v
}

// --- resource definitions ---

func (h *Handler) radcheck() crud.Ops[dbgen.Radcheck, ruleIn] {
	s := h.store
	return crud.Ops[dbgen.Radcheck, ruleIn]{
		List:  func(ctx context.Context, l, o int32) ([]dbgen.Radcheck, error) { return s.ListRadcheck(ctx, dbgen.ListRadcheckParams{Limit: l, Offset: o}) },
		Count: s.CountRadcheck,
		Get:   func(ctx context.Context, id int64) (dbgen.Radcheck, error) { return s.GetRadcheck(ctx, uint32(id)) },
		Create: func(ctx context.Context, in ruleIn) (int64, error) {
			return s.CreateRadcheck(ctx, dbgen.CreateRadcheckParams{Username: in.Username, Attribute: in.Attribute, Op: in.Op, Value: in.Value})
		},
		Update: func(ctx context.Context, id int64, in ruleIn) error {
			return s.UpdateRadcheck(ctx, dbgen.UpdateRadcheckParams{Username: in.Username, Attribute: in.Attribute, Op: in.Op, Value: in.Value, ID: uint32(id)})
		},
		Delete:   func(ctx context.Context, id int64) error { return s.DeleteRadcheck(ctx, uint32(id)) },
		ToDTO:    func(r dbgen.Radcheck) any { return ruleDTO{int64(r.ID), r.Username, r.Attribute, r.Op, r.Value} },
		Validate: func(in ruleIn) map[string]string { return validateRuleFields(in.Username, in.Attribute, in.Op) },
	}
}

func (h *Handler) radreply() crud.Ops[dbgen.Radreply, ruleIn] {
	s := h.store
	return crud.Ops[dbgen.Radreply, ruleIn]{
		List:  func(ctx context.Context, l, o int32) ([]dbgen.Radreply, error) { return s.ListRadreply(ctx, dbgen.ListRadreplyParams{Limit: l, Offset: o}) },
		Count: s.CountRadreply,
		Get:   func(ctx context.Context, id int64) (dbgen.Radreply, error) { return s.GetRadreply(ctx, uint32(id)) },
		Create: func(ctx context.Context, in ruleIn) (int64, error) {
			return s.CreateRadreply(ctx, dbgen.CreateRadreplyParams{Username: in.Username, Attribute: in.Attribute, Op: in.Op, Value: in.Value})
		},
		Update: func(ctx context.Context, id int64, in ruleIn) error {
			return s.UpdateRadreply(ctx, dbgen.UpdateRadreplyParams{Username: in.Username, Attribute: in.Attribute, Op: in.Op, Value: in.Value, ID: uint32(id)})
		},
		Delete:   func(ctx context.Context, id int64) error { return s.DeleteRadreply(ctx, uint32(id)) },
		ToDTO:    func(r dbgen.Radreply) any { return ruleDTO{int64(r.ID), r.Username, r.Attribute, r.Op, r.Value} },
		Validate: func(in ruleIn) map[string]string { return validateRuleFields(in.Username, in.Attribute, in.Op) },
	}
}

func (h *Handler) radgroupcheck() crud.Ops[dbgen.Radgroupcheck, groupRuleIn] {
	s := h.store
	return crud.Ops[dbgen.Radgroupcheck, groupRuleIn]{
		List:  func(ctx context.Context, l, o int32) ([]dbgen.Radgroupcheck, error) { return s.ListRadgroupcheck(ctx, dbgen.ListRadgroupcheckParams{Limit: l, Offset: o}) },
		Count: s.CountRadgroupcheck,
		Get:   func(ctx context.Context, id int64) (dbgen.Radgroupcheck, error) { return s.GetRadgroupcheck(ctx, uint32(id)) },
		Create: func(ctx context.Context, in groupRuleIn) (int64, error) {
			return s.CreateRadgroupcheck(ctx, dbgen.CreateRadgroupcheckParams{Groupname: in.Groupname, Attribute: in.Attribute, Op: in.Op, Value: in.Value})
		},
		Update: func(ctx context.Context, id int64, in groupRuleIn) error {
			return s.UpdateRadgroupcheck(ctx, dbgen.UpdateRadgroupcheckParams{Groupname: in.Groupname, Attribute: in.Attribute, Op: in.Op, Value: in.Value, ID: uint32(id)})
		},
		Delete:   func(ctx context.Context, id int64) error { return s.DeleteRadgroupcheck(ctx, uint32(id)) },
		ToDTO:    func(r dbgen.Radgroupcheck) any { return groupRuleDTO{int64(r.ID), r.Groupname, r.Attribute, r.Op, r.Value} },
		Validate: func(in groupRuleIn) map[string]string { return validateGroupRule(in.Groupname, in.Attribute, in.Op) },
	}
}

func (h *Handler) radgroupreply() crud.Ops[dbgen.Radgroupreply, groupRuleIn] {
	s := h.store
	return crud.Ops[dbgen.Radgroupreply, groupRuleIn]{
		List:  func(ctx context.Context, l, o int32) ([]dbgen.Radgroupreply, error) { return s.ListRadgroupreply(ctx, dbgen.ListRadgroupreplyParams{Limit: l, Offset: o}) },
		Count: s.CountRadgroupreply,
		Get:   func(ctx context.Context, id int64) (dbgen.Radgroupreply, error) { return s.GetRadgroupreply(ctx, uint32(id)) },
		Create: func(ctx context.Context, in groupRuleIn) (int64, error) {
			return s.CreateRadgroupreply(ctx, dbgen.CreateRadgroupreplyParams{Groupname: in.Groupname, Attribute: in.Attribute, Op: in.Op, Value: in.Value})
		},
		Update: func(ctx context.Context, id int64, in groupRuleIn) error {
			return s.UpdateRadgroupreply(ctx, dbgen.UpdateRadgroupreplyParams{Groupname: in.Groupname, Attribute: in.Attribute, Op: in.Op, Value: in.Value, ID: uint32(id)})
		},
		Delete:   func(ctx context.Context, id int64) error { return s.DeleteRadgroupreply(ctx, uint32(id)) },
		ToDTO:    func(r dbgen.Radgroupreply) any { return groupRuleDTO{int64(r.ID), r.Groupname, r.Attribute, r.Op, r.Value} },
		Validate: func(in groupRuleIn) map[string]string { return validateGroupRule(in.Groupname, in.Attribute, in.Op) },
	}
}

func (h *Handler) radusergroup() crud.Ops[dbgen.Radusergroup, userGroupIn] {
	s := h.store
	return crud.Ops[dbgen.Radusergroup, userGroupIn]{
		List:  func(ctx context.Context, l, o int32) ([]dbgen.Radusergroup, error) { return s.ListRadusergroup(ctx, dbgen.ListRadusergroupParams{Limit: l, Offset: o}) },
		Count: s.CountRadusergroup,
		Get:   func(ctx context.Context, id int64) (dbgen.Radusergroup, error) { return s.GetRadusergroup(ctx, uint32(id)) },
		Create: func(ctx context.Context, in userGroupIn) (int64, error) {
			return s.CreateRadusergroup(ctx, dbgen.CreateRadusergroupParams{Username: in.Username, Groupname: in.Groupname, Priority: in.Priority})
		},
		Update: func(ctx context.Context, id int64, in userGroupIn) error {
			return s.UpdateRadusergroup(ctx, dbgen.UpdateRadusergroupParams{Username: in.Username, Groupname: in.Groupname, Priority: in.Priority, ID: uint32(id)})
		},
		Delete: func(ctx context.Context, id int64) error { return s.DeleteRadusergroup(ctx, uint32(id)) },
		ToDTO:  func(r dbgen.Radusergroup) any { return userGroupDTO{int64(r.ID), r.Username, r.Groupname, r.Priority} },
		Validate: func(in userGroupIn) map[string]string {
			f := map[string]string{}
			if in.Username == "" {
				f["username"] = "required"
			}
			if in.Groupname == "" {
				f["groupname"] = "required"
			}
			return f
		},
	}
}

func (h *Handler) nas() crud.Ops[dbgen.Nas, nasIn] {
	s := h.store
	return crud.Ops[dbgen.Nas, nasIn]{
		List:  func(ctx context.Context, l, o int32) ([]dbgen.Nas, error) { return s.ListNas(ctx, dbgen.ListNasParams{Limit: l, Offset: o}) },
		Count: s.CountNas,
		Get:   func(ctx context.Context, id int64) (dbgen.Nas, error) { return s.GetNas(ctx, int32(id)) },
		Create: func(ctx context.Context, in nasIn) (int64, error) {
			return s.CreateNas(ctx, dbgen.CreateNasParams{
				Nasname: in.Nasname, Shortname: ns(in.Shortname), Type: ns(in.Type), Ports: np(in.Ports),
				Secret: in.Secret, Server: ns(in.Server), Community: ns(in.Community), Description: ns(in.Description)})
		},
		Update: func(ctx context.Context, id int64, in nasIn) error {
			return s.UpdateNas(ctx, dbgen.UpdateNasParams{
				Nasname: in.Nasname, Shortname: ns(in.Shortname), Type: ns(in.Type), Ports: np(in.Ports),
				Secret: in.Secret, Server: ns(in.Server), Community: ns(in.Community), Description: ns(in.Description), ID: int32(id)})
		},
		Delete: func(ctx context.Context, id int64) error { return s.DeleteNas(ctx, int32(id)) },
		ToDTO: func(r dbgen.Nas) any {
			return nasDTO{int64(r.ID), r.Nasname, r.Shortname.String, r.Type.String, nip(r.Ports), r.Secret, r.Server.String, r.Community.String, r.Description.String}
		},
		Validate: func(in nasIn) map[string]string {
			f := map[string]string{}
			if in.Nasname == "" {
				f["nasname"] = "required"
			}
			if in.Secret == "" {
				f["secret"] = "required"
			}
			return f
		},
	}
}

func validateGroupRule(groupname, attribute, op string) map[string]string {
	f := map[string]string{}
	if groupname == "" {
		f["groupname"] = "required"
	}
	if attribute == "" {
		f["attribute"] = "required"
	}
	if !crud.ValidOp(op) {
		f["op"] = "invalid operator"
	}
	return f
}
