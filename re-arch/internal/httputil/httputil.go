// Package httputil provides the unified JSON response envelope, error model,
// pagination and sort helpers shared by all API handlers.
package httputil

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/iedon/netpass/internal/i18n"
)

// Envelope is the single response shape for all API endpoints.
type Envelope struct {
	OK    bool        `json:"ok"`
	Data  interface{} `json:"data,omitempty"`
	Meta  *Meta       `json:"meta,omitempty"`
	Error *APIError   `json:"error,omitempty"`
}

type Meta struct {
	Page     int   `json:"page"`
	PageSize int   `json:"pageSize"`
	Total    int64 `json:"total"`
}

type APIError struct {
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
	// MsgKey is the i18n key, resolved to Message at write time. Not serialized.
	MsgKey string `json:"-"`
	status int
}

func (e *APIError) Error() string { return e.Code + ": " + e.Message }

// Error constructors. Message is filled from the i18n key at write time using
// the request locale; callers may override Message directly if needed.
func Unauthenticated() *APIError { return &APIError{Code: "UNAUTHENTICATED", MsgKey: "error.unauthenticated", status: http.StatusUnauthorized} }
func Forbidden() *APIError       { return &APIError{Code: "FORBIDDEN", MsgKey: "error.forbidden", status: http.StatusForbidden} }
func NotFound() *APIError        { return &APIError{Code: "NOT_FOUND", MsgKey: "error.not_found", status: http.StatusNotFound} }
func Conflict() *APIError        { return &APIError{Code: "CONFLICT", MsgKey: "error.conflict", status: http.StatusConflict} }
func Internal() *APIError        { return &APIError{Code: "INTERNAL", MsgKey: "error.internal", status: http.StatusInternalServerError} }
func Upstream() *APIError        { return &APIError{Code: "UPSTREAM", MsgKey: "error.upstream", status: http.StatusBadGateway} }

func Validation(fields map[string]string) *APIError {
	return &APIError{Code: "VALIDATION", MsgKey: "error.validation", Fields: fields, status: http.StatusUnprocessableEntity}
}

// WithMsgKey overrides the i18n key (e.g. a specific validation reason).
func (e *APIError) WithMsgKey(key string) *APIError { e.MsgKey = key; return e }

// --- context: request locale ---

type ctxKey int

const localeKey ctxKey = iota

// WithLocale stores the resolved request locale in ctx.
func WithLocale(ctx context.Context, locale string) context.Context {
	return context.WithValue(ctx, localeKey, locale)
}

// Locale returns the request locale, or the default if unset.
func Locale(ctx context.Context) string {
	if v, ok := ctx.Value(localeKey).(string); ok && v != "" {
		return v
	}
	return i18n.DefaultLocale
}

// --- writers ---

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// OK writes a 200 success envelope.
func OK(w http.ResponseWriter, data interface{}) {
	writeJSON(w, http.StatusOK, Envelope{OK: true, Data: data})
}

// Created writes a 201 success envelope.
func Created(w http.ResponseWriter, data interface{}) {
	writeJSON(w, http.StatusCreated, Envelope{OK: true, Data: data})
}

// NoContent writes a 204.
func NoContent(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }

// OKPage writes a 200 success envelope with pagination meta.
func OKPage(w http.ResponseWriter, data interface{}, page Page, total int64) {
	writeJSON(w, http.StatusOK, Envelope{
		OK:   true,
		Data: data,
		Meta: &Meta{Page: page.Page, PageSize: page.PageSize, Total: total},
	})
}

// Fail writes an error envelope, localizing the message for the request locale.
func Fail(w http.ResponseWriter, r *http.Request, e *APIError) {
	msg := e.Message
	if msg == "" && e.MsgKey != "" {
		msg = i18n.T(Locale(r.Context()), e.MsgKey)
	}
	writeJSON(w, e.status, Envelope{OK: false, Error: &APIError{
		Code: e.Code, Message: msg, Fields: e.Fields,
	}})
}

// --- pagination ---

type Page struct {
	Page     int
	PageSize int
}

func (p Page) Limit() int32  { return int32(p.PageSize) }
func (p Page) Offset() int32 { return int32((p.Page - 1) * p.PageSize) }

const (
	defaultPageSize = 20
	maxPageSize     = 100
)

// ParsePage reads page/pageSize query params with sane bounds.
func ParsePage(r *http.Request) Page {
	page := atoiDefault(r.URL.Query().Get("page"), 1)
	if page < 1 {
		page = 1
	}
	size := atoiDefault(r.URL.Query().Get("pageSize"), defaultPageSize)
	if size < 1 {
		size = defaultPageSize
	}
	if size > maxPageSize {
		size = maxPageSize
	}
	return Page{Page: page, PageSize: size}
}

// ParseSort returns a (column, order) pair validated against allowed columns.
// Unknown columns fall back to defaultCol; order is asc/desc only.
func ParseSort(r *http.Request, allowed map[string]string, defaultCol, defaultOrder string) (col, order string) {
	q := r.URL.Query()
	col = defaultCol
	if c := q.Get("sort"); c != "" {
		if mapped, ok := allowed[c]; ok {
			col = mapped
		}
	}
	order = defaultOrder
	if o := q.Get("order"); o == "asc" || o == "desc" {
		order = o
	}
	if order != "asc" && order != "desc" {
		order = "desc"
	}
	return col, order
}

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}
