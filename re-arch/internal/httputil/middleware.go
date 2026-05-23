package httputil

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/iedon/netpass/internal/i18n"
)

// RealIP rewrites r.RemoteAddr from the configured trusted proxy header (taking
// the first hop). When header is empty it is a no-op. This replaces chi's
// deprecated middleware.RealIP and only trusts an explicitly configured header.
func RealIP(header string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if header != "" {
				if v := r.Header.Get(header); v != "" {
					if ip := strings.TrimSpace(strings.Split(v, ",")[0]); ip != "" {
						r.RemoteAddr = ip
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// SPAHandler serves static files from root with single-page-app history
// fallback: unknown paths return index.html. http.Dir prevents path traversal.
func SPAHandler(root string) http.HandlerFunc {
	dir := http.Dir(root)
	return func(w http.ResponseWriter, r *http.Request) {
		f, err := dir.Open(r.URL.Path)
		if err != nil {
			serveIndex(w, r, dir)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.IsDir() {
			serveIndex(w, r, dir)
			return
		}
		http.ServeContent(w, r, info.Name(), info.ModTime(), f)
	}
}

func serveIndex(w http.ResponseWriter, r *http.Request, dir http.Dir) {
	f, err := dir.Open("/index.html")
	if err != nil {
		http.Error(w, "frontend not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		http.Error(w, "frontend not found", http.StatusNotFound)
		return
	}
	http.ServeContent(w, r, "index.html", info.ModTime(), f)
}

// SecurityHeaders sets conservative security response headers.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// LocaleMiddleware resolves the request locale from ?lang or Accept-Language
// against the supported set and stores it in the context.
func LocaleMiddleware(supported []string, def string) func(http.Handler) http.Handler {
	set := make(map[string]struct{}, len(supported))
	for _, l := range supported {
		set[l] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loc := def
			if q := r.URL.Query().Get("lang"); q != "" {
				if _, ok := set[q]; ok {
					loc = q
				}
			} else if al := r.Header.Get("Accept-Language"); al != "" {
				if m := matchAcceptLanguage(al, set); m != "" {
					loc = m
				}
			}
			if !i18n.Has(loc) {
				loc = def
			}
			next.ServeHTTP(w, r.WithContext(WithLocale(r.Context(), loc)))
		})
	}
}

func matchAcceptLanguage(header string, supported map[string]struct{}) string {
	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if tag == "" {
			continue
		}
		if _, ok := supported[tag]; ok {
			return tag
		}
		// match primary subtag (e.g. "zh" -> first supported "zh-*")
		prefix := strings.SplitN(tag, "-", 2)[0]
		for s := range supported {
			if strings.HasPrefix(strings.ToLower(s), strings.ToLower(prefix)+"-") || strings.EqualFold(s, prefix) {
				return s
			}
		}
	}
	return ""
}

// CSRF protects state-changing requests. SPA fetch calls must send
// X-Requested-With; cross-site form posts cannot set custom headers. As a
// fallback the Origin header (when present) must match baseURL's host.
func CSRF(baseURL string) func(http.Handler) http.Handler {
	var wantHost string
	if u, err := url.Parse(baseURL); err == nil {
		wantHost = u.Host
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				next.ServeHTTP(w, r)
				return
			}
			if r.Header.Get("X-Requested-With") == "" {
				Fail(w, r, Forbidden().WithMsgKey("error.forbidden"))
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && wantHost != "" {
				if u, err := url.Parse(origin); err != nil || u.Host != wantHost {
					Fail(w, r, Forbidden())
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
