package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// EventHub fans out server-sent events to connected dashboard clients.
type EventHub struct {
	mu      sync.Mutex
	clients map[chan []byte]struct{}
}

func NewEventHub() *EventHub {
	return &EventHub{clients: make(map[chan []byte]struct{})}
}

func (h *EventHub) Subscribe() chan []byte {
	ch := make(chan []byte, 16)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *EventHub) Unsubscribe(ch chan []byte) {
	h.mu.Lock()
	delete(h.clients, ch)
	h.mu.Unlock()
}

func (h *EventHub) Broadcast(event string, data interface{}) {
	payload, err := json.Marshal(data)
	if err != nil {
		return
	}
	msg := []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", event, payload))
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients {
		select {
		case ch <- msg:
		default:
		}
	}
}

// ResolvePanelURL returns the configured panel URL, env fallback, then request host.
func ResolvePanelURL(stored string, r *http.Request) string {
	v := strings.TrimSpace(stored)
	if v == "" {
		v = strings.TrimSpace(os.Getenv("ARGUS_PANEL_URL"))
	}
	if v == "" {
		v = strings.TrimSpace(os.Getenv("PANEL_URL"))
	}
	if v == "" && r != nil {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if xfp := r.Header.Get("X-Forwarded-Proto"); xfp != "" {
			scheme = strings.TrimSpace(strings.Split(xfp, ",")[0])
		}
		if r.Host != "" {
			v = scheme + "://" + r.Host
		}
	}
	return strings.TrimRight(v, "/")
}

// rateLimiter is a small fixed-window per-IP limiter for auth endpoints.
type rateLimiter struct {
	mu      sync.Mutex
	windows map[string]*rateWindow
	limit   int
	window  time.Duration
}

type rateWindow struct {
	start time.Time
	count int
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{windows: make(map[string]*rateWindow), limit: limit, window: window}
}

func (rl *rateLimiter) allow(key string) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.windows) > 2048 {
		for k, w := range rl.windows {
			if now.Sub(w.start) > rl.window {
				delete(rl.windows, k)
			}
		}
	}
	w, ok := rl.windows[key]
	if !ok || now.Sub(w.start) > rl.window {
		rl.windows[key] = &rateWindow{start: now, count: 1}
		return true
	}
	if w.count >= rl.limit {
		return false
	}
	w.count++
	return true
}

func (s *Server) rateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.authLimiter != nil && !s.authLimiter.allow(getClientIP(r)) {
			w.Header().Set("Retry-After", "60")
			jsonError(w, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
			return
		}
		next(w, r)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) auditMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
			sensitive := r.URL.Path == "/api/backup/export"
			if mutating || sensitive {
				s.db.AddAuditLog(getClientIP(r), r.Method, r.URL.Path, rec.status, "")
			}
		}
	})
}

func (s *Server) tokenOrSessionAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			token := strings.TrimSpace(authz[7:])
			expected := strings.TrimSpace(s.db.GetSetting("api_token", ""))
			if expected != "" && subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1 {
				next(w, r)
				return
			}
			jsonError(w, http.StatusUnauthorized, "无效的 API Token")
			return
		}
		cookie, err := r.Cookie("argus_session")
		if err != nil || cookie.Value == "" {
			jsonError(w, http.StatusUnauthorized, "未登录或登录会话已过期")
			return
		}
		if _, err := s.db.ValidateSession(cookie.Value); err != nil {
			jsonError(w, http.StatusUnauthorized, "会话已过期，请重新登录")
			return
		}
		next(w, r)
	}
}
