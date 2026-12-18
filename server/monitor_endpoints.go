package server

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"argus/db"
)

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if err := s.db.Ping(); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.metricsProvider == nil {
		http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(s.metricsProvider()))
}

func (s *Server) handleStatusV1(w http.ResponseWriter, r *http.Request) {
	domains, err := s.db.GetAllDomains()
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "获取状态失败: "+err.Error())
		return
	}
	counts := map[string]int{"healthy": 0, "info": 0, "notice": 0, "warning": 0, "critical": 0, "expired": 0, "error": 0, "pending": 0, "skipped": 0}
	for _, d := range domains {
		status := d.SSLStatus
		if !d.CheckSSL || status == "" {
			status = d.DomainStatus
		}
		if status == "" {
			status = "pending"
		}
		counts[status]++
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"version":       s.version,
		"domains_total": len(domains),
		"counts":        counts,
		"updated_at":    time.Now().UTC(),
	})
}

func (s *Server) handleGetHistory(w http.ResponseWriter, r *http.Request) {
	domainID, err := strconv.ParseInt(r.URL.Query().Get("domain_id"), 10, 64)
	if err != nil || domainID <= 0 {
		jsonError(w, http.StatusBadRequest, "无效的 domain_id")
		return
	}
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}
	list, err := s.db.GetCheckHistory(domainID, limit)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "获取历史记录失败: "+err.Error())
		return
	}
	if list == nil {
		list = []db.CheckHistory{}
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{"list": list})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	fmt.Fprintf(w, "event: connected\ndata: {\"ok\":true}\n\n")
	flusher.Flush()

	var ch chan []byte
	if s.eventHub != nil {
		ch = s.eventHub.Subscribe()
		defer s.eventHub.Unsubscribe(ch)
	}
	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = w.Write(msg)
			flusher.Flush()
		case <-heartbeat.C:
			_, _ = w.Write([]byte(": heartbeat\n\n"))
			flusher.Flush()
		}
	}
}
