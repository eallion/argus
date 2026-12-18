package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"argus/db"
	"argus/monitor"
	"argus/notifier"
	"argus/server"
)

//go:embed all:web
var embeddedWebFS embed.FS

// Version 由编译时 -ldflags "-X main.Version=..." 动态注入，默认为 dev
var Version = "dev"

func main() {
	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	slog.SetDefault(slog.New(handler))
	log.SetFlags(0)
	log.SetOutput(slog.NewLogLogger(handler, slog.LevelInfo).Writer())

	portFlag := flag.String("port", "42905", "Web server listening port")
	dbFlag := flag.String("db", "data/argus.db", "Path to SQLite database file")
	flag.Parse()

	log.Printf("[Argus] Starting Argus %s", Version)

	port := *portFlag
	if envPort := os.Getenv("PORT"); envPort != "" {
		port = envPort
	}
	dbPath := *dbFlag
	if envDB := os.Getenv("DB_PATH"); envDB != "" {
		dbPath = envDB
	}

	log.Printf("[Argus] Initializing database at %s", dbPath)
	database, err := db.InitDB(dbPath)
	if err != nil {
		log.Fatalf("[Argus] Database initialization failed: %v", err)
	}
	defer database.Close()
	database.EnsureDefaultSettings()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Notifier factory that reads the latest settings from database.
	// panelURL is passed by HTTP handlers when a request Host fallback is available.
	getNotifier := func(panelURL string) *notifier.Notifier {
		shoutrrrRaw := database.GetSetting("shoutrrr_urls", "[]")
		var shoutrrrURLs []string
		_ = json.Unmarshal([]byte(shoutrrrRaw), &shoutrrrURLs)

		appriseEnabled := database.GetSetting("apprise_enabled", "false") == "true"
		appriseAPIURL := database.GetSetting("apprise_api_url", "http://apprise:8000/notify")
		appriseRaw := database.GetSetting("apprise_urls", "[]")
		var appriseURLs []string
		_ = json.Unmarshal([]byte(appriseRaw), &appriseURLs)

		resolvedPanel := ""
		if panelURL != "" {
			resolvedPanel = server.ResolvePanelURL(panelURL, nil)
		}
		if resolvedPanel == "" {
			resolvedPanel = server.ResolvePanelURL(database.GetSetting("panel_url", ""), nil)
		}
		return notifier.New(notifier.Config{
			ShoutrrrURLs: shoutrrrURLs,
			PanelURL:     resolvedPanel,
			Apprise: notifier.AppriseConfig{
				Enabled: appriseEnabled,
				APIURL:  appriseAPIURL,
				URLs:    appriseURLs,
			},
		})
	}

	hub := server.NewEventHub()
	mon := monitor.NewService(database, Version, getNotifier, hub.Broadcast)

	assetsFS, err := fs.Sub(embeddedWebFS, "web")
	if err != nil {
		log.Fatalf("[Argus] Failed to sub embedded assets: %v", err)
	}

	// Server callbacks wire HTTP API to the monitor service.
	triggerCheckAll := func() { mon.RunAllChecks(ctx) }
	checkSingle := func(dom *db.Domain) (*db.Domain, error) { return mon.CheckDomain(ctx, dom) }

	srv := server.NewServer(
		database,
		Version,
		getNotifier,
		triggerCheckAll,
		checkSingle,
		assetsFS,
		mon.FlushAggregated,
		mon.PendingAggregatedCount,
	)
	srv.SetMetricsProvider(mon.MetricsText)
	srv.SetEventHub(hub)
	srv.SetOnConfigChanged(mon.WakeScheduler)

	httpServer := &http.Server{
		Addr:         ":" + port,
		Handler:      srv.Handler(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	go func() {
		log.Printf("[Argus] Web dashboard listening on http://0.0.0.0:%s", port)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[Argus] HTTP server failed: %v", err)
		}
	}()

	// Background retention cleanup, outbox retry worker.
	go mon.StartBackground(ctx)

	// Multi-tier scheduler.
	go mon.StartScheduler(ctx, monitor.SchedulerHooks{
		SyncAllDNS: func() { srv.SyncAllAutoDNSTasks() },
		RunApexCheckAndSync: func(apex string) (string, error) {
			res, err := srv.RunApexCheckAndSync(apex)
			if err != nil {
				return "", err
			}
			if res != nil {
				return res.Message, nil
			}
			return "", nil
		},
	})

	// Expired session cleanup.
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				database.CleanExpiredSessions()
			}
		}
	}()

	// Batch notification daily flush scheduler.
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if database.GetSetting("notification_mode", "realtime") != "batch" {
				continue
			}
			batchTimeStr := database.GetSetting("notification_batch_time", "")
			if batchTimeStr == "" {
				batchTimeStr = database.GetSetting("notification_batch_interval", "09:00")
			}
			targetH, targetM, _ := notifier.ParseBatchTime(batchTimeStr)
			loc := notifier.GetServerLocation()
			now := time.Now().In(loc)
			todayStr := now.Format("2006-01-02")
			lastSentDate := database.GetSetting("last_batch_sent_date", "")
			isTargetWindow := now.Hour() == targetH && (now.Minute() == targetM || now.Minute() == (targetM+1)%60)
			if isTargetWindow && lastSentDate != todayStr {
				_ = database.SetSetting("last_batch_sent_date", todayStr)
				if mon.PendingAggregatedCount() > 0 {
					count, err := mon.FlushAggregated()
					if err != nil {
						log.Printf("[Argus] 定期合并通知推送失败 (%d 项): %v", count, err)
					} else {
						log.Printf("[Argus] 定期合并通知已推送 (%s %02d:%02d, TZ: %s)，共汇总 %d 项告警", todayStr, targetH, targetM, loc.String(), count)
					}
				} else {
					log.Printf("[Argus] 今日合并通知定时已到达 (%02d:%02d, TZ: %s)，当前无待合并告警", targetH, targetM, loc.String())
				}
			}
		}
	}()

	// Graceful shutdown.
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	sig := <-sigChan
	log.Printf("[Argus] Received signal %v. Shutting down gracefully...", sig)

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("[Argus] HTTP server shutdown error: %v", err)
	}
	mon.WaitIdle(shutdownCtx)
	log.Printf("[Argus] Server stopped.")
}
