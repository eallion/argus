package monitor

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"argus/checker"
	"argus/db"
	"argus/schedule"
)

type SchedulerHooks struct {
	SyncAllDNS          func()
	RunApexCheckAndSync func(apex string) (string, error)
}

type scheduleEntry struct {
	spec          string
	scheduledTime time.Time
}

// RunAllChecks runs a bounded worker-pool scan over every target.
func (s *Service) RunAllChecks(ctx context.Context) {
	s.wg.Add(1)
	defer s.wg.Done()
	domains, err := s.db.GetAllDomains()
	if err != nil {
		log.Printf("[Argus] Failed to load domains for scheduled check: %v", err)
		return
	}
	if len(domains) == 0 {
		log.Printf("[Argus] No monitored domains configured.")
		return
	}
	log.Printf("[Argus] Starting scan across %d targets...", len(domains))

	// Shuffle targets to spread load across apex domains.
	shuffled := make([]db.Domain, len(domains))
	copy(shuffled, domains)
	for i := len(shuffled) - 1; i > 0; i-- {
		j := int(time.Now().UnixNano() % int64(i+1))
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}

	jobs := make(chan db.Domain)
	workers := defaultCheckConcurrency
	if len(shuffled) < workers {
		workers = len(shuffled)
	}
	done := make(chan struct{}, workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for d := range jobs {
				if ctx.Err() != nil {
					return
				}
				// Jitter before starting the check, outside the concurrency gate.
				jitter := time.Duration(100+(time.Now().UnixNano()%2900)) * time.Millisecond
				select {
				case <-ctx.Done():
					return
				case <-time.After(jitter):
				}
				target := d
				if _, err := s.CheckAndAlert(ctx, &target); err != nil && ctx.Err() == nil {
					log.Printf("[Argus] Error checking %s: %v", d.Host, err)
				}
			}
		}()
	}
	for _, d := range shuffled {
		if d.SyncPendingDelete {
			continue
		}
		select {
		case <-ctx.Done():
			close(jobs)
			for i := 0; i < workers; i++ {
				<-done
			}
			return
		case jobs <- d:
		}
	}
	close(jobs)
	for i := 0; i < workers; i++ {
		<-done
	}
	log.Printf("[Argus] Check completed across %d targets.", len(domains))
	title := "全量检测完成"
	message := fmt.Sprintf("本轮共检测 %d 个监控目标", len(domains))
	_, _ = s.db.AddNotification(title, message, "success", "系统任务")
	s.broadcast("notification_updated", map[string]interface{}{"title": title, "message": message})
}

func hashHost(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// StartScheduler runs the multi-tier scheduler until ctx is cancelled.
func (s *Service) StartScheduler(ctx context.Context, hooks SchedulerHooks) {
	s.wg.Add(1)
	defer s.wg.Done()
	bootTime := time.Now()
	apexNextCheckMap := make(map[string]scheduleEntry)
	subNextCheckMap := make(map[int64]scheduleEntry)
	lastDNSSyncTime := time.Now()
	lastRefresh := time.Time{}

	var interval time.Duration = 12 * time.Hour
	apexCronMap := make(map[string]string)
	activeApex := make(map[string]bool)

	log.Printf("[Argus] 多层级任务调度器已就绪：支持主域名/子域名自定义计划，无独立计划目标自动随机打散错峰巡检")

	refresh := func(now time.Time) {
		if intervalStr := s.db.GetSetting("interval", "12h"); intervalStr != "" {
			if parsed, err := time.ParseDuration(intervalStr); err == nil && parsed > 0 {
				interval = parsed
			}
		}
		dnsConfigs, _ := s.db.ListDNSSyncConfigs()
		apexCronMap = make(map[string]string)
		activeApex = make(map[string]bool)
		for _, c := range dnsConfigs {
			normApex := strings.TrimRight(strings.ToLower(strings.TrimSpace(c.Domain)), ".")
			if normApex == "" {
				continue
			}
			if c.CronSpec != "" {
				apexCronMap[normApex] = c.CronSpec
				activeApex[normApex] = true
			}
		}
		lastRefresh = now
	}

	fireSingle := func(d db.Domain) {
		target := d
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			// Spread targets that share the same cron/default trigger so they do
			// not all dial at exactly the same moment.
			jitter := time.Duration(50+hashHost(target.Host)%2950) * time.Millisecond
			timer := time.NewTimer(jitter)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if _, err := s.CheckAndAlert(ctx, &target); err != nil && ctx.Err() == nil {
				log.Printf("[Argus] Error checking %s: %v", target.Host, err)
			}
		}()
	}

	process := func(now time.Time, forceRefresh bool) {
		if forceRefresh || lastRefresh.IsZero() || now.Sub(lastRefresh) >= time.Minute {
			refresh(now)
		}

		// Hourly DNS API sync safety net.
		if time.Since(lastDNSSyncTime) >= time.Hour {
			lastDNSSyncTime = now
			if hooks.SyncAllDNS != nil {
				go hooks.SyncAllDNS()
			}
		}

		// 1. Apex scheduled tasks (sync DNS first, then check all subdomains).
		for apex, spec := range apexCronMap {
			entry, exists := apexNextCheckMap[apex]
			if !exists || entry.spec != spec {
				nextTime, err := schedule.NextExecutionTime(spec, now)
				if err != nil {
					log.Printf("[Argus] 主域名 %s 计划解析失败: %v", apex, err)
					continue
				}
				apexNextCheckMap[apex] = scheduleEntry{spec: spec, scheduledTime: nextTime}
				continue
			}
			if !now.Before(entry.scheduledTime) {
				if nextTime, err := schedule.NextExecutionTime(spec, now); err == nil {
					entry.scheduledTime = nextTime
					apexNextCheckMap[apex] = entry
				}
				log.Printf("[Argus] 触发主域名 %s 任务计划巡检 (先同步 DNS 再巡检)", apex)
				if hooks.RunApexCheckAndSync != nil {
					targetApex := apex
					go func(a string) {
						msg, err := hooks.RunApexCheckAndSync(a)
						if err != nil {
							log.Printf("[Argus] 主域名 %s 任务计划执行失败: %v", a, err)
						} else if msg != "" {
							log.Printf("[Argus] 主域名 %s 任务计划执行完毕: %s", a, msg)
						}
					}(targetApex)
				}
			}
		}
		for a := range apexNextCheckMap {
			if !activeApex[a] {
				delete(apexNextCheckMap, a)
			}
		}

		// 2. Individual subdomain tasks.
		domains, err := s.db.GetAllDomains()
		if err == nil && len(domains) > 0 {
			currentIDs := make(map[int64]bool, len(domains))
			for _, d := range domains {
				currentIDs[d.ID] = true
				if d.SyncPendingDelete {
					delete(subNextCheckMap, d.ID)
					continue
				}
				dApex := strings.ToLower(checker.GetApexDomain(d.Host))
				apexHasCron := apexCronMap[dApex] != ""
				if d.CronSpec == "" && apexHasCron {
					delete(subNextCheckMap, d.ID)
					continue
				}
				entry, exists := subNextCheckMap[d.ID]
				if d.CronSpec != "" {
					if !exists || entry.spec != d.CronSpec {
						nextTime, err := schedule.NextExecutionTime(d.CronSpec, now)
						if err != nil {
							log.Printf("[Argus] 目标 %s 独立计划解析失败: %v", d.Host, err)
							continue
						}
						subNextCheckMap[d.ID] = scheduleEntry{spec: d.CronSpec, scheduledTime: nextTime}
						continue
					}
					if !now.Before(entry.scheduledTime) {
						if nextTime, err := schedule.NextExecutionTime(d.CronSpec, now); err == nil {
							entry.scheduledTime = nextTime
							subNextCheckMap[d.ID] = entry
						}
						fireSingle(d)
					}
				} else {
					if !exists || entry.spec != "default_staggered" {
						var scheduledTime time.Time
						if interval > 2*time.Minute {
							minWait := 30 * time.Second
							randRange := interval - minWait
							offset := minWait + time.Duration(hashHost(d.Host)%uint64(randRange))
							scheduledTime = bootTime.Add(offset)
						} else {
							scheduledTime = bootTime.Add(interval)
						}
						subNextCheckMap[d.ID] = scheduleEntry{spec: "default_staggered", scheduledTime: scheduledTime}
						continue
					}
					if !now.Before(entry.scheduledTime) {
						nextTime := entry.scheduledTime.Add(interval)
						if now.After(nextTime) {
							nextTime = now.Add(interval)
						}
						entry.scheduledTime = nextTime
						subNextCheckMap[d.ID] = entry
						fireSingle(d)
					}
				}
			}
			for id := range subNextCheckMap {
				if !currentIDs[id] {
					delete(subNextCheckMap, id)
				}
			}
		}
	}

	process(time.Now(), true)
	forceRefresh := false

	for {
		// Compute nearest scheduled time and cap sleep at 60s for config refresh.
		wait := 60 * time.Second
		nearest := time.Time{}
		consider := func(t time.Time) {
			if t.IsZero() {
				return
			}
			if nearest.IsZero() || t.Before(nearest) {
				nearest = t
			}
		}
		for _, e := range apexNextCheckMap {
			consider(e.scheduledTime)
		}
		for _, e := range subNextCheckMap {
			consider(e.scheduledTime)
		}
		if !nearest.IsZero() {
			d := time.Until(nearest)
			if d < 0 {
				d = 0
			}
			if d < wait {
				wait = d
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.wakeScheduler:
			timer.Stop()
			forceRefresh = true
		case <-timer.C:
		}
		process(time.Now(), forceRefresh)
		forceRefresh = false
	}
}
