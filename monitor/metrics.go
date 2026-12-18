package monitor

import (
	"fmt"
	"strings"
	"time"
)

func promEscape(v string) string {
	v = strings.ReplaceAll(v, "\\", "\\\\")
	v = strings.ReplaceAll(v, "\"", "\\\"")
	v = strings.ReplaceAll(v, "\n", "\\n")
	return v
}

// MetricsText renders Prometheus text exposition for monitored targets and runtime counters.
func (s *Service) MetricsText() string {
	var b strings.Builder
	b.WriteString("# HELP argus_ssl_days_left Days left before certificate chain expiry.\n")
	b.WriteString("# TYPE argus_ssl_days_left gauge\n")
	b.WriteString("# HELP argus_ssl_status Numeric certificate status (1 healthy, 2 info, 3 notice, 4 warning, 5 critical, 6 expired, 7 error, 0 pending/skipped).\n")
	b.WriteString("# TYPE argus_ssl_status gauge\n")
	b.WriteString("# HELP argus_last_checked_timestamp_seconds Unix timestamp of the last check.\n")
	b.WriteString("# TYPE argus_last_checked_timestamp_seconds gauge\n")

	statusValue := map[string]int{
		"healthy": 1, "info": 2, "notice": 3, "warning": 4, "critical": 5, "expired": 6, "error": 7,
	}
	if domains, err := s.db.GetAllDomains(); err == nil {
		for _, d := range domains {
			labels := fmt.Sprintf("host=\"%s\",port=\"%s\"", promEscape(d.Host), promEscape(d.Port))
			fmt.Fprintf(&b, "argus_ssl_days_left{%s} %d\n", labels, d.SSLDaysLeft)
			fmt.Fprintf(&b, "argus_ssl_status{%s} %d\n", labels, statusValue[d.SSLStatus])
			if d.LastCheckedAt != nil {
				fmt.Fprintf(&b, "argus_last_checked_timestamp_seconds{%s} %d\n", labels, d.LastCheckedAt.Unix())
			}
		}
	}

	checks := s.metrics.ChecksTotal.Load()
	failed := s.metrics.ChecksFailed.Load()
	b.WriteString("# HELP argus_checks_total Total target checks executed.\n")
	b.WriteString("# TYPE argus_checks_total counter\n")
	fmt.Fprintf(&b, "argus_checks_total %d\n", checks)
	b.WriteString("# HELP argus_checks_failed_total Total target checks that failed before saving.\n")
	b.WriteString("# TYPE argus_checks_failed_total counter\n")
	fmt.Fprintf(&b, "argus_checks_failed_total %d\n", failed)
	b.WriteString("# HELP argus_notification_failures_total Total failed external notification sends.\n")
	b.WriteString("# TYPE argus_notification_failures_total counter\n")
	fmt.Fprintf(&b, "argus_notification_failures_total %d\n", s.metrics.NotificationFailures.Load())
	b.WriteString("# HELP argus_uptime_seconds Process uptime in seconds.\n")
	b.WriteString("# TYPE argus_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "argus_uptime_seconds %.0f\n", time.Since(s.metrics.StartedAt).Seconds())
	return b.String()
}
