package notifier

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type templateIssue struct {
	Label  string
	Lead   string
	Detail string
}

type templateTarget struct {
	Host     string
	Subtitle string
	Severity string
	Issues   []templateIssue
}

var summaryTargetRe = regexp.MustCompile("^\\[\\d+\\]\\s*目标[:：]\\s*(.+)$")

// renderNotificationHTML converts an Argus notification title/message pair into
// the modern HTML notification template. Unknown formats fall back to a generic
// notification card so no content is ever lost.
func renderNotificationHTML(title, message string) string {
	title = strings.TrimSpace(title)
	panelURL, body := splitPanelURL(message)

	if isTestNotification(title, body) {
		return renderTestHTML(title, panelURL, body)
	}
	if isSummaryNotification(body) {
		return renderSummaryHTML(title, panelURL, body)
	}
	if host, issues, ok := parseSingleAlert(body); ok {
		return renderSingleHTML(title, panelURL, host, issues)
	}
	return renderGenericHTML(title, panelURL, body)
}

func splitPanelURL(message string) (string, string) {
	trimmed := strings.TrimSpace(message)
	lines := strings.Split(trimmed, "\n")
	if len(lines) > 0 {
		first := strings.TrimSpace(lines[0])
		if value, ok := afterLabel(first, "监控面板:", "监控面板："); ok && value != "" {
			rest := strings.TrimSpace(strings.Join(lines[1:], "\n"))
			return value, rest
		}
	}
	return "", trimmed
}

func isTestNotification(title, body string) bool {
	return strings.Contains(title, "测试通知") ||
		strings.Contains(body, "这是一条来自 Argus 的测试通知") ||
		strings.Contains(body, "这是一条来自Argus的测试通知")
}

func isSummaryNotification(body string) bool {
	if strings.Contains(body, "异常目标总计") {
		return true
	}
	for _, line := range strings.Split(body, "\n") {
		if summaryTargetRe.MatchString(strings.TrimSpace(line)) {
			return true
		}
	}
	return false
}

func afterLabel(line string, labels ...string) (string, bool) {
	for _, label := range labels {
		if strings.HasPrefix(line, label) {
			return strings.TrimSpace(line[len(label):]), true
		}
	}
	return "", false
}

func splitColon(s string) (left, right string, ok bool) {
	if i := strings.Index(s, "："); i >= 0 {
		return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+len("："):]), true
	}
	if i := strings.Index(s, ":"); i >= 0 {
		return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
	}
	return strings.TrimSpace(s), "", false
}

func categoryLabel(prefix string) string {
	switch {
	case strings.Contains(prefix, "SSL"):
		return "SSL 证书"
	case strings.Contains(prefix, "域名"):
		return "域名注册"
	default:
		return prefix
	}
}

func parseIssueLine(raw string) templateIssue {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "- ")
	s = strings.TrimSpace(s)
	if s == "" {
		return templateIssue{}
	}

	if strings.HasPrefix(s, "SSL 证书指纹变更") {
		return templateIssue{Label: "证书变更", Detail: s}
	}

	lb := strings.Index(s, "[")
	rb := strings.Index(s, "]")
	if lb > 0 && rb > lb {
		prefix := strings.TrimSpace(s[:lb])
		bracket := strings.TrimSpace(s[lb+1 : rb])
		after := strings.TrimSpace(s[rb+1:])
		label := categoryLabel(prefix)
		if strings.Contains(prefix, "节点") {
			lead, rest, ok := splitColon(after)
			if !ok {
				return templateIssue{Label: label, Lead: bracket, Detail: after}
			}
			return templateIssue{Label: label, Lead: lead, Detail: "（" + bracket + "）：" + rest}
		}
		after = strings.TrimSpace(strings.TrimLeft(after, ":："))
		if after == "" {
			return templateIssue{Label: label, Lead: bracket}
		}
		return templateIssue{Label: label, Lead: bracket, Detail: "：" + after}
	}

	left, right, ok := splitColon(s)
	if ok {
		label := categoryLabel(left)
		if label == "异常" || label == left {
			return templateIssue{Label: label, Detail: s}
		}
		return templateIssue{Label: label, Lead: left, Detail: "：" + right}
	}
	return templateIssue{Label: "异常", Detail: s}
}

func inferSeverity(issues []templateIssue) string {
	for _, issue := range issues {
		text := issue.Label + " " + issue.Lead + " " + issue.Detail
		for _, kw := range []string{"严重过期", "证书已失效", "红色紧急", "已超过注册期", "域名已过期", "已过期"} {
			if strings.Contains(text, kw) {
				return "critical"
			}
		}
	}
	return "warning"
}

func targetSubtitle(issues []templateIssue) string {
	hasSSL, hasDomain := false, false
	for _, issue := range issues {
		text := issue.Label + " " + issue.Lead + " " + issue.Detail
		if strings.Contains(text, "SSL") || strings.Contains(text, "证书") {
			hasSSL = true
		}
		if strings.Contains(text, "域名") || strings.Contains(text, "RDAP") {
			hasDomain = true
		}
	}
	switch {
	case hasSSL && hasDomain:
		return "SSL 证书与域名监控"
	case hasDomain:
		return "域名注册监控"
	case hasSSL:
		return "SSL 证书监控"
	default:
		return "监控告警"
	}
}

func parseSummaryBody(body string) (summaryTime, sentTime, tzName, tzOffset string, total int, targets []templateTarget) {
	var current *templateTarget
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if value, ok := afterLabel(line, "汇总时间:", "汇总时间："); ok {
			if idx := strings.LastIndex(value, "("); idx > 0 && strings.HasSuffix(value, ")") {
				summaryTime = strings.TrimSpace(value[:idx])
				tzPart := value[idx+1 : len(value)-1]
				if parts := strings.SplitN(tzPart, ",", 2); len(parts) == 2 {
					tzName = strings.TrimSpace(parts[0])
					tzOffset = strings.TrimSpace(parts[1])
				} else {
					tzName = strings.TrimSpace(tzPart)
				}
			} else {
				summaryTime = value
			}
			continue
		}
		if value, ok := afterLabel(line, "发送时间:", "发送时间："); ok {
			sentTime = value
			continue
		}
		if value, ok := afterLabel(line, "异常目标总计:", "异常目标总计："); ok {
			v := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "项"))
			if n, err := strconv.Atoi(v); err == nil {
				total = n
			}
			continue
		}
		if m := summaryTargetRe.FindStringSubmatch(line); m != nil {
			if current != nil {
				targets = append(targets, *current)
			}
			current = &templateTarget{Host: strings.TrimSpace(m[1])}
			continue
		}
		if current != nil {
			issue := parseIssueLine(raw)
			if issue.Label != "" || issue.Detail != "" || issue.Lead != "" {
				current.Issues = append(current.Issues, issue)
			}
		}
	}
	if current != nil {
		targets = append(targets, *current)
	}
	for i := range targets {
		targets[i].Severity = inferSeverity(targets[i].Issues)
		targets[i].Subtitle = targetSubtitle(targets[i].Issues)
	}
	if total == 0 {
		total = len(targets)
	}
	return
}

func parseSingleAlert(body string) (string, []templateIssue, bool) {
	host := ""
	started := false
	var issues []templateIssue
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !started {
			value, ok := afterLabel(line, "目标:", "目标：")
			if !ok {
				return "", nil, false
			}
			host = value
			started = true
			continue
		}
		issue := parseIssueLine(raw)
		if issue.Label != "" || issue.Detail != "" || issue.Lead != "" {
			issues = append(issues, issue)
		}
	}
	if host == "" {
		return "", nil, false
	}
	return host, issues, true
}

func parseTestBody(body string) (sentTime string, notes []string) {
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.Contains(line, "这是一条来自 Argus 的测试通知") || strings.Contains(line, "这是一条来自Argus的测试通知") {
			continue
		}
		if value, ok := afterLabel(line, "发送时间:", "发送时间："); ok {
			sentTime = value
			continue
		}
		notes = append(notes, line)
	}
	return
}

func cleanDisplayTitle(title string) string {
	t := strings.TrimSpace(title)
	for _, prefix := range []string{"[Argus 告警] ", "[Argus 告警汇总] ", "[Argus 测试通知] ", "[Argus 测试通知]", "[Argus 告警]", "[Argus 告警汇总]"} {
		if strings.HasPrefix(t, prefix) {
			t = strings.TrimSpace(strings.TrimPrefix(t, prefix))
			break
		}
	}
	if t == "" {
		return "Argus 通知"
	}
	return t
}

func escapeHTML(s string) string {
	return html.EscapeString(s)
}

func safePanelURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return trimmed
}

func severityLabel(sev string) string {
	switch sev {
	case "critical":
		return "严重"
	case "warning":
		return "警告"
	case "info":
		return "提示"
	default:
		return "警告"
	}
}

func issueHTML(issue templateIssue) string {
	var b strings.Builder
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="issue"><tr><td class="issue-dot-cell" width="15" align="left" valign="top"><span class="issue-dot"></span></td><td class="issue-detail" align="left" valign="top">`)
	if issue.Label != "" {
		b.WriteString(`<span class="issue-label">`)
		b.WriteString(escapeHTML(issue.Label))
		b.WriteString(`</span>`)
	}
	if issue.Lead != "" {
		b.WriteString(`<strong>`)
		b.WriteString(escapeHTML(issue.Lead))
		b.WriteString(`</strong>`)
	}
	if issue.Detail != "" {
		b.WriteString(escapeHTML(issue.Detail))
	}
	b.WriteString(`</td></tr></table>`)
	return b.String()
}

func alertCardHTML(target templateTarget) string {
	sev := target.Severity
	if sev != "critical" && sev != "warning" && sev != "info" {
		sev = "warning"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<div class="alert-card %s">`, sev)
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="alert-head"><tr><td class="alert-host-wrap" align="left" valign="top">`)
	fmt.Fprintf(&b, `<p class="alert-host">%s</p>`, escapeHTML(target.Host))
	if target.Subtitle != "" {
		fmt.Fprintf(&b, `<p class="alert-sub">%s</p>`, escapeHTML(target.Subtitle))
	}
	b.WriteString(`</td>`)
	fmt.Fprintf(&b, `<td class="alert-badge-cell" align="right" valign="top" nowrap><span class="badge %s"><span class="badge-dot" aria-hidden="true"></span>%s</span></td></tr></table>`, sev, severityLabel(sev))
	b.WriteString(`<div class="issue-list">`)
	if len(target.Issues) == 0 {
		b.WriteString(issueHTML(templateIssue{Detail: "检测到异常状态"}))
	}
	for _, issue := range target.Issues {
		b.WriteString(issueHTML(issue))
	}
	b.WriteString(`</div></div>`)
	return b.String()
}

func ctaHTML(panelURL, hint string) string {
	u := safePanelURL(panelURL)
	if u == "" {
		return ""
	}
	return `<hr class="divider" /><div class="cta-wrap"><a class="cta" href="` + escapeHTML(u) + `" target="_blank" rel="noopener">打开监控面板</a><p class="cta-hint">` + escapeHTML(hint) + `</p></div>`
}

func renderPage(title, bodyHTML string) string {
	var b strings.Builder
	b.WriteString(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>`)
	b.WriteString(escapeHTML(title))
	b.WriteString(`</title>
<style>`)
	b.WriteString(notificationCSS)
	b.WriteString(`</style>
</head>
<body>
<div class="wrap">
<article class="email">
`)
	b.WriteString(bodyHTML)
	b.WriteString(`
<footer class="email-footer">
<p class="footer-brand">ARGUS</p>
<p class="footer-text">本邮件由 Argus 自动发送，请勿直接回复。<br />如需调整通知策略，请前往监控面板的系统设置。</p>
</footer>
</article>
</div>
</body>
</html>`)
	return b.String()
}

func headerHTML(statusClass, statusText, eyebrow, title, desc, statsHTML string) string {
	var b strings.Builder
	b.WriteString(`<header class="email-header"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="brand-row"><tr><td class="brand-cell" align="left" valign="middle"><table role="presentation" cellpadding="0" cellspacing="0" border="0" class="brand"><tr><td class="brand-mark-cell" width="38" height="38" align="center" valign="middle"><span class="brand-mark" aria-hidden="true">◎</span></td><td class="brand-spacer" width="11">&nbsp;</td><td class="brand-text" align="left" valign="middle"><p class="brand-name">ARGUS</p><p class="brand-sub">SSL 证书与域名监控</p></td></tr></table></td>`)
	fmt.Fprintf(&b, `<td class="status-cell" align="right" valign="middle" nowrap><span class="status-pill %s"><span class="status-dot" aria-hidden="true"></span>%s</span></td>`, statusClass, escapeHTML(statusText))
	b.WriteString(`</tr></table>`)
	fmt.Fprintf(&b, `<p class="header-eyebrow">%s</p>`, escapeHTML(eyebrow))
	fmt.Fprintf(&b, `<h2 class="header-title">%s</h2>`, escapeHTML(title))
	fmt.Fprintf(&b, `<p class="header-desc">%s</p>`, escapeHTML(desc))
	b.WriteString(statsHTML)
	b.WriteString(`</header>`)
	return b.String()
}

func metaRowHTML(leftHTML, rightHTML string) string {
	if leftHTML == "" && rightHTML == "" {
		return ""
	}
	if leftHTML == "" {
		leftHTML = `&nbsp;`
	}
	if rightHTML == "" {
		rightHTML = `&nbsp;`
	}
	return `<div class="meta-wrap"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="meta-row"><tr><td class="meta-cell" align="left" valign="top">` + leftHTML + `</td><td class="meta-cell meta-cell-right" align="right" valign="top">` + rightHTML + `</td></tr></table></div>`
}

func statsHTML(total, critical, warning int) string {
	return fmt.Sprintf(`<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" border="0" class="stats"><tr><td class="stat-cell" width="33.333%%" align="left" valign="top" style="padding:0 5px 0 0"><div class="stat"><span class="stat-label">异常目标</span><span class="stat-value">%d</span></div></td><td class="stat-cell" width="33.333%%" align="left" valign="top" style="padding:0 5px"><div class="stat"><span class="stat-label">严重</span><span class="stat-value critical">%d</span></div></td><td class="stat-cell" width="33.333%%" align="left" valign="top" style="padding:0 0 0 5px"><div class="stat"><span class="stat-label">警告</span><span class="stat-value warning">%d</span></div></td></tr></table>`, total, critical, warning)
}

func renderSummaryHTML(title, panelURL, body string) string {
	summaryTime, sentTime, tzName, tzOffset, total, targets := parseSummaryBody(body)
	critical := 0
	for _, t := range targets {
		if t.Severity == "critical" {
			critical++
		}
	}
	warning := total - critical
	if warning < 0 {
		warning = 0
	}
	statusClass := "warning"
	if critical > 0 {
		statusClass = ""
	}
	eyebrow := "Alert Summary · 每日汇总"
	if sentTime != "" {
		eyebrow = "Alert Summary · " + sentTime
	}
	head := headerHTML(statusClass, "需要关注", eyebrow,
		fmt.Sprintf("检测到 %d 项域名 / 证书异常", total),
		"以下监控目标需要关注，请及时检查证书与域名状态。", statsHTML(total, critical, warning))

	var b strings.Builder
	b.WriteString(head)
	b.WriteString(`<div class="email-body">`)
	leftMeta := fmt.Sprintf(`<p class="meta-text"><strong>汇总时间</strong> %s</p>`, escapeHTML(summaryTime))
	rightMeta := ""
	tzText := strings.TrimSpace(strings.Trim(tzName+" · "+tzOffset, " ·"))
	if tzText != "" {
		rightMeta = fmt.Sprintf(`<p class="meta-text">%s</p>`, escapeHTML(tzText))
	}
	b.WriteString(metaRowHTML(leftMeta, rightMeta))
	b.WriteString(`<p class="section-label">异常目标明细</p>`)
	for _, target := range targets {
		b.WriteString(alertCardHTML(target))
	}
	b.WriteString(ctaHTML(panelURL, "查看所有监控目标与巡检详情"))
	b.WriteString(`</div>`)
	displayTitle := strings.TrimSpace(title)
	if displayTitle == "" {
		displayTitle = "Argus 告警汇总"
	}
	return renderPage(displayTitle, b.String())
}

func renderSingleHTML(title, panelURL, host string, issues []templateIssue) string {
	sev := inferSeverity(issues)
	statusClass := "warning"
	statusText := "需要关注"
	if sev == "critical" {
		statusClass = ""
	}
	target := templateTarget{
		Host:     host,
		Subtitle: targetSubtitle(issues),
		Severity: sev,
		Issues:   issues,
	}
	displayTitle := cleanDisplayTitle(title)
	if strings.Contains(displayTitle, host) == false && host != "" {
		displayTitle = fmt.Sprintf("监控目标 %s 状态异常", host)
	}
	head := headerHTML(statusClass, statusText, "Alert · 实时告警", displayTitle,
		"检测到该目标存在需要处理的证书或域名异常，详情如下。", "")

	var b strings.Builder
	b.WriteString(head)
	b.WriteString(`<div class="email-body">`)
	leftMeta := fmt.Sprintf(`<p class="meta-text"><strong>目标</strong> %s</p>`, escapeHTML(host))
	rightMeta := ""
	if target.Subtitle != "" {
		rightMeta = fmt.Sprintf(`<p class="meta-text">%s</p>`, escapeHTML(target.Subtitle))
	}
	b.WriteString(metaRowHTML(leftMeta, rightMeta))
	b.WriteString(`<p class="section-label">异常详情</p>`)
	target.Subtitle = "实时巡检发现异常"
	b.WriteString(alertCardHTML(target))
	b.WriteString(ctaHTML(panelURL, "查看该目标的完整巡检记录"))
	b.WriteString(`</div>`)
	return renderPage(strings.TrimSpace(title), b.String())
}

func renderTestHTML(title, panelURL, body string) string {
	sentTime, notes := parseTestBody(body)
	displayTitle := cleanDisplayTitle(title)
	if displayTitle == "Argus 通知" {
		displayTitle = "监控告警链路测试"
	}
	head := headerHTML("info", "测试通知", "Test · 通知测试", displayTitle,
		"这是一条来自 Argus 的测试通知，用于验证当前通知渠道是否可用。", "")

	var b strings.Builder
	b.WriteString(head)
	b.WriteString(`<div class="email-body">`)
	leftMeta := ""
	if sentTime != "" {
		leftMeta = fmt.Sprintf(`<p class="meta-text"><strong>发送时间</strong> %s</p>`, escapeHTML(sentTime))
	}
	rightMeta := `<p class="meta-text">Argus 通知测试</p>`
	if leftMeta == "" {
		leftMeta = rightMeta
		rightMeta = ""
	}
	b.WriteString(metaRowHTML(leftMeta, rightMeta))
	b.WriteString(`<div class="test-note">`)
	if len(notes) == 0 {
		b.WriteString(`收到此消息说明当前通知渠道配置有效。`)
	}
	for i, note := range notes {
		if i > 0 {
			b.WriteString(`<br />`)
		}
		b.WriteString(escapeHTML(note))
	}
	b.WriteString(`</div>`)
	b.WriteString(ctaHTML(panelURL, "前往监控面板查看通知设置"))
	b.WriteString(`</div>`)
	return renderPage(strings.TrimSpace(title), b.String())
}

func renderGenericHTML(title, panelURL, body string) string {
	displayTitle := cleanDisplayTitle(title)
	head := headerHTML("info", "系统通知", "Notification · 系统通知", displayTitle,
		"您有一条来自 Argus 的系统通知。", "")
	var b strings.Builder
	b.WriteString(head)
	b.WriteString(`<div class="email-body"><p class="section-label">通知内容</p><div class="plain-card">`)
	lines := strings.Split(strings.TrimSpace(body), "\n")
	for i, line := range lines {
		if i > 0 {
			b.WriteString(`<br />`)
		}
		b.WriteString(escapeHTML(strings.TrimRight(line, "\r")))
	}
	b.WriteString(`</div>`)
	b.WriteString(ctaHTML(panelURL, "打开监控面板查看详情"))
	b.WriteString(`</div>`)
	return renderPage(strings.TrimSpace(title), b.String())
}

const notificationCSS = `
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 24px 12px 36px; background-color: #eef2f7; color: #0f172a; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif; line-height: 1.5; }
.wrap { max-width: 680px; margin: 0 auto; }
.email { width: 100%; overflow: hidden; border: 1px solid #dce4ee; border-radius: 18px; background: #ffffff; box-shadow: 0 18px 48px rgba(15, 23, 42, 0.12), 0 2px 8px rgba(15, 23, 42, 0.05); }
.email-header { padding: 26px 30px 24px; background-color: #0b0f19; background-image: radial-gradient(circle at 90% 0%, rgba(99, 102, 241, 0.42), transparent 34%), radial-gradient(circle at 8% 100%, rgba(56, 189, 248, 0.18), transparent 36%), linear-gradient(135deg, #0b0f19 0%, #111827 64%, #131c33 100%); color: #ffffff; }
.brand-row { width: 100%; border-collapse: collapse; }
.brand-row td { padding: 0; }
.brand { border-collapse: separate; border-spacing: 0; }
.brand-mark-cell { padding: 0; vertical-align: middle; }
.brand-mark { display: inline-block; width: 38px; height: 38px; border-radius: 11px; background-color: #6366f1; background-image: linear-gradient(135deg, #38bdf8 0%, #6366f1 52%, #a855f7 100%); color: #ffffff; font-size: 22px; font-weight: 700; line-height: 38px; text-align: center; vertical-align: middle; }
.brand-spacer { padding: 0; font-size: 1px; line-height: 1px; }
.brand-text { padding: 0; vertical-align: middle; }
.brand-name { margin: 0; color: #ffffff; font-size: 14px; font-weight: 800; letter-spacing: 0.16em; }
.brand-sub { margin: 1px 0 0; color: #94a3b8; font-size: 11px; }
.status-cell { padding: 0 0 0 12px; vertical-align: middle; }
.status-pill { display: inline-block; padding: 6px 10px; border: 1px solid rgba(248, 113, 113, 0.28); border-radius: 999px; background: rgba(127, 29, 29, 0.28); color: #fecaca; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; line-height: 1.4; white-space: nowrap; }
.status-dot { display: inline-block; width: 6px; height: 6px; margin-right: 6px; border-radius: 999px; background: #f87171; vertical-align: middle; }
.status-pill.warning { border-color: rgba(251, 146, 60, 0.3); background: rgba(124, 45, 18, 0.26); color: #fed7aa; }
.status-pill.warning .status-dot { background: #fb923c; }
.status-pill.info { border-color: rgba(125, 211, 252, 0.28); background: rgba(12, 74, 110, 0.28); color: #bae6fd; }
.status-pill.info .status-dot { background: #38bdf8; }
.header-eyebrow { margin: 24px 0 7px; color: #7dd3fc; font-size: 11px; font-weight: 700; letter-spacing: 0.16em; text-transform: uppercase; }
.header-title { margin: 0; max-width: 520px; color: #ffffff; font-size: 25px; line-height: 1.28; font-weight: 700; letter-spacing: -0.02em; }
.header-desc { margin: 9px 0 0; max-width: 520px; color: #cbd5e1; font-size: 13px; line-height: 1.65; }
.stats { width: 100%; margin-top: 22px; border-collapse: collapse; }
.stat-cell { padding: 0; vertical-align: top; }
.stat { padding: 11px 13px; border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 11px; background: rgba(255, 255, 255, 0.055); }
.stat-label { display: block; color: #94a3b8; font-size: 10px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; }
.stat-value { display: block; margin-top: 3px; color: #ffffff; font-size: 20px; font-weight: 700; line-height: 1.2; }
.stat-value.critical { color: #fca5a5; }
.stat-value.warning { color: #fdba74; }
.email-body { padding: 25px 30px 30px; background: #ffffff; }
.meta-wrap { margin: 0 0 17px; }
.meta-row { width: 100%; border-collapse: collapse; }
.meta-cell { padding: 0; vertical-align: top; }
.meta-text { margin: 0; color: #64748b; font-size: 12px; line-height: 1.55; }
.meta-text strong { color: #334155; font-weight: 600; }
.section-label { margin: 0 0 10px; color: #334155; font-size: 12px; font-weight: 700; letter-spacing: 0.04em; }
.alert-card { margin: 0 0 12px; padding: 16px 17px 15px; border: 1px solid #e2e8f0; border-left: 4px solid #94a3b8; border-radius: 12px; background: #ffffff; }
.alert-card:last-child { margin-bottom: 0; }
.alert-card.critical { border-color: #fecaca; border-left-color: #dc2626; background: linear-gradient(90deg, #fffafa 0%, #ffffff 65%); }
.alert-card.warning { border-color: #fed7aa; border-left-color: #ea580c; background: linear-gradient(90deg, #fffbf7 0%, #ffffff 65%); }
.alert-card.info { border-color: #bae6fd; border-left-color: #0284c7; background: linear-gradient(90deg, #f0f9ff 0%, #ffffff 65%); }
.alert-head { width: 100%; margin-bottom: 11px; border-collapse: collapse; }
.alert-head td { padding: 0; }
.alert-head td.alert-badge-cell { padding-left: 12px; }
.alert-host { margin: 0; color: #0f172a; font-size: 15px; font-weight: 700; line-height: 1.35; overflow-wrap: anywhere; }
.alert-sub { margin: 3px 0 0; color: #94a3b8; font-size: 11px; }
.badge { display: inline-block; padding: 4px 9px; border: 1px solid transparent; border-radius: 999px; font-size: 11px; font-weight: 700; line-height: 1.4; white-space: nowrap; }
.badge-dot { display: inline-block; width: 5px; height: 5px; margin-right: 5px; border-radius: 999px; background: currentColor; vertical-align: middle; }
.badge.critical { border-color: #fecaca; background: #fef2f2; color: #b91c1c; }
.badge.warning { border-color: #fed7aa; background: #fff7ed; color: #c2410c; }
.badge.info { border-color: #bae6fd; background: #f0f9ff; color: #0369a1; }
.issue-list { width: 100%; }
.issue { width: 100%; margin: 0 0 8px; border-collapse: collapse; color: #334155; font-size: 13px; line-height: 1.6; }
.issue:last-child { margin-bottom: 0; }
.issue-dot-cell { width: 15px; padding: 6px 0 0 0; vertical-align: top; }
.issue-dot { display: inline-block; width: 6px; height: 6px; border-radius: 999px; background: #94a3b8; }
.alert-card.critical .issue-dot { background: #ef4444; }
.alert-card.warning .issue-dot { background: #f97316; }
.alert-card.info .issue-dot { background: #0284c7; }
.issue-label { display: inline-block; margin-right: 5px; padding: 1px 6px; border-radius: 5px; background: #f1f5f9; color: #475569; font-size: 11px; font-weight: 700; line-height: 1.55; vertical-align: baseline; white-space: nowrap; }
.issue-detail { padding: 0; min-width: 0; overflow-wrap: anywhere; }
.issue-detail strong { color: #0f172a; font-weight: 700; }
.divider { height: 1px; margin: 23px 0 20px; background: #e2e8f0; border: 0; }
.cta-wrap { text-align: center; padding: 2px 0 22px; }
.cta { display: inline-block; padding: 12px 23px; border-radius: 10px; background-color: #2563eb; background-image: linear-gradient(135deg, #2563eb 0%, #4f46e5 100%); color: #ffffff !important; font-size: 13px; font-weight: 700; line-height: 1.4; text-decoration: none; }
.cta-hint { margin: 9px 0 0; color: #94a3b8; font-size: 11px; }
.email-footer { padding: 17px 30px 20px; border-top: 1px solid #e8eef5; background: #f8fafc; text-align: center; }
.footer-brand { margin: 0; color: #475569; font-size: 12px; font-weight: 700; letter-spacing: 0.08em; }
.footer-text { margin: 5px 0 0; color: #94a3b8; font-size: 11px; line-height: 1.65; }
.test-note { margin: 0 0 16px; padding: 12px 14px; border: 1px solid #bfdbfe; border-radius: 10px; background: #eff6ff; color: #1e40af; font-size: 12px; line-height: 1.6; }
.plain-card { padding: 14px 16px; border: 1px solid #e2e8f0; border-radius: 12px; background: #f8fafc; color: #334155; font-size: 13px; line-height: 1.7; overflow-wrap: anywhere; }
@media (max-width: 520px) {
  body { padding: 18px 10px 34px; }
  .email { border-radius: 14px; }
  .email-header { padding: 21px 20px 20px; }
  .email-body { padding: 21px 20px 24px; }
  .email-footer { padding: 16px 20px 18px; }
  .header-title { font-size: 21px; }
  .brand-sub { display: none; }
  .stat { padding: 10px 9px; }
  .stat-label { font-size: 9px; letter-spacing: 0.03em; }
  .stat-value { font-size: 17px; }
  .alert-head td.alert-badge-cell { padding-left: 8px; }
  .status-cell { padding-left: 8px; }
}
`
