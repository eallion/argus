package monitor

import (
	"context"
	"net"
	"strings"
	"time"

	"argus/db"
	"argus/dns_provider"
	"argus/hostinfo"
)

// classifySkippedTarget decides whether a target is record-only / non-web and
// should not run SSL or RDAP probes. Covers private resolution, authentication /
// verification hostnames, SMTP/mail hosts and CNAME links to those services.
func classifySkippedTarget(ctx context.Context, dom *db.Domain) (bool, string) {
	if dom == nil {
		return false, ""
	}
	host := strings.TrimSpace(dom.Host)
	if strings.ContainsAny(host, "_*") || dns_provider.IsNonWebHostname(host) {
		return true, "认证/验证或非 Web 主机名，跳过检测"
	}
	if dom.PlatformSource == "private" || strings.TrimSpace(dom.PlatformName) == "内网" {
		return true, "内网解析目标，跳过检测"
	}

	if cname := lookupHostCNAME(ctx, host); cname != "" && dns_provider.IsNonWebCNAMETarget(cname) {
		return true, "CNAME 指向认证/邮件等非 Web 服务，跳过检测"
	}

	privCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if hostinfo.IsPrivateHost(privCtx, host) {
		return true, "解析为内网地址，跳过检测"
	}
	return false, ""
}

func lookupHostCNAME(ctx context.Context, host string) string {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || net.ParseIP(h) != nil {
		return ""
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cname, err := net.DefaultResolver.LookupCNAME(lctx, h)
	if err != nil {
		return ""
	}
	cname = strings.TrimRight(strings.ToLower(strings.TrimSpace(cname)), ".")
	if cname == "" || cname == h {
		return ""
	}
	return cname
}
