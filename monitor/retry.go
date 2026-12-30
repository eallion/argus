package monitor

import (
	"errors"
	"net"
	"strings"
	"time"
)

const maxTransientRetries = 2

// isTransientCheckError classifies network/DNS/TLS transport failures that are
// worth rechecking. Deterministic certificate problems (SNI mismatch, expired,
// revoked, untrusted chain) must not be retried and are reported directly.
func isTransientCheckError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && (dnsErr.IsTimeout || dnsErr.IsTemporary) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary()) {
		return true
	}

	msg := strings.ToLower(err.Error())
	deterministic := []string{
		"证书域名不匹配",
		"sni 不符",
		"证书已被吊销",
		"证书已过期",
		"x509:",
		"certificate has expired",
		"certificate is not yet valid",
		"no peer certificates presented",
	}
	for _, token := range deterministic {
		if strings.Contains(msg, token) {
			return false
		}
	}

	transient := []string{
		"i/o timeout",
		"timeout",
		"deadline exceeded",
		"no such host",
		"temporary failure",
		"server misbehaving",
		"connection reset",
		"connection refused",
		"connection aborted",
		"broken pipe",
		"unexpected eof",
		"eof",
		"tls: internal error",
		"tls handshake failure",
		"network is unreachable",
		"no route to host",
		"use of closed network connection",
	}
	for _, token := range transient {
		if strings.Contains(msg, token) {
			return true
		}
	}
	return false
}

// transientRetryDelay returns a short randomized backoff (attempt starts at 1).
func transientRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	base := 300 * time.Millisecond
	for i := 1; i < attempt && base < 5*time.Second; i++ {
		base *= 2
	}
	jitter := time.Duration(time.Now().UnixNano() % int64(base))
	return base + jitter
}
