package dns_provider

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// retryTransport retries idempotent-safe requests on transient network errors and 429/5xx responses.
type retryTransport struct {
	base http.RoundTripper
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	const maxAttempts = 4
	var lastResp *http.Response
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			if err := sleepContext(req.Context(), retryDelay(lastResp, attempt)); err != nil {
				return nil, err
			}
		}
		r := req.Clone(req.Context())
		if attempt > 0 && req.Body != nil {
			if req.GetBody == nil {
				break
			}
			body, err := req.GetBody()
			if err != nil {
				break
			}
			r.Body = body
		}
		resp, err := base.RoundTrip(r)
		if err != nil {
			lastErr = err
			if req.Context().Err() != nil {
				return nil, err
			}
			lastResp = nil
			continue
		}
		if !shouldRetryStatus(resp.StatusCode) || attempt == maxAttempts-1 {
			return resp, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		lastResp = resp
		lastErr = nil
	}
	if lastResp != nil {
		return lastResp, nil
	}
	return nil, lastErr
}

func shouldRetryStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func retryDelay(resp *http.Response, attempt int) time.Duration {
	if resp != nil {
		if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
			if sec, err := strconv.Atoi(ra); err == nil && sec >= 0 {
				d := time.Duration(sec) * time.Second
				if d > 10*time.Second {
					d = 10 * time.Second
				}
				return d
			}
			if t, err := http.ParseTime(ra); err == nil {
				d := time.Until(t)
				if d > 0 && d <= 10*time.Second {
					return d
				}
			}
		}
	}
	d := time.Duration(250*(1<<attempt)) * time.Millisecond
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	return d
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// NewHTTPClient returns the shared retrying HTTP client used by DNS providers.
func NewHTTPClient() *http.Client {
	return &http.Client{Timeout: DefaultTimeout, Transport: &retryTransport{base: http.DefaultTransport}}
}
