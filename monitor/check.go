package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"argus/checker"
	"argus/db"
)

type nodeAggregate struct {
	DaysLeft    int
	ExpiresAt   *time.Time
	Issuer      string
	Status      string
	Error       string
	Details     string
	Fingerprint string
	CertInfo    string
}

func (s *Service) checkSSL(ctx context.Context, sniHost, connectAddr, port string, timeout time.Duration, maxTier int) checker.SSLResult {
	res := checker.CheckSSLWithSNIContext(ctx, sniHost, connectAddr, port, timeout)
	// Retry transient DNS/network/TLS transport failures a bounded number of times
	// with jittered backoff before recording a failed check or queueing an alert.
	for attempt := 1; attempt <= maxTransientRetries; attempt++ {
		if res.Error == nil || ctx.Err() != nil || !isTransientCheckError(res.Error) {
			break
		}
		timer := time.NewTimer(transientRetryDelay(attempt))
		select {
		case <-ctx.Done():
			timer.Stop()
			return res
		case <-timer.C:
		}
		res = checker.CheckSSLWithSNIContext(ctx, sniHost, connectAddr, port, timeout)
	}
	caaCtx, caaCancel := context.WithTimeout(ctx, 2*time.Second)
	res.CAA = checker.LookupCAA(caaCtx, sniHost)
	caaCancel()
	if s.db.GetSetting("ssl_http_probe", "false") == "true" {
		probeTimeout := timeout
		if probeTimeout > 3*time.Second {
			probeTimeout = 3 * time.Second
		}
		res.HSTS = checker.CheckHSTS(ctx, sniHost, port, probeTimeout)
	}
	return res
}

func (s *Service) checkNodes(ctx context.Context, dom *db.Domain, nodeConfigs []checker.HostNodeConfig, timeout time.Duration, maxTier int) nodeAggregate {
	var nodeResults []checker.NodeResult

	worstDaysLeft := 999999
	var earliestExpiresAt *time.Time
	var allIssuers []string
	var allFingerprints []string
	var firstCertInfo *checker.SSLCertInfo
	var errMsgs []string

	statusWeight := map[string]int{
		"expired":  100,
		"critical": 90,
		"warning":  80,
		"error":    70,
		"notice":   60,
		"info":     50,
		"healthy":  10,
	}
	worstWeight := 0
	worstStatus := "healthy"

	for _, nc := range nodeConfigs {
		nRes := s.checkSSL(ctx, dom.Host, nc.Address, dom.Port, timeout, maxTier)
		nr := checker.NodeResult{
			Type:        nc.Type,
			Node:        nc.Address,
			Alias:       nc.Alias,
			DaysLeft:    nRes.DaysLeft,
			Issuer:      nRes.Issuer,
			Fingerprint: nRes.Fingerprint,
			CertInfo:    nRes.ToCertInfo(),
		}
		if nRes.Fingerprint != "" {
			seenFP := false
			for _, fp := range allFingerprints {
				if fp == nRes.Fingerprint {
					seenFP = true
					break
				}
			}
			if !seenFP {
				allFingerprints = append(allFingerprints, nRes.Fingerprint)
				if firstCertInfo == nil && nr.CertInfo != nil {
					firstCertInfo = nr.CertInfo
				}
			}
		}
		if nRes.Error != nil {
			nr.Status = "error"
			nr.Error = nRes.Error.Error()
			errMsgs = append(errMsgs, fmt.Sprintf("%s: %s", nc.Address, nRes.Error.Error()))
		} else {
			exp := nRes.ExpiresAt
			nr.ExpiresAt = &exp
			nr.Status = statusForDays(nRes.IsExpired, nRes.DaysLeft, maxTier)

			if nRes.DaysLeft < worstDaysLeft {
				worstDaysLeft = nRes.DaysLeft
				earliestExpiresAt = &exp
			}
			if nRes.Issuer != "" {
				found := false
				for _, isr := range allIssuers {
					if isr == nRes.Issuer {
						found = true
						break
					}
				}
				if !found {
					allIssuers = append(allIssuers, nRes.Issuer)
				}
			}
		}

		if w := statusWeight[nr.Status]; w > worstWeight {
			worstWeight = w
			worstStatus = nr.Status
		}
		nodeResults = append(nodeResults, nr)
	}

	agg := nodeAggregate{Status: worstStatus}
	if len(nodeResults) > 0 {
		if detailsBytes, err := json.Marshal(nodeResults); err == nil {
			agg.Details = string(detailsBytes)
		}
		if worstDaysLeft != 999999 {
			agg.DaysLeft = worstDaysLeft
			agg.ExpiresAt = earliestExpiresAt
		}
		if len(allIssuers) == 1 {
			agg.Issuer = allIssuers[0]
		} else if len(allIssuers) > 1 {
			agg.Issuer = fmt.Sprintf("多证书 (%d 个节点)", len(allIssuers))
		}
		if len(allFingerprints) == 1 {
			agg.Fingerprint = allFingerprints[0]
			if firstCertInfo != nil {
				if b, err := json.Marshal(firstCertInfo); err == nil {
					agg.CertInfo = string(b)
				}
			}
		}
		if len(errMsgs) > 0 {
			agg.Error = strings.Join(errMsgs, "; ")
		}
	}
	return agg
}
