package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
)

var certGatewayHints = []string{
	"api", "gateway", "llm", "openai", "claude", "anthropic", "gpt", "chat", "model",
	"proxy", "relay", "inference", "token", "free",
}

func looksLikeGatewayHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || strings.Count(h, ".") < 1 {
		return false
	}
	for _, hint := range certGatewayHints {
		if strings.Contains(h, hint) {
			return true
		}
	}
	return false
}

// CollectCertStream listens to the Certificate Transparency firehose for a few
// seconds and harvests gateway-looking hostnames from fresh leaf certs.
func CollectCertStream(ctx context.Context, client *httpclient.Client, sink Sink, wsURL string, seconds time.Duration, maxCandidates, maxGateways int) (int, error) {
	if maxCandidates <= 0 {
		maxCandidates = 25
	}
	if maxGateways <= 0 {
		maxGateways = 8
	}
	if seconds <= 0 {
		seconds = 8 * time.Second
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
	}
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, _, err := dialer.DialContext(dialCtx, wsURL, nil)
	if err != nil {
		return 0, fmt.Errorf("certstream dial: %w", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(seconds)
	seen := map[string]bool{}
	var candidates []string
	_ = conn.SetReadDeadline(deadline)
	for len(candidates) < maxCandidates && time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		_, msg, err := conn.ReadMessage()
		if err != nil {
			break
		}
		var frame struct {
			Data struct {
				LeafCert struct {
					AllDomains []string `json:"all_domains"`
				} `json:"leaf_cert"`
			} `json:"data"`
		}
		if err := json.Unmarshal(msg, &frame); err != nil {
			continue
		}
		for _, d := range frame.Data.LeafCert.AllDomains {
			d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))
			if d == "" || seen[d] || !looksLikeGatewayHost(d) {
				continue
			}
			seen[d] = true
			candidates = append(candidates, d)
			if len(candidates) >= maxCandidates {
				break
			}
		}
	}

	created := 0
	gateways := 0
	now := time.Now().UTC().Format(time.RFC3339)
	note := fmt.Sprintf("CertStream window: candidates=%d gateways=%d", len(candidates), maxGateways)
	for _, host := range candidates {
		if gateways >= maxGateways {
			break
		}
		// Registration goes through AddGateway which validates the base URL.
		base := "https://" + host + "/v1"
		if err := sink.AddGateway(ctx, base, "certstream", "https://"+host, host); err != nil {
			continue
		}
		gateways++
		it := &model.Item{
			Source:     "certstream",
			ExternalID: host,
			URL:        "https://" + host,
			Title:      "CertStream candidate: " + host,
			Summary:    "Fresh CT log hostname matching gateway keywords (" + now + ")",
			Content:    fmt.Sprintf("host=%s\nbase=%s\nwindow=%s", host, base, now),
			Host:       host,
			BaseURL:    base,
			Kind:       "info",
			Category:   "ai",
			Tags:       []string{"certstream", "scanner"},
		}
		isNew, serr := sink.Submit(ctx, it)
		if serr != nil {
			continue
		}
		if isNew {
			created++
		}
	}
	_ = client
	_ = note
	return created, nil
}
