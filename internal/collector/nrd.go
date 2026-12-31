package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

func extractNRDDomains(body []byte) []string {
	txt := strings.TrimSpace(string(body))
	if txt == "" {
		return nil
	}
	// Try JSON shapes first: ["a.com"], {"domains":[...]}, [{"domain":"a.com"}].
	var asStrings []string
	if err := json.Unmarshal(body, &asStrings); err == nil {
		return asStrings
	}
	var obj struct {
		Domains []string `json:"domains"`
		Data    []any    `json:"data"`
		Results []any    `json:"results"`
	}
	if err := json.Unmarshal(body, &obj); err == nil {
		if len(obj.Domains) > 0 {
			return obj.Domains
		}
		for _, arr := range [][]any{obj.Data, obj.Results} {
			var out []string
			for _, v := range arr {
				switch x := v.(type) {
				case string:
					out = append(out, x)
				case map[string]any:
					for _, k := range []string{"domain", "domain_name", "name", "fqdn"} {
						if s, ok := x[k].(string); ok && s != "" {
							out = append(out, s)
							break
						}
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	// Fall back to one domain/URL per line, taking the first whitespace token.
	var out []string
	for _, line := range strings.Split(txt, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "{") || strings.HasPrefix(line, "[") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		d := strings.TrimSpace(fields[0])
		d = strings.TrimPrefix(strings.TrimPrefix(d, "http://"), "https://")
		if i := strings.IndexAny(d, "/:,"); i > 0 {
			d = d[:i]
		}
		if strings.Contains(d, ".") {
			out = append(out, d)
		}
	}
	return out
}

// CollectNRD pulls newly-registered-domain feeds (if configured) and registers
// only domains whose names look like LLM/API gateways.
func CollectNRD(ctx context.Context, client *httpclient.Client, sink Sink, feeds []string, maxPerFeed int) (int, error) {
	if maxPerFeed <= 0 {
		maxPerFeed = 20
	}
	created := 0
	var errs []string
	for _, feed := range feeds {
		feed = strings.TrimSpace(feed)
		if feed == "" {
			continue
		}
		resp, err := client.Get(ctx, feed, map[string]string{"Accept": "application/json, text/plain;q=0.9, */*;q=0.5"})
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("%s: http %d", feed, resp.Status))
			continue
		}
		domains := extractNRDDomains(resp.Body)
		seen := map[string]bool{}
		matched := 0
		for _, d := range domains {
			if matched >= maxPerFeed {
				break
			}
			d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))
			if d == "" || seen[d] || !looksLikeGatewayHost(d) {
				continue
			}
			// Require a gateway-ish second-level label, not merely "api." on a
			// random parking domain? Keyword check is the cheap filter; the
			// verifier does the expensive validation.
			seen[d] = true
			matched++
			base := "https://" + d + "/v1"
			if err := sink.AddGateway(ctx, base, "nrd", feed, d); err != nil {
				errs = append(errs, err.Error())
				continue
			}
			it := &model.Item{
				Source:     "nrd",
				ExternalID: d,
				URL:        "https://" + d,
				Title:      "NRD candidate: " + d,
				Summary:    "Newly registered domain matching gateway keywords from " + feed,
				Content:    fmt.Sprintf("domain=%s\nbase=%s\nfeed=%s\nseen=%s", d, base, feed, time.Now().UTC().Format(time.RFC3339)),
				Host:       d,
				BaseURL:    base,
				Kind:       "info",
				Category:   "ai",
				Tags:       []string{"nrd", "scanner", "feed:" + textutil.TruncateRunes(feed, 80)},
			}
			isNew, serr := sink.Submit(ctx, it)
			if serr != nil {
				errs = append(errs, serr.Error())
				continue
			}
			if isNew {
				created++
			}
		}
	}
	if created == 0 && len(errs) > 0 {
		return 0, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return created, nil
}
