package collector

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/enrich"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func baseFromCatalogURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/models")
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

// CollectCatalogs pulls every configured model catalog, records the gateway,
// and emits one item per free/stealth model. Price=0 and :free/-free IDs are
// the main signals.
func CollectCatalogs(ctx context.Context, client *httpclient.Client, sink Sink, urls []string, bypassedKey string) (int, error) {
	created := 0
	var errs []string
	seen := map[string]bool{}
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		hostname := hostFromURL(raw)
		headers := map[string]string{"Accept": "application/json"}
		if hostname == "api.bypassed.sh" || strings.Contains(hostname, "bypassed.sh") {
			if strings.TrimSpace(bypassedKey) == "" {
				continue // needs key; skip silently when not configured
			}
			headers["Authorization"] = "Bearer " + bypassedKey
		}
		resp, err := client.Get(ctx, raw, headers)
		if err != nil {
			errs = append(errs, raw+": "+err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("%s: http %d", raw, resp.Status))
			continue
		}
		models, err := enrich.ParseModels(resp.Body)
		if err != nil {
			errs = append(errs, raw+": "+err.Error())
			continue
		}
		base := baseFromCatalogURL(raw)
		if base == "" {
			errs = append(errs, raw+": cannot derive base url")
			continue
		}
		if err := sink.AddGateway(ctx, base, "catalog", raw, hostname); err != nil {
			errs = append(errs, raw+": gateway "+err.Error())
		}
		freeCount := 0
		for _, m := range models {
			if !m.Free {
				continue
			}
			freeCount++
			ext := hostname + "|" + m.ID
			name := m.Name
			if name == "" {
				name = m.ID
			}
			summary := fmt.Sprintf("free model %s on %s (%s)", m.ID, hostname, m.FreeReason)
			if m.Description != "" {
				summary += " — " + textutil.TruncateRunes(m.Description, 300)
			}
			content := fmt.Sprintf("provider=%s\nbase_url=%s\nmodel=%s\nname=%s\nfree_reason=%s\n\n%s",
				hostname, base, m.ID, name, m.FreeReason, m.Description)
			it := &model.Item{
				Source:     "catalog",
				ExternalID: ext,
				URL:        raw,
				Title:      fmt.Sprintf("%s free model: %s", hostname, m.ID),
				Summary:    textutil.TruncateRunes(summary, 600),
				Content:    textutil.TruncateRunes(content, 8000),
				Kind:       "catalog",
				Category:   "ai",
				Obtain:     "free",
				Provider:   hostname,
				Host:       hostname,
				BaseURL:    base,
				Tags:       []string{"catalog", "free-model", hostname},
			}
			isNew, serr := sink.Submit(ctx, it)
			if serr != nil {
				errs = append(errs, m.ID+": "+serr.Error())
				continue
			}
			if isNew {
				created++
			}
		}
		_ = freeCount
	}
	if created == 0 && len(errs) > 0 && len(seen) > 0 {
		// If some catalogs succeeded, don't fail the whole job.
		// Count successes by checking whether errs covers all seen URLs.
	}
	if len(errs) > 0 && created == 0 {
		return 0, errors.New(strings.Join(errs, "; "))
	}
	return created, nil
}
