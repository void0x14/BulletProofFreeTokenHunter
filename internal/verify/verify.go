package verify

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/enrich"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

type Emitter interface {
	Submit(ctx context.Context, it *model.Item) (bool, error)
}

type Prober struct {
	Store       *store.Store
	Emitter     Emitter
	HTTP        *httpclient.Client
	MaxProbes   int
	VerifyEvery time.Duration
	Workers     int
	Log         *log.Logger
}

func (p *Prober) logf(format string, args ...any) {
	if p.Log != nil {
		p.Log.Printf(format, args...)
	}
}

func (p *Prober) Run(ctx context.Context) (int, error) {
	if p.MaxProbes <= 0 {
		p.MaxProbes = 15
	}
	if p.VerifyEvery <= 0 {
		p.VerifyEvery = 6 * time.Hour
	}
	if p.Workers <= 0 {
		p.Workers = 4
	}
	now := time.Now().UTC()
	all := p.Store.ListGateways()
	var due []*model.Gateway
	for _, g := range all {
		if g.Status == "pending" || g.NextCheckAt.IsZero() || !g.NextCheckAt.After(now) {
			due = append(due, g)
		}
	}
	sort.SliceStable(due, func(i, j int) bool {
		if due[i].NextCheckAt.Equal(due[j].NextCheckAt) {
			return due[i].FirstSeenAt.Before(due[j].FirstSeenAt)
		}
		return due[i].NextCheckAt.Before(due[j].NextCheckAt)
	})
	if len(due) > p.MaxProbes {
		due = due[:p.MaxProbes]
	}
	if len(due) == 0 {
		return 0, nil
	}

	type outcome struct {
		g  *model.Gateway
		ok bool
	}
	jobs := make(chan *model.Gateway)
	results := make(chan outcome, len(due))
	sem := make(chan struct{}, p.Workers)
	var wg sync.WaitGroup
	for i := 0; i < p.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for g := range jobs {
				sem <- struct{}{}
				ok := p.probeAndSave(ctx, g)
				<-sem
				results <- outcome{g: g, ok: ok}
			}
		}()
	}
	for _, g := range due {
		jobs <- g
	}
	close(jobs)
	wg.Wait()
	close(results)

	var firstErr error
	checked := 0
	for out := range results {
		checked++
		if !out.ok {
			continue
		}
		g := out.g
		if err := p.emitGateway(ctx, g); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	p.logf("verify checked=%d due=%d", checked, len(due))
	return checked, firstErr
}

func (p *Prober) probeAndSave(ctx context.Context, g *model.Gateway) bool {
	res := p.probeGateway(ctx, g)
	now := time.Now().UTC()
	g.Status = res.Status
	g.HTTPStatus = res.HTTPStatus
	g.NoAuth = res.NoAuth
	g.KeyValid = res.KeyValid
	g.KeyStatus = res.KeyStatus
	if g.KeyStatus == "" {
		g.KeyStatus = "none"
	}
	g.Models = res.Models
	g.FreeModels = res.FreeModels
	g.ModelsCount = res.ModelsCount
	g.FreeCount = res.FreeCount
	g.LatencyMS = res.LatencyMS
	g.LastError = textutil.TruncateRunes(res.LastError, 300)
	g.CheckedAt = &now
	g.NextCheckAt = now.Add(p.VerifyEvery)
	if res.Status == "blocked" || res.Status == "error" {
		// Don't wait a full cycle for transient failures.
		g.NextCheckAt = now.Add(30 * time.Minute)
	}
	if err := p.Store.SaveGateway(g); err != nil {
		p.logf("save gateway %s: %v", g.ID, err)
		return false
	}
	p.logf("gateway %s status=%s http=%d models=%d free=%d", g.Host, g.Status, g.HTTPStatus, g.ModelsCount, g.FreeCount)
	return true
}

func (p *Prober) emitGateway(ctx context.Context, g *model.Gateway) error {
	if g.Status != "open" && g.Status != "key_valid" {
		return nil
	}
	label := "Open"
	if g.Status == "key_valid" {
		label = "Key-valid"
	}
	summary := fmt.Sprintf("status=%s http_status=%d no_auth=%t key_status=%s models_count=%d free_count=%d latency_ms=%d base_url=%s",
		g.Status, g.HTTPStatus, g.NoAuth, g.KeyStatus, g.ModelsCount, g.FreeCount, g.LatencyMS, g.BaseURL)
	var b strings.Builder
	b.WriteString(summary)
	if g.FreeCount > 0 {
		b.WriteString("\nfree models: ")
		b.WriteString(strings.Join(g.FreeModels, ", "))
	}
	b.WriteString("\nmodels: ")
	b.WriteString(strings.Join(g.Models, ", "))
	it := &model.Item{
		Source:     "gateway",
		ExternalID: g.ID,
		URL:        g.BaseURL,
		Title:      fmt.Sprintf("%s API gateway: %s", label, g.Host),
		Summary:    textutil.TruncateRunes(summary, 500),
		Content:    textutil.TruncateRunes(b.String(), 12000),
		Kind:       "gateway",
		Category:   "ai",
		Provider:   g.Provider,
		Host:       g.Host,
		BaseURL:    g.BaseURL,
		Tags:       []string{"gateway", g.Status},
	}
	if g.NoAuth {
		it.Tags = append(it.Tags, "no-auth")
	}
	if g.KeyValid {
		it.Tags = append(it.Tags, "key-valid")
	}
	if g.FreeCount > 0 {
		it.Tags = append(it.Tags, "free-models")
		it.Obtain = "free"
	}
	_, err := p.Emitter.Submit(ctx, it)
	return err
}

func (p *Prober) probeGateway(ctx context.Context, g *model.Gateway) model.ProbeResult {
	endpoints := probeEndpoints(g.BaseURL)
	res := model.ProbeResult{BaseURL: g.BaseURL, Host: g.Host, Status: "dead", KeyStatus: "none"}
	start := time.Now()
	var lastStatus int
	var lastErr string
	sawAuth := false
	sawBlocked := false
	authEndpoint := ""
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			lastErr = ctx.Err().Error()
			break
		}
		headers := map[string]string{"Accept": "application/json"}
		resp, err := p.HTTP.Get(ctx, ep, headers)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		lastStatus = resp.Status
		if resp.Status == 200 {
			models, perr := enrich.ParseModels(resp.Body)
			if perr == nil {
				res.Status = "open"
				res.NoAuth = true
				res.KeyStatus = "none"
				res.HTTPStatus = 200
				res.Endpoint = ep
				res.ContentType = resp.ContentType
				res.LatencyMS = resp.Latency.Milliseconds()
				fillModels(&res, models)
				return res
			}
			bodyLower := strings.ToLower(string(resp.Body))
			if strings.Contains(strings.ToLower(resp.ContentType), "html") || strings.Contains(bodyLower, "just a moment") || strings.Contains(bodyLower, "cloudflare") {
				sawBlocked = true
				lastErr = "blocked/html instead of model JSON"
			} else {
				lastErr = "not model JSON: " + perr.Error()
			}
			continue
		}
		if resp.Status == 401 || resp.Status == 403 {
			sawAuth = true
			if authEndpoint == "" {
				authEndpoint = ep
			}
			lastErr = fmt.Sprintf("http %d", resp.Status)
			continue
		}
		if resp.Status == 429 || resp.Status == 503 || resp.Status == 502 || resp.Status == 520 || resp.Status == 521 || resp.Status == 522 || resp.Status == 524 {
			sawBlocked = true
		}
		lastErr = fmt.Sprintf("http %d", resp.Status)
	}

	// Auth required: try an extracted key (if any) with Bearer auth.
	if sawAuth && len(g.Keys) > 0 {
		ep := authEndpoint
		if ep == "" && len(endpoints) > 0 {
			ep = endpoints[0]
		}
		if ep != "" {
			for i, key := range g.Keys {
				if i >= 2 {
					break
				}
				headers := map[string]string{"Accept": "application/json", "Authorization": "Bearer " + key}
				resp, err := p.HTTP.Get(ctx, ep, headers)
				if err != nil {
					lastErr = err.Error()
					continue
				}
				if resp.Status == 200 {
					models, perr := enrich.ParseModels(resp.Body)
					if perr == nil {
						res.Status = "key_valid"
						res.NoAuth = false
						res.KeyValid = true
						res.KeyStatus = "valid"
						res.HTTPStatus = 200
						res.Endpoint = ep
						res.ContentType = resp.ContentType
						res.LatencyMS = resp.Latency.Milliseconds()
						fillModels(&res, models)
						return res
					}
				}
				if resp.Status == 401 || resp.Status == 403 {
					res.KeyStatus = "invalid"
				}
			}
		}
	}

	res.LatencyMS = time.Since(start).Milliseconds()
	res.HTTPStatus = lastStatus
	res.LastError = lastErr
	if sawAuth {
		res.Status = "auth_required"
		if res.KeyStatus == "" {
			res.KeyStatus = "none"
		}
		if len(g.Keys) > 0 && res.KeyStatus != "valid" {
			res.KeyStatus = "invalid"
		}
		return res
	}
	if sawBlocked {
		res.Status = "blocked"
		return res
	}
	if lastStatus == 0 {
		res.Status = "error"
		// Try alternates even when all failed? status error is fine.
		if lastErr == "" {
			res.LastError = "all endpoint probes failed"
		}
		return res
	}
	res.Status = "dead"
	return res
}

func fillModels(res *model.ProbeResult, models []enrich.ModelInfo) {
	res.ModelsCount = len(models)
	res.FreeCount = 0
	for _, m := range models {
		if len(res.Models) < 500 {
			res.Models = append(res.Models, m.ID)
		}
		if m.Free {
			res.FreeCount++
			if len(res.FreeModels) < 300 {
				res.FreeModels = append(res.FreeModels, m.ID)
			}
		}
	}
}

func probeEndpoints(base string) []string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return nil
	}
	if strings.HasSuffix(base, "/models") {
		return []string{base}
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return []string{base + "/models"}
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	path := strings.TrimRight(u.Path, "/")
	if path == "" {
		add(base + "/v1/models")
		add(base + "/models")
		add(base + "/api/v1/models")
		return out
	}
	add(base + "/models")
	if !strings.HasSuffix(path, "/v1") && !strings.Contains(path, "/v1/") && !strings.HasSuffix(path, "/v1beta") {
		add(base + "/v1/models")
	}
	return out
}
