package pipeline

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/ai"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/enrich"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/push"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

type Processor struct {
	Store      *store.Store
	MinDaily   int64
	MinTotal   int64
	PushMin    int
	EnablePush bool
	AI         *ai.Client
	Log        *log.Logger
	OnNew      func()
}

func New(st *store.Store, minDaily, minTotal int64, pushMin int, aiClient *ai.Client, logger *log.Logger) *Processor {
	return &Processor{Store: st, MinDaily: minDaily, MinTotal: minTotal, PushMin: pushMin, AI: aiClient, Log: logger}
}

func (p *Processor) logf(format string, args ...any) {
	if p.Log != nil {
		p.Log.Printf(format, args...)
	}
}

// Known reports whether an item with this source+externalID already exists.
func (p *Processor) Known(ctx context.Context, source, externalID string) bool {
	_, ok := p.Store.GetItem(source, store.ItemKey(source, externalID))
	return ok
}

// Submit enriches, scores, persists an item, registers gateway candidates and
// queues a push if eligible. It returns true when the item is newly created.
func (p *Processor) Submit(ctx context.Context, it *model.Item) (bool, error) {
	if it == nil {
		return false, nil
	}
	if strings.TrimSpace(it.Source) == "" {
		it.Source = "unknown"
	}
	if strings.TrimSpace(it.ExternalID) == "" {
		it.ExternalID = it.URL + "\x00" + it.Title
	}
	it.ID = store.ItemKey(it.Source, it.ExternalID)
	now := time.Now().UTC()
	if it.FirstSeenAt.IsZero() {
		it.FirstSeenAt = now
	}
	existing, existed := p.Store.GetItem(it.Source, it.ID)
	if existed {
		it.FirstSeenAt = existing.FirstSeenAt
		it.PushedAt = existing.PushedAt
		if it.QuotaTotal == 0 {
			it.QuotaTotal = existing.QuotaTotal
		}
		if it.QuotaDaily == 0 {
			it.QuotaDaily = existing.QuotaDaily
		}
		if it.QuotaText == "" {
			it.QuotaText = existing.QuotaText
		}
		if it.BaseURL == "" {
			it.BaseURL = existing.BaseURL
		}
		if it.Provider == "" {
			it.Provider = existing.Provider
		}
		if it.Obtain == "" || it.Obtain == "unknown" {
			it.Obtain = existing.Obtain
		}
		it.Codes = textutil.Uniq(append(existing.Codes, it.Codes...))
		it.Keys = textutil.Uniq(append(existing.Keys, it.Keys...))
		it.Tags = textutil.Uniq(append(existing.Tags, it.Tags...))
	}
	if !enrich.Analyze(it, p.MinDaily, p.MinTotal) {
		return false, nil
	}

	if p.AI != nil && it.Score >= 35 && it.Score < 80 && it.QuotaTotal == 0 && it.QuotaDaily == 0 && len(it.Keys) == 0 {
		actx, cancel := context.WithTimeout(ctx, 25*time.Second)
		analysis, err := p.AI.Analyze(actx, it)
		cancel()
		if err != nil {
			p.logf("ai analyze %s: %v", it.ID, err)
		} else if analysis != nil {
			it.Score = (it.Score + analysis.Score) / 2
			if analysis.Verdict != "" {
				it.Verdict = analysis.Verdict
			}
			if analysis.Reason != "" {
				it.Reason = strings.TrimSpace(it.Reason + " ai=" + analysis.Reason)
			}
			it.Tags = textutil.Uniq(append(it.Tags, analysis.Tags...))
		}
	}

	if err := p.Store.SaveItem(it); err != nil {
		return false, err
	}

	// Register all gateway candidates from the item text.
	raw := it.Title + "\n" + it.Summary + "\n" + it.Content
	candidates := enrich.ExtractBaseURLs(raw)
	if it.BaseURL != "" {
		candidates = append([]string{it.BaseURL}, candidates...)
	}
	for _, base := range textutil.Uniq(candidates) {
		if err := p.AddGatewayKeys(ctx, base, it.Source, it.URL, it.Provider, it.Keys); err != nil {
			p.logf("add gateway %s: %v", base, err)
		}
	}

	if existed && it.PushedAt == nil && existing != nil && existing.PushedAt != nil {
		it.PushedAt = existing.PushedAt
	}
	if p.EnablePush && it.PushedAt == nil && enrich.PushEligible(it, p.PushMin) {
		msg := &model.PushMessage{Key: it.ID, ItemID: it.ID, Text: push.FormatItem(it), CreatedAt: now}
		if err := p.Store.EnqueuePush(msg); err != nil {
			p.logf("enqueue push %s: %v", it.ID, err)
		}
	}
	if !existed && p.OnNew != nil {
		p.OnNew()
	}
	return !existed, nil
}

// AddGateway registers a gateway candidate without keys.
func (p *Processor) AddGateway(ctx context.Context, baseURL, source, sourceURL, provider string) error {
	return p.AddGatewayKeys(ctx, baseURL, source, sourceURL, provider, nil)
}

// AddGatewayKeys registers a gateway candidate and attaches candidate keys.
func (p *Processor) AddGatewayKeys(ctx context.Context, baseURL, source, sourceURL, provider string, keys []string) error {
	base, host := enrich.NormalizeBaseURL(baseURL)
	if base == "" || host == "" {
		return nil
	}
	id := store.GatewayID(base, host)
	now := time.Now().UTC()
	existing, ok := p.Store.GetGateway(id)
	if ok {
		changed := false
		if existing.BaseURL == "" {
			existing.BaseURL = base
			changed = true
		}
		if existing.Source == "" && source != "" {
			existing.Source = source
			existing.SourceURL = sourceURL
			changed = true
		}
		if existing.Provider == "" && provider != "" {
			existing.Provider = provider
			changed = true
		}
		if existing.BaseURL != base && (existing.Status == "dead" || existing.Status == "error" || existing.Status == "") {
			existing.BaseURL = base
			existing.Status = "pending"
			existing.NextCheckAt = now
			changed = true
		}
		if len(keys) > 0 {
			merged := textutil.Uniq(append(existing.Keys, keys...))
			if len(merged) > 5 {
				merged = merged[:5]
			}
			if len(merged) != len(existing.Keys) {
				existing.Keys = merged
				changed = true
			}
		}
		if changed {
			return p.Store.SaveGateway(existing)
		}
		return nil
	}
	g := &model.Gateway{
		ID:          id,
		BaseURL:     base,
		Host:        host,
		Source:      source,
		SourceURL:   sourceURL,
		Provider:    provider,
		Status:      "pending",
		KeyStatus:   "none",
		Keys:        textutil.Uniq(keys),
		FirstSeenAt: now,
		NextCheckAt: now,
	}
	if len(g.Keys) > 5 {
		g.Keys = g.Keys[:5]
	}
	return p.Store.SaveGateway(g)
}
