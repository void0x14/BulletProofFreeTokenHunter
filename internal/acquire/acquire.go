// Package acquire turns free-token offers into real, usable API keys and
// verifies them end to end before delivering them. Everything is stored as
// plain-text .txt records via internal/store (no database, no index).
package acquire

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/enrich"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

const providerSystemDuo = "vllm-sr"

type Acquirer struct {
	Store        *store.Store
	HTTP         *httpclient.Client
	Log          *log.Logger
	EnablePush   bool
	SystemDuoURL string

	mu      sync.Mutex
	running bool
}

func (a *Acquirer) logf(format string, args ...any) {
	if a.Log != nil {
		a.Log.Printf(format, args...)
	}
}

// Run claims keys from built-in no-account offers and verifies API keys that
// were posted in collected items. It returns the number of newly delivered
// active keys.
func (a *Acquirer) Run(ctx context.Context) (int, error) {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return 0, nil
	}
	a.running = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
	}()

	created := 0
	var firstErr error
	n, err := a.claimSystemDuo(ctx)
	if err != nil {
		firstErr = err
		a.logf("acquire systemduo: %v", err)
	} else {
		created += n
	}
	n, err = a.claimItemKeys(ctx)
	if err != nil {
		if firstErr == nil {
			firstErr = err
		}
		a.logf("acquire item keys: %v", err)
	} else {
		created += n
	}
	return created, firstErr
}

func (a *Acquirer) systemDuoBase() string {
	base := strings.TrimSpace(a.SystemDuoURL)
	if base == "" {
		base = "https://app.vllm-sr.ai"
	}
	return strings.TrimRight(base, "/")
}

// findSourceItem links the delivered key to the collected post that advertised
// it (best effort; builtin source when no item matched).
func (a *Acquirer) findSourceItem(base string) (source, itemID, itemURL string) {
	host := "vllm-sr.ai"
	if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	source, itemURL = "builtin", base+"/keys"
	for _, it := range a.Store.ListItems() {
		hay := strings.ToLower(it.Title + " " + it.Summary + " " + it.Content + " " + it.URL + " " + it.BaseURL)
		if strings.Contains(hay, host) || strings.Contains(hay, "vllm-sr") || strings.Contains(hay, "system duo") {
			source, itemID, itemURL = it.Source, it.ID, it.URL
			break
		}
	}
	return
}

func (a *Acquirer) claimSystemDuo(ctx context.Context) (int, error) {
	base := a.systemDuoBase()

	// Never burn key-creation quota when an existing key for this provider is
	// still valid. Re-verify stale keys once a day.
	for _, k := range a.Store.ListKeys() {
		if k.Provider != providerSystemDuo || strings.TrimSpace(k.Key) == "" {
			continue
		}
		if k.Status == "invalid" {
			continue
		}
		if k.Verified && k.Status == "active" {
			if k.LastCheckedAt != nil && time.Since(*k.LastCheckedAt) < 24*time.Hour {
				return 0, nil
			}
			wasActive := true
			if a.verifyKey(ctx, k) {
				_ = a.Store.SaveKey(k)
				return 0, nil
			}
			if !wasActive || k.Status != "invalid" {
				// Transient verification failure (capacity, timeout): do not
				// demote a working key and do not create a duplicate. Only an
				// explicit auth rejection turns it invalid.
				if k.Status != "invalid" {
					k.Status = "active"
					k.Verified = true
				}
				_ = a.Store.SaveKey(k)
				return 0, nil
			}
			_ = a.Store.SaveKey(k)
			continue
		}
		// Unverified/errored key: try to verify it before creating a new one.
		if a.verifyKey(ctx, k) {
			_ = a.Store.SaveKey(k)
			return 0, nil
		}
		_ = a.Store.SaveKey(k)
		if k.Status != "invalid" {
			return 0, nil
		}
	}

	key, err := a.createSystemDuoKey(ctx, base)
	if err != nil {
		return 0, err
	}
	src, itemID, itemURL := a.findSourceItem(base)
	key.Source, key.SourceItemID, key.SourceURL = src, itemID, itemURL
	if err := a.Store.SaveKey(key); err != nil {
		return 0, err
	}
	ok := a.verifyKey(ctx, key)
	if err := a.Store.SaveKey(key); err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("new %s key saved but verification failed: %s", providerSystemDuo, key.LastError)
	}
	a.logf("acquired %s key %s... (%s) verified model=%s in %dms", key.Provider, key.Key[:min(11, len(key.Key))], key.ID, key.VerifyModel, key.VerifyMS)
	a.queuePush(key)
	return 1, nil
}

type systemDuoChallenge struct {
	Algorithm  string `json:"algorithm"`
	Challenge  string `json:"challenge"`
	Difficulty int    `json:"difficulty"`
	ExpiresAt  string `json:"expires_at"`
}

func (a *Acquirer) createSystemDuoKey(ctx context.Context, base string) (*model.Key, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		chResp, err := a.HTTP.PostJSON(ctx, base+"/api/keys/challenge", nil, []byte("{}"))
		if err != nil {
			return nil, fmt.Errorf("challenge request: %w", err)
		}
		if chResp.Status < 200 || chResp.Status >= 300 {
			return nil, fmt.Errorf("challenge http %d: %s", chResp.Status, shortBody(chResp.Body))
		}
		var ch systemDuoChallenge
		if err := json.Unmarshal(chResp.Body, &ch); err != nil {
			return nil, fmt.Errorf("challenge parse: %w", err)
		}
		if ch.Algorithm != "" && strings.ToLower(ch.Algorithm) != "sha256" {
			return nil, fmt.Errorf("unsupported pow algorithm %q", ch.Algorithm)
		}
		if len(ch.Challenge) < 8 || len(ch.Challenge) > 1024 || ch.Difficulty < 0 || ch.Difficulty > 32 {
			return nil, fmt.Errorf("unexpected challenge parameters (difficulty=%d)", ch.Difficulty)
		}
		nonce, err := solvePoW(ctx, ch.Challenge, ch.Difficulty)
		if err != nil {
			return nil, err
		}
		payload, _ := json.Marshal(map[string]any{
			"challenge":    ch.Challenge,
			"nonce":        strconv.FormatUint(nonce, 10),
			"accept_terms": true,
		})
		createResp, err := a.HTTP.PostJSON(ctx, base+"/api/keys", nil, payload)
		if err != nil {
			return nil, fmt.Errorf("key create request: %w", err)
		}
		if createResp.Status == 429 || strings.Contains(string(createResp.Body), "challenge_expired") || strings.Contains(string(createResp.Body), "rate_limit") {
			body := string(createResp.Body)
			if strings.Contains(body, "challenge_expired") && attempt == 0 {
				lastErr = fmt.Errorf("key create http %d: %s", createResp.Status, shortBody(createResp.Body))
				continue
			}
			return nil, fmt.Errorf("key create http %d: %s", createResp.Status, shortBody(createResp.Body))
		}
		if createResp.Status < 200 || createResp.Status >= 300 {
			return nil, fmt.Errorf("key create http %d: %s", createResp.Status, shortBody(createResp.Body))
		}
		var out struct {
			APIKey    string          `json:"api_key"`
			KeyID     string          `json:"key_id"`
			CreatedAt string          `json:"created_at"`
			Limits    json.RawMessage `json:"limits"`
		}
		if err := json.Unmarshal(createResp.Body, &out); err != nil {
			return nil, fmt.Errorf("key create parse: %w", err)
		}
		if strings.TrimSpace(out.APIKey) == "" {
			return nil, errors.New("key create returned no api_key")
		}
		limits := ""
		if len(out.Limits) > 0 && string(out.Limits) != "null" {
			limits = textutil.TruncateRunes(string(out.Limits), 600)
		}
		return &model.Key{
			Provider:         providerSystemDuo,
			Label:            "System Duo (vLLM Semantic Router)",
			BaseURL:          base + "/v1",
			Key:              out.APIKey,
			Model:            "vllm-sr/mobius-1-flash",
			Models:           systemDuoModels(),
			EnvKey:           "VLLM_SR_API_KEY",
			AnthropicBaseURL: base,
			Limits:           limits,
			ObtainedAt:       time.Now().UTC(),
			UsageNote:        systemDuoUsageNote(base, "vllm-sr/mobius-1-flash"),
		}, nil
	}
	return nil, lastErr
}

// solvePoW finds nonce such that sha256(challenge + ":" + nonce) has at least
// difficulty leading zero bits (sha256 PoW used by app.vllm-sr.ai).
func solvePoW(ctx context.Context, challenge string, difficulty int) (uint64, error) {
	prefix := challenge + ":"
	buf := make([]byte, len(prefix)+20)
	copy(buf, prefix)
	for nonce := uint64(0); ; nonce++ {
		if nonce&0xFFFFF == 0 {
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			default:
			}
		}
		num := strconv.AppendUint(buf[:len(prefix)], nonce, 10)
		sum := sha256.Sum256(num)
		if leadingZeroBits(sum) >= difficulty {
			return nonce, nil
		}
	}
}

func leadingZeroBits(b [32]byte) int {
	n := 0
	for _, v := range b {
		if v == 0 {
			n += 8
			continue
		}
		for mask := byte(0x80); mask != 0 && v&mask == 0; mask >>= 1 {
			n++
		}
		break
	}
	return n
}

// verifyKey calls the OpenAI-compatible chat completions endpoint with a
// minimal prompt and turns the key active only on a real HTTP 200 completion.
// For System Duo it tries each candidate model and stores the one that works,
// so a transient capacity 429 on one model does not hide a usable key.
func (a *Acquirer) verifyKey(ctx context.Context, k *model.Key) bool {
	if strings.TrimSpace(k.BaseURL) == "" || strings.TrimSpace(k.Key) == "" {
		k.Status = "invalid"
		k.LastError = "missing base_url or key"
		return false
	}
	candidates := verifyModels(k)
	lastErr := ""
	for _, modelName := range candidates {
		payload, _ := json.Marshal(map[string]any{
			"model":      modelName,
			"messages":   []map[string]string{{"role": "user", "content": "Reply with exactly: OK"}},
			"max_tokens": 8,
		})
		reqCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		start := time.Now()
		resp, err := a.HTTP.PostJSON(reqCtx, strings.TrimRight(k.BaseURL, "/")+"/chat/completions",
			map[string]string{"Authorization": "Bearer " + k.Key}, payload)
		cancel()
		now := time.Now().UTC()
		k.LastCheckedAt = &now
		k.VerifyMS = time.Since(start).Milliseconds()
		if err != nil {
			lastErr = textutil.TruncateRunes("verify: "+err.Error(), 300)
			k.LastError = lastErr
			continue
		}
		k.VerifyStatus = resp.Status
		if resp.Status == 401 || resp.Status == 403 {
			k.Verified = false
			k.Status = "invalid"
			k.LastError = fmt.Sprintf("verify http %d: %s", resp.Status, shortBody(resp.Body))
			return false
		}
		if resp.Status < 200 || resp.Status >= 300 {
			lastErr = fmt.Sprintf("verify http %d: %s", resp.Status, shortBody(resp.Body))
			k.LastError = lastErr
			continue
		}
		var out struct {
			Model   string `json:"model"`
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(resp.Body, &out); err != nil || len(out.Choices) == 0 {
			lastErr = "verify: response was not a chat completion"
			k.LastError = lastErr
			continue
		}
		k.Model = modelName
		if k.Provider == providerSystemDuo {
			k.Models = systemDuoModels()
			base := strings.TrimSpace(k.AnthropicBaseURL)
			if base == "" {
				base = strings.TrimSuffix(strings.TrimRight(k.BaseURL, "/"), "/v1")
			}
			k.UsageNote = systemDuoUsageNote(base, modelName)
		}
		k.Verified = true
		k.Status = "active"
		k.VerifiedAt = &now
		k.LastError = ""
		if out.Model != "" {
			k.VerifyModel = out.Model
		}
		k.VerifyReply = textutil.TruncateRunes(strings.TrimSpace(out.Choices[0].Message.Content), 120)
		return true
	}
	k.Verified = false
	if k.Status != "invalid" {
		k.Status = "error"
	}
	if lastErr == "" {
		lastErr = "verify: no model succeeded"
	}
	k.LastError = lastErr
	return false
}

func systemDuoModels() []string {
	return []string{"vllm-sr/mobius-1-flash", "vllm-sr/auto", "vllm-sr/mobius-1"}
}

func systemDuoUsageNote(base, modelName string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		base = "https://app.vllm-sr.ai"
	}
	if strings.TrimSpace(modelName) == "" {
		modelName = "vllm-sr/mobius-1-flash"
	}
	return "No account needed. OpenAI: base_url=" + base + "/v1 model=" + modelName +
		" Bearer key. Claude Code: ANTHROPIC_BASE_URL=" + base +
		" ANTHROPIC_AUTH_TOKEN=<key> ANTHROPIC_MODEL=" + modelName + "."
}

func verifyModels(k *model.Key) []string {
	seen := map[string]bool{}
	var out []string
	add := func(m string) {
		m = strings.TrimSpace(m)
		if m == "" || seen[m] {
			return
		}
		seen[m] = true
		out = append(out, m)
	}
	add(k.Model)
	for _, m := range k.Models {
		add(m)
	}
	if k.Provider == providerSystemDuo {
		for _, m := range systemDuoModels() {
			add(m)
		}
	}
	if len(out) == 0 {
		add("vllm-sr/auto")
	}
	return out
}

// claimItemKeys verifies API-key shaped secrets posted inside collected items
// against their advertised base_url. Invalid candidates are stored as
// status=invalid so they are not probed again.
func (a *Acquirer) claimItemKeys(ctx context.Context) (int, error) {
	created := 0
	attempts := 0
	const maxAttempts = 5
	for _, it := range a.Store.ListItems() {
		if attempts >= maxAttempts || ctx.Err() != nil {
			break
		}
		if len(it.Keys) == 0 {
			continue
		}
		base := strings.TrimSpace(it.BaseURL)
		if base == "" {
			if cands := enrich.ExtractBaseURLs(it.Title + "\n" + it.Summary + "\n" + it.Content); len(cands) > 0 {
				base = cands[0]
			}
		}
		base, host := enrich.NormalizeBaseURL(base)
		if base == "" || host == "" {
			continue
		}
		for _, rawKey := range it.Keys {
			rawKey = strings.TrimSpace(rawKey)
			if attempts >= maxAttempts || len(rawKey) < 10 {
				continue
			}
			provider := strings.TrimSpace(it.Provider)
			if provider == "" {
				provider = host
			}
			id := store.KeyID(provider, rawKey)
			if _, exists := a.Store.GetKey(id); exists {
				continue
			}
			attempts++
			modelName := a.discoverModel(ctx, base, rawKey)
			k := &model.Key{
				ID:           id,
				Provider:     provider,
				Label:        host + " (posted key)",
				BaseURL:      base,
				Key:          rawKey,
				Model:        modelName,
				Models:       nilIfEmpty(modelName),
				EnvKey:       "OPENAI_API_KEY",
				Source:       it.Source,
				SourceItemID: it.ID,
				SourceURL:    it.URL,
				ObtainedAt:   time.Now().UTC(),
				UsageNote:    "Key extracted from a collected post and verified with a live chat completion.",
			}
			ok := modelName != "" && a.verifyKey(ctx, k)
			if !ok {
				if k.Status == "" {
					k.Status = "invalid"
				}
				if k.LastError == "" {
					k.LastError = "no model available for live verification"
				}
				if err := a.Store.SaveKey(k); err != nil {
					a.logf("save rejected key %s: %v", k.ID, err)
				}
				continue
			}
			if err := a.Store.SaveKey(k); err != nil {
				a.logf("save acquired key %s: %v", k.ID, err)
				continue
			}
			a.logf("acquired posted key %s... from %s verified model=%s", k.Key[:min(11, len(k.Key))], host, k.VerifyModel)
			a.queuePush(k)
			created++
		}
	}
	return created, nil
}

func nilIfEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func (a *Acquirer) discoverModel(ctx context.Context, base, key string) string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := a.HTTP.Get(ctx, strings.TrimRight(base, "/")+"/models", map[string]string{
		"Authorization": "Bearer " + key,
		"Accept":        "application/json",
	})
	if err != nil || resp.Status < 200 || resp.Status >= 300 {
		return ""
	}
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(resp.Body, &out) != nil {
		return ""
	}
	for _, m := range out.Data {
		if strings.TrimSpace(m.ID) != "" {
			return strings.TrimSpace(m.ID)
		}
	}
	return ""
}

func shortBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func (a *Acquirer) queuePush(k *model.Key) {
	if !a.EnablePush {
		return
	}
	msg := &model.PushMessage{
		Key:       "key-" + k.ID,
		Text:      FormatKey(k),
		CreatedAt: time.Now().UTC(),
	}
	if err := a.Store.EnqueuePush(msg); err != nil {
		a.logf("enqueue key push %s: %v", k.ID, err)
	}
}

// FormatKey renders a delivered key as a Telegram HTML message.
func FormatKey(k *model.Key) string {
	var b strings.Builder
	b.WriteString("<b>API KEY DELIVERED</b>\n")
	fmt.Fprintf(&b, "<b>%s</b>", html.EscapeString(k.Label))
	if k.Provider != "" {
		fmt.Fprintf(&b, " (%s)", html.EscapeString(k.Provider))
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "key: <code>%s</code>\n", html.EscapeString(k.Key))
	fmt.Fprintf(&b, "base: <code>%s</code>\n", html.EscapeString(k.BaseURL))
	if k.Model != "" {
		fmt.Fprintf(&b, "model: <code>%s</code>\n", html.EscapeString(k.Model))
	}
	if k.EnvKey != "" {
		fmt.Fprintf(&b, "env: <code>%s</code>\n", html.EscapeString(k.EnvKey))
	}
	if k.Verified {
		fmt.Fprintf(&b, "verified: HTTP %d", k.VerifyStatus)
		if k.VerifyModel != "" {
			fmt.Fprintf(&b, " · routed model <code>%s</code>", html.EscapeString(k.VerifyModel))
		}
		b.WriteByte('\n')
	}
	if k.SourceURL != "" {
		fmt.Fprintf(&b, "<a href=\"%s\">source</a>", html.EscapeString(k.SourceURL))
	}
	return strings.TrimSpace(b.String())
}
