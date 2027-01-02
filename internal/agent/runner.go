package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/browser"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/llmpool"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/mailbox"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
)

type Config struct {
	Enabled            bool
	MaxTurns           int
	RepairAttempts     int
	PoolMinDailyTokens int64
	PoolMaxDailyTokens int64
	Seeds              []string
}

type Runner struct {
	Cfg     Config
	Store   *store.Store
	HTTP    *httpclient.Client
	LLM     *llmpool.Pool
	Browser *browser.Client
	Mail    *mailbox.Client
	Log     *log.Logger

	mu      sync.Mutex
	running bool
}

func New(cfg Config, st *store.Store, hc *httpclient.Client, llm *llmpool.Pool, br *browser.Client, mail *mailbox.Client, logger *log.Logger) *Runner {
	if cfg.MaxTurns <= 0 {
		cfg.MaxTurns = 40
	}
	if cfg.RepairAttempts <= 0 {
		cfg.RepairAttempts = 3
	}
	if cfg.PoolMinDailyTokens <= 0 {
		cfg.PoolMinDailyTokens = 500_000_000
	}
	if cfg.PoolMaxDailyTokens <= 0 {
		cfg.PoolMaxDailyTokens = 1_000_000_000
	}
	return &Runner{Cfg: cfg, Store: st, HTTP: hc, LLM: llm, Browser: br, Mail: mail, Log: logger}
}

func (r *Runner) logf(format string, args ...any) {
	if r.Log != nil {
		r.Log.Printf(format, args...)
	}
}

// Run learns candidate providers and maintains the daily key pool.
func (r *Runner) Run(ctx context.Context) (int, error) {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return 0, nil
	}
	r.running = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
	}()

	r.ensureSeedProviders()
	created := 0
	var firstErr error

	for _, p := range r.Store.ListProviders() {
		if ctx.Err() != nil {
			break
		}
		if p.Status == "manual_required" || p.Status == "hostile" {
			continue
		}
		flow, hasFlow := r.Store.GetFlow(p.ID)
		if !hasFlow {
			if p.Status == "broken" || p.Status == "active" {
				continue
			}
			r.logf("agent learning provider=%s url=%s", p.ID, p.SourceURL)
			key, err := r.learnProvider(ctx, p)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				r.logf("agent learn failed provider=%s err=%v", p.ID, err)
				if p.Status == "candidate" || p.Status == "learning" {
					p.Status = "candidate"
					p.LastError = clip(err.Error(), 500)
					_ = r.Store.SaveProvider(p)
				}
				continue
			}
			if key != nil {
				created++
				r.logf("agent learned provider=%s key=%s model=%s", p.ID, key.ID, key.Model)
			}
			// Validate the learned flow once deterministically; this also proves
			// that a second account/key can be produced without the LLM.
			flow, hasFlow = r.Store.GetFlow(p.ID)
			if hasFlow {
				vkey, ferr := r.ExecuteFlow(ctx, flow, p)
				if ferr != nil {
					r.logf("agent flow validation failed provider=%s err=%v", p.ID, ferr)
					if repaired, rerr := r.repairFlow(ctx, p, flow, ferr); rerr == nil && repaired != nil {
						flow = repaired
						vkey, ferr = r.ExecuteFlow(ctx, flow, p)
					}
				}
				if vkey != nil {
					created++
					r.logf("agent flow validated provider=%s key=%s model=%s", p.ID, vkey.ID, vkey.Model)
				} else if ferr != nil {
					p.Status = "broken"
					p.LastError = clip(ferr.Error(), 500)
					_ = r.Store.SaveProvider(p)
					if firstErr == nil {
						firstErr = ferr
					}
				}
			}
			continue
		}
		if !r.hasActiveKey(p.ID) {
			r.logf("agent reacquiring provider=%s reason=no_active_key", p.ID)
			key, ferr := r.ExecuteFlow(ctx, flow, p)
			if ferr != nil {
				r.logf("agent reacquire failed provider=%s err=%v", p.ID, ferr)
				for attempt := 0; attempt < r.Cfg.RepairAttempts; attempt++ {
					repaired, rerr := r.repairFlow(ctx, p, flow, ferr)
					if rerr != nil || repaired == nil {
						break
					}
					flow = repaired
					key, ferr = r.ExecuteFlow(ctx, flow, p)
					if ferr == nil {
						break
					}
				}
			}
			if key != nil {
				created++
				r.logf("agent reacquired provider=%s key=%s model=%s", p.ID, key.ID, key.Model)
			} else if ferr != nil {
				p.Status = "broken"
				p.LastError = clip(ferr.Error(), 500)
				_ = r.Store.SaveProvider(p)
				if firstErr == nil {
					firstErr = ferr
				}
			}
		}
	}

	n, perr := r.ensurePool(ctx)
	created += n
	if perr != nil && firstErr == nil {
		firstErr = perr
	}
	return created, firstErr
}

func hostFromSeed(seed string) string {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return ""
	}
	if strings.Contains(seed, "://") {
		if u, err := url.Parse(seed); err == nil && u.Hostname() != "" {
			return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
		}
	}
	return strings.TrimPrefix(strings.ToLower(seed), "www.")
}

func (r *Runner) ensureSeedProviders() {
	for _, seed := range r.Cfg.Seeds {
		host := hostFromSeed(seed)
		if host == "" {
			continue
		}
		id := store.Sanitize(host)
		if _, ok := r.Store.GetProvider(id); ok {
			continue
		}
		p := &model.Provider{
			ID: id, Name: host, Domains: []string{host},
			BaseURL: "https://" + host, Status: "candidate",
			Aggressiveness: "unknown",
		}
		bestScore := 0
		for _, it := range r.Store.ListItems() {
			hay := strings.ToLower(it.Title + " " + it.Summary + " " + it.Content + " " + it.URL + " " + it.BaseURL)
			if !strings.Contains(hay, host) {
				continue
			}
			score := 1
			if strings.Contains(hay, "deepseek") {
				score += 5
			}
			if strings.Contains(hay, "免注册") || strings.Contains(hay, "no account") || strings.Contains(hay, "without account") {
				score += 3
			}
			if strings.Contains(hay, "免费") || strings.Contains(hay, "free") {
				score += 2
			}
			if strings.Contains(hay, "api key") || strings.Contains(hay, "api_key") || strings.Contains(hay, "key") {
				score += 2
			}
			if score > bestScore {
				bestScore = score
				p.SourceURL = it.URL
				p.SourceItemID = it.ID
				p.OfferText = clip(strings.TrimSpace(it.Title+"\n"+it.Summary+"\n"+it.Content), 4000)
				if strings.TrimSpace(it.BaseURL) != "" {
					p.BaseURL = it.BaseURL
				}
				if it.QuotaDaily > 0 {
					p.DailyTokensPerKey = it.QuotaDaily
				}
				if it.Provider != "" {
					p.Name = it.Provider
				}
			}
		}
		if p.SourceURL == "" {
			p.SourceURL = seed
			if strings.Contains(seed, "://") {
				p.SourceURL = seed
			}
		}
		_ = r.Store.SaveProvider(p)
		r.logf("agent seeded provider=%s base=%s source=%s", p.ID, p.BaseURL, p.SourceURL)
	}
}

func parseToolArgs(s string) (map[string]any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, fmt.Errorf("invalid tool arguments JSON: %w", err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

func (r *Runner) systemPrompt(p *model.Provider, alias, password string, repair bool) string {
	var b strings.Builder
	b.WriteString("You are the autonomous account/API-key acquisition agent for BulletProofFreeTokenHunter.\n")
	b.WriteString("Act through tools only; never ask the user. Your goal is a real, verified API key for the provider, preferring DeepSeek models.\n")
	b.WriteString("Rules:\n")
	b.WriteString("- Browser tools run in a dedicated --agent Chrome profile (CDP 9333) in their own tab. Never touch other tabs. The profile may already be signed in to GitHub/Google; OAuth signup is often the fastest path. Do not inject JS on Cloudflare challenge pages; use browser_snapshot/click/type/press_key/wait there. For normal app pages, browser_eval and browser_fetch run in the page with the profile session and are the right way to read SPA state or call same-origin APIs (e.g. key reveal endpoints).\n")
	b.WriteString("- Use browser_snapshot after navigation and after actions; elements expose backend_id, role, name, value, tag, attrs, rect. Prefer CSS selectors from attrs or role/text matching for repeatable flows.\n")
	b.WriteString("- The generated catch-all email alias is provided below. Use email_wait to receive verification links/codes. Password is provided below. If a site rejects the domain or the code never arrives, call gmail_alias_create() for a Gmail plus-alias ONLY if the site accepts gmail.com, or matamail_create() for a temporary @haomail.us mailbox; update the form email/password with the returned values. If the signup page shows a Turnstile widget (captcha checkbox) on a normal page, call solve_turnstile() once before submitting, then read_value selector=input[name=\"cf-turnstile-response\"] to get the token if the site's API needs it; do not call solve_turnstile repeatedly.\n")
	b.WriteString("- Only Tier 1 (no account) and Tier 2 (email-only) are in scope. If the site requires Discord/phone/KYC/paid, call report_failure with status manual_required and exact reason.\n")
	b.WriteString("- If you detect IP/HWID/device binding or aggressive anti-abuse that breaks account pooling, set aggressiveness=ip/hwid/hostile and report_failure or report_done accordingly.\n")
	b.WriteString("- Email domain whitelists on Chinese New API/One API sites usually allow only Chinese mailbox providers (e.g. qq.com, 163.com, 126.com, foxmail.com). When operationsex.ninja is rejected, do NOT assume Gmail will work: the site is whitelisting, not blacklisting. Prefer GitHub/Google/QQ OAuth if offered (the dedicated profile may already be signed in); otherwise use an accepted Chinese mailbox domain. Call gmail_alias_create() only when gmail.com is explicitly accepted.\n")
	b.WriteString("- Shell is not available by default. Only when browser/email/http genuinely cannot proceed due to friction, call request_shell(reason); then use shell sparingly.\n")
	b.WriteString("- Before report_done, call save_flow with deterministic steps that recreate an account and retrieve a key using {{email}}, {{password}}, {{run_id}} and {{username}} variables. The flow must end with the key stored in the variable named by verify.key_var (default api_key). Supported ops: navigate, wait, click (optional=true ignores a missing element), type, press_key, email_wait, matamail_create, gmail_alias_create, solve_turnstile, read_value, http (in_page=true runs fetch inside the page with profile cookies; post_pow=true adds fresh X-Pow-Token/X-Pow-Nonce headers; {turnstile} in URL is replaced by the live cf-turnstile-response token), eval (runs JS in page; supports json_path), solve_pow, assert_text, get_value. New API sites mask token keys in list endpoints; reveal a key with POST /api/token/{id}/key or the copy button, and prepend sk- if the endpoint returns the raw key without it. The agent profile may already be logged into sites; check console pages before assuming signup is needed, and use GitHub/Google OAuth if the site offers it.\n")
	b.WriteString("- New API / One API pattern (many Chinese providers): after login, browser_eval `String(JSON.parse(localStorage.getItem('user')||'{}').id||'')` gives the user id. Same-origin API calls need header `New-API-User: <id>`. Create a token with browser_fetch POST https://<host>/api/token/ body {\"name\":\"hunter-{{run_id}}\",\"remain_quota\":0,\"unlimited_quota\":true,\"expired_time\":-1,\"model_limits_enabled\":false,\"model_limits\":\"\",\"allow_ips\":\"\",\"group\":\"\"}. The list GET /api/token/?p=0&size=100 masks keys; reveal with POST /api/token/<id>/key and prepend sk- if missing. Use browser_fetch for these same-origin calls.\n")
	b.WriteString("- report_done verifies the key itself with a live chat completion. Once you have retrieved the full key, do NOT spend turns testing it manually with browser_fetch; call save_flow and then report_done immediately. Include key, base_url (OpenAI-compatible, usually ends in /v1), model, models, daily_tokens_per_key if visible on the site, aggressiveness, friction_tier, notes.\n")
	if repair {
		b.WriteString("- This is a REPAIR session: the deterministic flow failed. Investigate the live site, fix the flow, save_flow, and retry/report.\n")
	}
	b.WriteString("\nProvider: " + p.ID + " (" + p.Name + ")\n")
	b.WriteString("BaseURL: " + p.BaseURL + "\n")
	b.WriteString("SourceURL: " + p.SourceURL + "\n")
	if p.OfferText != "" {
		b.WriteString("OfferText: " + clip(p.OfferText, 3500) + "\n")
	}
	b.WriteString("Email alias: " + alias + "\n")
	b.WriteString("Email password: " + password + "\n")
	return b.String()
}

func (r *Runner) learnProvider(ctx context.Context, p *model.Provider) (*model.Key, error) {
	if r.LLM == nil {
		return nil, errors.New("llm pool not configured")
	}
	alias := ""
	if r.Mail != nil && r.Mail.Ready() {
		a, err := r.Mail.GenerateAlias(p.ID)
		if err != nil {
			return nil, err
		}
		alias = a
	}
	password := randomPassword()
	p.Status = "learning"
	p.LastError = ""
	_ = r.Store.SaveProvider(p)

	ts := &toolSession{
		r: r, p: p, alias: alias, password: password,
		vars: map[string]string{"email": alias, "password": password},
	}
	defer ts.close()

	messages := []llmpool.Message{
		{Role: "system", Content: r.systemPrompt(p, alias, password, false)},
		{Role: "user", Content: "Research this provider and obtain a real working API key. Create an account if needed using the email alias, verify the email, create an API key, verify it live, save a deterministic flow, and call report_done. If impossible, call report_failure with the exact reason."},
	}

	var lastErr error
	for turn := 0; turn < r.Cfg.MaxTurns; turn++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		res, err := r.LLM.Chat(ctx, messages, toolSchemas(ts.shellEnabled))
		if err != nil {
			lastErr = err
			break
		}
		assistant := llmpool.Message{Role: "assistant", Content: res.Content, ToolCalls: res.ToolCalls}
		messages = append(messages, assistant)
		if len(res.ToolCalls) == 0 {
			messages = append(messages, llmpool.Message{Role: "user", Content: "Continue with tool calls. Do not stop until report_done or report_failure is called."})
			continue
		}
		for _, tc := range res.ToolCalls {
			args, aerr := parseToolArgs(tc.Function.Arguments)
			var out string
			if aerr != nil {
				out = "ERROR: " + aerr.Error()
			} else {
				var terr error
				out, terr = ts.execute(ctx, tc.Function.Name, args)
				if terr != nil {
					out = "ERROR: " + terr.Error()
				}
			}
			r.logf("agent %s turn=%d tool=%s result=%s", p.ID, turn, tc.Function.Name, clip(out, 240))
			messages = append(messages, llmpool.Message{
				Role: "tool", ToolCallID: tc.ID, Name: tc.Function.Name, Content: out,
			})
			if ts.done {
				break
			}
		}
		if ts.done {
			break
		}
	}
	r.saveTrajectory(p.ID+"-learn-"+time.Now().UTC().Format("20060102T150405"), messages)
	if ts.done && ts.outcome == "done" && ts.key != nil {
		return ts.key, nil
	}
	if ts.done && ts.outcome == "failure" {
		return nil, fmt.Errorf("provider %s %s: %s", p.ID, p.Status, p.LastError)
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("provider %s: max turns reached without result", p.ID)
}

func (r *Runner) repairFlow(ctx context.Context, p *model.Provider, flow *model.Flow, ferr *FlowError) (*model.Flow, error) {
	if r.LLM == nil {
		return nil, errors.New("llm pool not configured")
	}
	alias := ""
	if r.Mail != nil && r.Mail.Ready() {
		if a, err := r.Mail.GenerateAlias(p.ID); err == nil {
			alias = a
		}
	}
	password := randomPassword()
	ts := &toolSession{
		r: r, p: p, alias: alias, password: password,
		vars: map[string]string{"email": alias, "password": password},
	}
	defer ts.close()
	fb, _ := json.MarshalIndent(flow, "", "  ")
	user := fmt.Sprintf("The deterministic flow for %s failed:\n%s\n\nCurrent flow JSON:\n%s\n\nInvestigate the live site with browser tools, find what changed, and save_flow with the corrected deterministic steps and verify block. If a key is obtained, also call report_done. If the provider became manual/hostile, call report_failure with exact reason.", p.ID, ferr.Error(), clip(string(fb), 12000))
	messages := []llmpool.Message{
		{Role: "system", Content: r.systemPrompt(p, alias, password, true)},
		{Role: "user", Content: user},
	}
	for turn := 0; turn < r.Cfg.MaxTurns; turn++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		res, err := r.LLM.Chat(ctx, messages, toolSchemas(ts.shellEnabled))
		if err != nil {
			return nil, err
		}
		messages = append(messages, llmpool.Message{Role: "assistant", Content: res.Content, ToolCalls: res.ToolCalls})
		if len(res.ToolCalls) == 0 {
			messages = append(messages, llmpool.Message{Role: "user", Content: "Continue with tool calls. Fix and save_flow, or report_failure."})
			continue
		}
		for _, tc := range res.ToolCalls {
			args, aerr := parseToolArgs(tc.Function.Arguments)
			var out string
			if aerr != nil {
				out = "ERROR: " + aerr.Error()
			} else {
				var terr error
				out, terr = ts.execute(ctx, tc.Function.Name, args)
				if terr != nil {
					out = "ERROR: " + terr.Error()
				}
				r.logf("agent repair %s turn=%d tool=%s result=%s", p.ID, turn, tc.Function.Name, clip(out, 240))
			}
			messages = append(messages, llmpool.Message{Role: "tool", ToolCallID: tc.ID, Name: tc.Function.Name, Content: out})
			if ts.done || ts.flow != nil {
				// continue processing remaining tool calls, but stop soon
			}
		}
		if ts.done || ts.flow != nil {
			break
		}
	}
	r.saveTrajectory(p.ID+"-repair-"+time.Now().UTC().Format("20060102T150405"), messages)
	if ts.flow != nil && ts.flow.Version > flow.Version {
		return ts.flow, nil
	}
	if ts.done && ts.outcome == "failure" {
		return nil, fmt.Errorf("repair reported failure: %s", p.LastError)
	}
	return nil, errors.New("repair did not produce a new flow")
}

func (r *Runner) saveTrajectory(id string, messages []llmpool.Message) {
	b, err := json.MarshalIndent(messages, "", "  ")
	if err != nil {
		return
	}
	if len(b) > 2<<20 {
		b = b[:2<<20]
	}
	_ = r.Store.SaveTrajectory(id, b)
}

func (r *Runner) keyCapacity(k *model.Key, providers map[string]*model.Provider) int64 {
	if p, ok := providers[k.Provider]; ok && p != nil && p.DailyTokensPerKey > 0 {
		return p.DailyTokensPerKey
	}
	if strings.TrimSpace(k.Limits) != "" {
		var v any
		if json.Unmarshal([]byte(k.Limits), &v) == nil {
			var max int64
			var walk func(any)
			walk = func(x any) {
				switch t := x.(type) {
				case map[string]any:
					for key, val := range t {
						if strings.EqualFold(key, "tokens_per_day") {
							if f, ok := val.(float64); ok && int64(f) > max {
								max = int64(f)
							}
						}
						walk(val)
					}
				case []any:
					for _, val := range t {
						walk(val)
					}
				}
			}
			walk(v)
			if max > 0 {
				return max
			}
		}
	}
	return 0
}

func (r *Runner) hasActiveKey(providerID string) bool {
	for _, k := range r.Store.ListKeys() {
		if k.Provider == providerID && k.Status == "active" && k.Verified && strings.TrimSpace(k.Key) != "" {
			return true
		}
	}
	return false
}

func (r *Runner) ensurePool(ctx context.Context) (int, error) {
	providers := map[string]*model.Provider{}
	for _, p := range r.Store.ListProviders() {
		providers[p.ID] = p
	}
	keys := r.Store.ListKeys()
	activeByProvider := map[string]int{}
	var total int64
	for _, k := range keys {
		if k.Status != "active" || !k.Verified || strings.TrimSpace(k.Key) == "" {
			continue
		}
		activeByProvider[k.Provider]++
		total += r.keyCapacity(k, providers)
	}
	for _, p := range r.Store.ListProviders() {
		cap := int64(activeByProvider[p.ID]) * p.DailyTokensPerKey
		if cap != p.CapacityDaily {
			p.CapacityDaily = cap
			_ = r.Store.SaveProvider(p)
		}
	}
	if total >= r.Cfg.PoolMaxDailyTokens || total >= r.Cfg.PoolMinDailyTokens {
		return 0, nil
	}
	// Prefer DeepSeek-capable providers with a known quota and a learned flow.
	var eligible []*model.Provider
	for _, p := range r.Store.ListProviders() {
		if p.Status != "active" || p.FlowID == "" || p.DailyTokensPerKey <= 0 {
			continue
		}
		if p.Aggressiveness == "ip" || p.Aggressiveness == "hwid" || p.Aggressiveness == "hostile" {
			continue
		}
		eligible = append(eligible, p)
	}
	sort.SliceStable(eligible, func(i, j int) bool {
		di := strings.Contains(strings.ToLower(strings.Join(eligible[i].Models, " ")), "deepseek")
		dj := strings.Contains(strings.ToLower(strings.Join(eligible[j].Models, " ")), "deepseek")
		if di != dj {
			return di
		}
		return eligible[i].DailyTokensPerKey < eligible[j].DailyTokensPerKey
	})
	created := 0
	for total < r.Cfg.PoolMinDailyTokens && created < 20 && ctx.Err() == nil {
		progressed := false
		for _, p := range eligible {
			if total >= r.Cfg.PoolMinDailyTokens || created >= 20 {
				break
			}
			flow, ok := r.Store.GetFlow(p.FlowID)
			if !ok || flow == nil {
				continue
			}
			key, ferr := r.ExecuteFlow(ctx, flow, p)
			if ferr != nil {
				r.logf("agent pool flow failed provider=%s err=%v", p.ID, ferr)
				for attempt := 0; attempt < r.Cfg.RepairAttempts; attempt++ {
					repaired, rerr := r.repairFlow(ctx, p, flow, ferr)
					if rerr != nil || repaired == nil {
						break
					}
					flow = repaired
					key, ferr = r.ExecuteFlow(ctx, flow, p)
					if ferr == nil {
						break
					}
				}
			}
			if key == nil {
				if ferr != nil {
					p.Status = "broken"
					p.LastError = clip(ferr.Error(), 500)
					_ = r.Store.SaveProvider(p)
				}
				continue
			}
			created++
			progressed = true
			total += p.DailyTokensPerKey
			p.CapacityDaily += p.DailyTokensPerKey
			_ = r.Store.SaveProvider(p)
			r.logf("agent pool added provider=%s key=%s total_daily_capacity=%d", p.ID, key.ID, total)
		}
		if !progressed {
			break
		}
	}
	return created, nil
}
