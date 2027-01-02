package server

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/config"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/push"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/scheduler"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
)

type Server struct {
	Cfg   config.Config
	Store *store.Store
	Sched *scheduler.Scheduler
	Push  *push.Service
	Log   *log.Logger
}

func New(cfg config.Config, st *store.Store, sched *scheduler.Scheduler, pushSvc *push.Service, logger *log.Logger) *Server {
	return &Server{Cfg: cfg, Store: st, Sched: sched, Push: pushSvc, Log: logger}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /api/items", s.handleItems)
	mux.HandleFunc("GET /api/items/{id}", s.handleItem)
	mux.HandleFunc("GET /api/gateways", s.handleGateways)
	mux.HandleFunc("GET /api/keys", s.handleKeys)
	mux.HandleFunc("GET /api/providers", s.handleProviders)
	mux.HandleFunc("GET /api/flows", s.handleFlows)
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /rss.xml", s.handleRSS)
	mux.HandleFunc("GET /api/states", s.handleStates)
	mux.HandleFunc("POST /api/collect", s.handleCollect)
	mux.HandleFunc("POST /api/acquire", s.handleAcquire)
	mux.HandleFunc("POST /api/push/flush", s.handleFlush)
	return withLogging(s.Log, mux)
}

func withLogging(logger *log.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if logger != nil && r.URL.Path != "/healthz" {
			logger.Printf("http %s %s %s", r.Method, r.URL.RequestURI(), time.Since(start).Round(time.Millisecond))
		}
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "time": time.Now().UTC()})
}

func parseBoolParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func (s *Server) filteredItems(q map[string][]string) ([]*model.Item, int) {
	items := s.Store.ListItems()
	get := func(k string) string {
		if v, ok := q[k]; ok && len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	source := strings.ToLower(get("source"))
	verdict := strings.ToLower(get("verdict"))
	kind := strings.ToLower(get("kind"))
	category := strings.ToLower(get("category"))
	provider := strings.ToLower(get("provider"))
	text := strings.ToLower(get("q"))
	extreme := parseBoolParam(get("extreme"))
	minScore, _ := strconv.Atoi(get("min_score"))
	pushed := get("pushed")
	var out []*model.Item
	for _, it := range items {
		if source != "" && strings.ToLower(it.Source) != source {
			continue
		}
		if verdict != "" && strings.ToLower(it.Verdict) != verdict {
			continue
		}
		if kind != "" && strings.ToLower(it.Kind) != kind {
			continue
		}
		if category != "" && strings.ToLower(it.Category) != category {
			continue
		}
		if provider != "" && !strings.Contains(strings.ToLower(it.Provider+" "+it.Host), provider) {
			continue
		}
		if extreme && !it.Extreme {
			continue
		}
		if minScore > 0 && it.Score < minScore {
			continue
		}
		if pushed == "1" && it.PushedAt == nil {
			continue
		}
		if pushed == "0" && it.PushedAt != nil {
			continue
		}
		if text != "" {
			hay := strings.ToLower(it.Title + " " + it.Summary + " " + it.Content + " " + it.Provider + " " + it.Source + " " + strings.Join(it.Tags, " ") + " " + strings.Join(it.Codes, " ") + " " + strings.Join(it.Keys, " "))
			if !strings.Contains(hay, text) {
				continue
			}
		}
		out = append(out, it)
	}
	total := len(out)
	offset := 0
	if v, err := strconv.Atoi(get("offset")); err == nil && v > 0 {
		offset = v
	}
	limit := 100
	if v, err := strconv.Atoi(get("limit")); err == nil && v > 0 {
		limit = v
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset >= total {
		return []*model.Item{}, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return out[offset:end], total
}

func (s *Server) handleItems(w http.ResponseWriter, r *http.Request) {
	items, total := s.filteredItems(r.URL.Query())
	writeJSON(w, 200, map[string]any{"total": total, "count": len(items), "items": items})
}

func (s *Server) handleItem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	it, ok := s.Store.GetItemByID(id)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "item not found"})
		return
	}
	writeJSON(w, 200, it)
}

func (s *Server) handleGateways(w http.ResponseWriter, r *http.Request) {
	status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	freeOnly := parseBoolParam(r.URL.Query().Get("free"))
	all := s.Store.ListGateways()
	var out []*model.Gateway
	for _, g := range all {
		if status != "" && strings.ToLower(g.Status) != status {
			continue
		}
		if freeOnly && g.FreeCount == 0 {
			continue
		}
		out = append(out, g)
	}
	// Working gateways first, then most free models.
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := gatewayRank(out[i].Status), gatewayRank(out[j].Status)
		if ri != rj {
			return ri < rj
		}
		if out[i].FreeCount != out[j].FreeCount {
			return out[i].FreeCount > out[j].FreeCount
		}
		return out[i].ID < out[j].ID
	})
	writeJSON(w, 200, map[string]any{"total": len(out), "gateways": out})
}

func gatewayRank(status string) int {
	switch status {
	case "open":
		return 0
	case "key_valid":
		return 1
	case "auth_required":
		return 2
	case "pending":
		return 3
	case "blocked":
		return 4
	case "error":
		return 5
	default:
		return 6
	}
}

type statsResponse struct {
	Now            time.Time                    `json:"now"`
	Items          int                          `json:"items"`
	Extreme        int                          `json:"extreme"`
	Freebies       int                          `json:"freebies"`
	WithKeys       int                          `json:"with_keys"`
	Pushed         int                          `json:"pushed"`
	Outbox         int                          `json:"outbox"`
	Last24h        int                          `json:"last_24h"`
	BySource       map[string]int               `json:"by_source"`
	ByVerdict      map[string]int               `json:"by_verdict"`
	ByCategory     map[string]int               `json:"by_category"`
	Gateways       int                          `json:"gateways"`
	GatewaysStatus map[string]int               `json:"gateways_status"`
	OpenGateways   int                          `json:"open_gateways"`
	FreeModelCount int                          `json:"free_model_count"`
	KeysDelivered  int                          `json:"keys_delivered"`
	KeysStored     int                          `json:"keys_stored"`
	States         map[string]map[string]string `json:"states"`
	DataDir        string                       `json:"data_dir"`
	TelegramOn     bool                         `json:"telegram_enabled"`
	AIOn           bool                         `json:"ai_enabled"`
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	items := s.Store.ListItems()
	resp := statsResponse{
		Now: now, Items: len(items),
		BySource: map[string]int{}, ByVerdict: map[string]int{}, ByCategory: map[string]int{},
		GatewaysStatus: map[string]int{}, States: s.Store.ReadStates(),
		Outbox: len(s.Store.ListOutbox()), DataDir: s.Cfg.DataDir,
		TelegramOn: s.Cfg.TelegramEnabled, AIOn: s.Cfg.AIBASEURL != "" && s.Cfg.AIAPIKey != "" && s.Cfg.AIModel != "",
	}
	for _, it := range items {
		resp.BySource[it.Source]++
		resp.ByVerdict[it.Verdict]++
		resp.ByCategory[it.Category]++
		if it.Extreme {
			resp.Extreme++
		}
		if it.Verdict == "freebie" || it.Verdict == "extreme" || it.Verdict == "verified" {
			resp.Freebies++
		}
		if len(it.Keys) > 0 {
			resp.WithKeys++
		}
		if it.PushedAt != nil {
			resp.Pushed++
		}
		if now.Sub(it.FirstSeenAt) <= 24*time.Hour {
			resp.Last24h++
		}
	}
	gws := s.Store.ListGateways()
	resp.Gateways = len(gws)
	for _, g := range gws {
		resp.GatewaysStatus[g.Status]++
		if g.Status == "open" || g.Status == "key_valid" {
			resp.OpenGateways++
		}
		resp.FreeModelCount += g.FreeCount
	}
	keys := s.Store.ListKeys()
	resp.KeysStored = len(keys)
	for _, k := range keys {
		if k.Status == "active" && k.Verified {
			resp.KeysDelivered++
		}
	}
	writeJSON(w, 200, resp)
}

func keyReady(k *model.Key) map[string]any {
	envKey := strings.TrimSpace(k.EnvKey)
	if envKey == "" {
		envKey = "OPENAI_API_KEY"
	}
	ready := map[string]any{
		"env_key": envKey,
		"env":     envKey + "=" + k.Key,
	}
	if strings.TrimSpace(k.BaseURL) != "" {
		modelName := k.Model
		if modelName == "" {
			modelName = "<model>"
		}
		ready["openai"] = map[string]string{
			"base_url": k.BaseURL,
			"api_key":  k.Key,
			"model":    modelName,
		}
		ready["curl"] = fmt.Sprintf("curl -sS %s/chat/completions -H 'Authorization: Bearer %s' -H 'Content-Type: application/json' -d '{\"model\":\"%s\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}'",
			strings.TrimRight(k.BaseURL, "/"), k.Key, modelName)
	}
	if strings.TrimSpace(k.AnthropicBaseURL) != "" {
		ready["anthropic"] = map[string]string{
			"base_url":   k.AnthropicBaseURL,
			"auth_token": k.Key,
			"model":      k.Model,
		}
	}
	return ready
}

func (s *Server) handleProviders(w http.ResponseWriter, r *http.Request) {
	providers := s.Store.ListProviders()
	flows := s.Store.ListFlows()
	flowMap := map[string]*model.Flow{}
	for _, f := range flows {
		flowMap[f.ID] = f
	}
	writeJSON(w, 200, map[string]any{
		"total": len(providers), "providers": providers, "flows": flowMap,
	})
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	flows := s.Store.ListFlows()
	writeJSON(w, 200, map[string]any{"total": len(flows), "flows": flows})
}
func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	all := parseBoolParam(q.Get("all"))
	keys := s.Store.ListKeys()
	views := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		if status != "" {
			if strings.ToLower(k.Status) != status {
				continue
			}
		} else if !all && !(k.Status == "active" && k.Verified) {
			continue
		}
		views = append(views, map[string]any{
			"id":                 k.ID,
			"provider":           k.Provider,
			"label":              k.Label,
			"base_url":           k.BaseURL,
			"key":                k.Key,
			"model":              k.Model,
			"models":             k.Models,
			"env_key":            k.EnvKey,
			"anthropic_base_url": k.AnthropicBaseURL,
			"limits":             k.Limits,
			"source":             k.Source,
			"source_item_id":     k.SourceItemID,
			"source_url":         k.SourceURL,
			"status":             k.Status,
			"verified":           k.Verified,
			"verify_status":      k.VerifyStatus,
			"verify_model":       k.VerifyModel,
			"verify_reply":       k.VerifyReply,
			"verify_ms":          k.VerifyMS,
			"last_error":         k.LastError,
			"usage_note":         k.UsageNote,
			"obtained_at":        k.ObtainedAt,
			"verified_at":        k.VerifiedAt,
			"last_checked_at":    k.LastCheckedAt,
			"ready":              keyReady(k),
		})
	}
	if strings.EqualFold(q.Get("format"), "env") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, k := range keys {
			if status != "" {
				if strings.ToLower(k.Status) != status {
					continue
				}
			} else if !all && !(k.Status == "active" && k.Verified) {
				continue
			}
			envKey := k.EnvKey
			if envKey == "" {
				envKey = "OPENAI_API_KEY"
			}
			fmt.Fprintf(w, "# %s (%s) status=%s verified=%t\n", k.Label, k.Provider, k.Status, k.Verified)
			fmt.Fprintf(w, "%s=%s\n", envKey, k.Key)
			if k.BaseURL != "" {
				fmt.Fprintf(w, "# base_url=%s model=%s\n", k.BaseURL, k.Model)
			}
			w.Write([]byte("\n"))
		}
		return
	}
	writeJSON(w, 200, map[string]any{"total": len(views), "keys": views})
}

func (s *Server) handleAcquire(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeJSON(w, 403, map[string]string{"error": "admin token required"})
		return
	}
	if _, ok := s.Sched.Jobs["acquire"]; !ok {
		writeJSON(w, 400, map[string]string{"error": "acquire job disabled (HUNTER_AUTO_ACQUIRE=false)"})
		return
	}
	if parseBoolParam(r.URL.Query().Get("sync")) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		writeJSON(w, 200, s.Sched.RunJob(ctx, "acquire"))
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		s.Sched.RunJob(ctx, "acquire")
	}()
	writeJSON(w, 202, map[string]string{"ok": "queued", "job": "acquire"})
}

func (s *Server) handleStates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Store.ReadStates())
}

type rssXML struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title       string    `xml:"title"`
	Link        string    `xml:"link"`
	Description string    `xml:"description"`
	Generator   string    `xml:"generator"`
	Items       []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
	PubDate     string `xml:"pubDate"`
	GUID        string `xml:"guid"`
	Category    string `xml:"category,omitempty"`
}

func (s *Server) handleRSS(w http.ResponseWriter, r *http.Request) {
	items, _ := s.filteredItems(r.URL.Query())
	if len(items) > 80 {
		items = items[:80]
	}
	base := "http://" + r.Host
	feed := rssXML{Version: "2.0", Channel: rssChannel{
		Title:       "BulletProofFreeTokenHunter",
		Link:        base + "/",
		Description: "Live free LLM token, quota, API key, and gateway signals",
		Generator:   "BulletProofFreeTokenHunter",
	}}
	for _, it := range items {
		desc := it.Summary
		if desc == "" {
			desc = it.Reason
		}
		if len(it.Keys) > 0 || len(it.Codes) > 0 {
			// Do not leak raw keys into a public RSS feed.
			desc += fmt.Sprintf(" [%d keys, %d codes present in item API]", len(it.Keys), len(it.Codes))
		}
		feed.Channel.Items = append(feed.Channel.Items, rssItem{
			Title:       fmt.Sprintf("[%s %d] %s", strings.ToUpper(it.Verdict), it.Score, it.Title),
			Link:        it.URL,
			Description: html.EscapeString(desc),
			PubDate:     it.FirstSeenAt.UTC().Format(time.RFC1123Z),
			GUID:        it.ID,
			Category:    it.Source + "/" + it.Category,
		})
	}
	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	_, _ = w.Write([]byte(xml.Header))
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	_ = enc.Encode(feed)
}

func (s *Server) adminOK(r *http.Request) bool {
	token := strings.TrimSpace(s.Cfg.AdminToken)
	if token == "" {
		return false
	}
	got := strings.TrimSpace(r.Header.Get("X-Admin-Token"))
	if got == "" {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			got = strings.TrimSpace(auth[7:])
		}
	}
	if got == "" {
		got = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	return got == token
}

func (s *Server) handleCollect(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeJSON(w, 403, map[string]string{"error": "admin token required (set HUNTER_ADMIN_TOKEN and send X-Admin-Token)"})
		return
	}
	job := strings.TrimSpace(r.URL.Query().Get("job"))
	syncMode := parseBoolParam(r.URL.Query().Get("sync"))
	if job == "" || job == "all" {
		if syncMode {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
			defer cancel()
			results := s.Sched.RunOnce(ctx)
			writeJSON(w, 200, map[string]any{"ok": true, "results": results})
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			for _, n := range s.Sched.JobNames() {
				if n == "verify" || n == "push" {
					continue
				}
				s.Sched.RunJob(ctx, n)
			}
		}()
		writeJSON(w, 202, map[string]any{"ok": true, "queued": "all", "jobs": s.Sched.JobNames()})
		return
	}
	if _, ok := s.Sched.Jobs[job]; !ok {
		writeJSON(w, 404, map[string]string{"error": "unknown job", "jobs": strings.Join(s.Sched.JobNames(), ",")})
		return
	}
	if syncMode {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		res := s.Sched.RunJob(ctx, job)
		writeJSON(w, 200, res)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		s.Sched.RunJob(ctx, job)
	}()
	writeJSON(w, 202, map[string]string{"ok": "queued", "job": job})
}

func (s *Server) handleFlush(w http.ResponseWriter, r *http.Request) {
	if !s.adminOK(r) {
		writeJSON(w, 403, map[string]string{"error": "admin token required"})
		return
	}
	if !s.Cfg.TelegramEnabled {
		writeJSON(w, 400, map[string]string{"error": "telegram not configured"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.Push.Flush(ctx); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "outbox_left": len(s.Store.ListOutbox())})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(indexHTML))
}

const indexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BulletProofFreeTokenHunter</title>
<style>
:root{--bg:#0b0f14;--panel:#121821;--line:#1f2a37;--text:#e6edf3;--muted:#8b98a9;--accent:#3fb950;--hot:#f85149;--warn:#d29922;--blue:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid var(--line);background:#0e141c;position:sticky;top:0;z-index:2}
h1{font-size:16px;margin:0;letter-spacing:.04em}
h1 span{color:var(--accent)}
.stats{display:flex;flex-wrap:wrap;gap:8px}
.stat{border:1px solid var(--line);background:var(--panel);padding:4px 10px;border-radius:6px;font-size:12px;color:var(--muted)}
.stat b{color:var(--text);font-size:13px}
main{padding:16px;display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:1100px){main{grid-template-columns:1fr}}
section{background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden;min-width:0}
section h2{font-size:13px;margin:0;padding:10px 12px;border-bottom:1px solid var(--line);color:var(--muted);text-transform:uppercase;letter-spacing:.06em;display:flex;justify-content:space-between}
.list{max-height:70vh;overflow:auto}
.item{padding:10px 12px;border-bottom:1px solid var(--line)}
.item:last-child{border-bottom:0}
.item .t{font-weight:600;color:var(--text);word-break:break-word}
.item .m{color:var(--muted);font-size:12px;margin-top:3px;word-break:break-word}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;margin-right:4px;border:1px solid var(--line)}
.verdict-extreme{color:#fff;background:var(--hot);border-color:var(--hot)}
.verdict-freebie{color:#fff;background:#238636;border-color:#238636}
.verdict-verified{color:#fff;background:#1f6feb;border-color:#1f6feb}
.verdict-candidate{color:#0b0f14;background:var(--warn);border-color:var(--warn)}
.verdict-noise{color:var(--muted)}
.k{color:var(--blue)}
a{color:var(--blue);text-decoration:none}
a:hover{text-decoration:underline}
.controls{display:flex;gap:8px;flex-wrap:wrap;padding:12px 18px 0}
input,select,button{background:#0b1118;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:6px 9px;font:inherit}
button{cursor:pointer}
.muted{color:var(--muted)}
.badge-ok{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;color:#fff;background:#238636;margin-right:6px}
.keycard{padding:12px;border-bottom:1px solid var(--line)}
.keycard:last-child{border-bottom:0}
.keyrow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0}
.keyval{background:#0b1118;border:1px solid var(--line);border-radius:6px;padding:5px 8px;color:var(--blue);word-break:break-all}
.copybtn{padding:5px 10px;font-size:12px}
.snippet{margin:8px 0 0;padding:8px;background:#0b1118;border:1px solid var(--line);border-radius:6px;color:var(--muted);white-space:pre-wrap;word-break:break-all;font-size:12px}
</style>
</head>
<body>
<header>
  <h1>BulletProof<span>FreeTokenHunter</span></h1>
  <div class="stats" id="stats"><span class="stat">loading…</span></div>
</header>
<div class="controls">
  <input id="q" placeholder="search title/content/tags/keys" style="min-width:260px">
  <select id="verdict">
    <option value="">all verdicts</option><option>extreme</option><option>freebie</option><option>verified</option><option>candidate</option><option>noise</option>
  </select>
  <select id="source"><option value="">all sources</option></select>
  <select id="sort">
    <option value="new">newest</option><option value="score">top score</option><option value="extreme">extreme only</option>
  </select>
  <button id="refresh">refresh</button>
  <span class="muted" id="updated"></span>
</div>
<main>
  <section style="grid-column:1/-1">
    <h2><span>Delivered API Keys</span><span id="keyCount"></span></h2>
    <div id="keys"></div>
  </section>
  <section>
    <h2><span>Signals</span><span id="itemCount"></span></h2>
    <div class="list" id="items"></div>
  </section>
  <section>
    <h2><span>Gateways</span><span id="gwCount"></span></h2>
    <div class="list" id="gateways"></div>
  </section>
</main>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt=n=>{n=Number(n||0);if(n>=1e12)return (n/1e12).toFixed(2)+'T';if(n>=1e9)return (n/1e9).toFixed(2)+'B';if(n>=1e6)return (n/1e6).toFixed(1)+'M';if(n>=1e3)return (n/1e3).toFixed(1)+'K';return String(n)};
async function load(){
  const p=new URLSearchParams();
  const q=$('q').value.trim(), v=$('verdict').value, s=$('source').value, sort=$('sort').value;
  if(q)p.set('q',q); if(v)p.set('verdict',v); if(s)p.set('source',s);
  p.set('limit','150');
  if(sort==='extreme')p.set('extreme','1');
  const [st,it,gw,keysResp]=await Promise.all([fetch('/api/stats').then(r=>r.json()),fetch('/api/items?'+p).then(r=>r.json()),fetch('/api/gateways').then(r=>r.json()),fetch('/api/keys').then(r=>r.json())]);
  let items=it.items||[];
  const keys=keysResp.keys||[];
  $('keyCount').textContent=keys.length+' ready';
  $('keys').innerHTML=keys.map(k=>{
    const r=k.ready||{};
    const line=(r.env||'')+(r.curl?'\n'+r.curl:'');
    return '<div class="keycard"><div class="t"><span class="badge-ok">VERIFIED</span> '+esc(k.label||k.provider)+' <span class="muted">('+esc(k.provider)+')</span></div>'+
      '<div class="keyrow"><code class="keyval">'+esc(k.key)+'</code><button class="copybtn" data-copy="'+esc(k.key)+'">copy key</button></div>'+
      '<div class="m">base <code>'+esc(k.base_url)+'</code> · model <code>'+esc(k.model||'')+'</code>'+(k.verify_model?' → routed <code>'+esc(k.verify_model)+'</code>':'')+' · HTTP '+esc(k.verify_status||'')+' · '+esc(k.verify_ms||0)+'ms</div>'+
      (k.usage_note?'<div class="m">'+esc(k.usage_note)+'</div>':'')+
      '<pre class="snippet">'+esc(line)+'</pre>'+
      '<div class="m" style="margin-top:6px">'+(k.source_url?'<a href="'+esc(k.source_url)+'" target="_blank" rel="noopener">source</a>':'')+'</div></div>';
  }).join('')||'<div class="keycard muted">no active key delivered yet — the acquire job will fill this</div>';
  if(sort==='score')items.sort((a,b)=>(b.score-a.score)||String(b.first_seen_at).localeCompare(String(a.first_seen_at)));
  const srcSel=$('source');
  if(srcSel.options.length===1){
    Object.keys(st.by_source||{}).sort().forEach(k=>{const o=document.createElement('option');o.value=k;o.textContent=k+' ('+st.by_source[k]+')';srcSel.appendChild(o)});
  }
  $('stats').innerHTML=[['items',st.items],['extreme',st.extreme],['freebies',st.freebies],['keys',st.keys_delivered],['gateways',st.gateways],['open gw',st.open_gateways],['free models',st.free_model_count],['24h',st.last_24h],['outbox',st.outbox],['pushed',st.pushed]].map(([k,v])=>'<span class="stat">'+k+' <b>'+esc(v)+'</b></span>').join('');
  $('itemCount').textContent=(it.total??items.length)+' total';
  $('gwCount').textContent=(gw.total??0)+' tracked';
  $('items').innerHTML=items.map(x=>{
    const tags=(x.tags||[]).slice(0,8).map(t=>'<span class="tag">'+esc(t)+'</span>').join('');
    const quota=(x.quota_daily||x.quota_total)?'quota <span class="k">daily='+esc(fmt(x.quota_daily))+' total='+esc(fmt(x.quota_total))+'</span> ': '';
    const keys=(x.keys||[]).length?'<span class="tag">'+x.keys.length+' keys</span>':'';
    const codes=(x.codes||[]).length?'<span class="tag">'+x.codes.length+' codes</span>':'';
    const link=x.url?'<a href="'+esc(x.url)+'" target="_blank" rel="noopener">source</a> · ':'';
    return '<div class="item"><div class="t"><span class="tag verdict-'+esc(x.verdict)+'">'+esc(String(x.verdict||'').toUpperCase())+' '+esc(x.score)+'</span> '+esc(x.title)+'</div>'+
      '<div class="m">'+link+'<span class="k">'+esc(x.source)+'</span>'+(x.provider?' · '+esc(x.provider):'')+(x.category?' · '+esc(x.category):'')+(x.obtain?' · '+esc(x.obtain):'')+' · '+esc(x.id)+'</div>'+
      '<div class="m">'+quota+keys+codes+(x.base_url?'base <span class="k">'+esc(x.base_url)+'</span> ':'')+(x.friction||[]).map(f=>'<span class="tag">'+esc(f)+'</span>').join('')+'</div>'+
      '<div class="m">'+esc((x.summary||'').slice(0,260))+'</div>'+
      '<div class="m">'+tags+'</div></div>';
  }).join('')||'<div class="item muted">no items</div>';
  const gws=gw.gateways||[];
  $('gateways').innerHTML=gws.map(g=>{
    const st=g.status||'pending'; const col=(st==='open'||st==='key_valid')?'var(--accent)':(st==='dead'||st==='error')?'var(--muted)':'var(--warn)';
    return '<div class="item"><div class="t"><span style="color:'+col+'">['+esc(st)+']</span> '+esc(g.host)+' <span class="muted">('+esc(g.http_status||0)+', '+esc(g.latency_ms||0)+'ms)</span></div>'+
      '<div class="m"><a href="'+esc(g.base_url)+'" target="_blank" rel="noopener">'+esc(g.base_url)+'</a></div>'+
      '<div class="m">models=<span class="k">'+esc(g.models_count||0)+'</span> free=<span class="k">'+esc(g.free_count||0)+'</span> key='+esc(g.key_status||'none')+' src='+esc(g.source||'')+(g.last_error?' · err='+esc(g.last_error):'')+'</div>'+
      ((g.free_models||[]).length?'<div class="m">free: '+esc((g.free_models||[]).slice(0,12).join(', '))+(g.free_models.length>12?' …':'')+'</div>':'')+
      '</div>';
  }).join('')||'<div class="item muted">no gateways yet</div>';
  $('updated').textContent='updated '+new Date().toLocaleTimeString();
}
let timer=null;
$('q').addEventListener('input',()=>{clearTimeout(timer);timer=setTimeout(load,350)});
['verdict','source','sort'].forEach(id=>$(id).addEventListener('change',load));
$('refresh').addEventListener('click',load);
document.addEventListener('click',e=>{const b=e.target.closest('.copybtn');if(!b)return;const v=b.dataset.copy||'';if(navigator.clipboard)navigator.clipboard.writeText(v);b.textContent='copied';setTimeout(()=>b.textContent='copy key',1200)});
load(); setInterval(load,20000);
</script>
</body>
</html>
`
