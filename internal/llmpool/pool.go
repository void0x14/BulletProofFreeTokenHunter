package llmpool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
)

type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type FunctionDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

type Tool struct {
	Type     string      `json:"type"`
	Function FunctionDef `json:"function"`
}

type Message struct {
	Role       string     `json:"role"`
	Content    any        `json:"content,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	Name       string     `json:"name,omitempty"`
}

type Result struct {
	Content   string
	ToolCalls []ToolCall
	Model     string
	Provider  string
	KeyID     string
}

type Pool struct {
	Store *store.Store
	HTTP  *httpclient.Client
	Log   *log.Logger

	mu       sync.Mutex
	cooldown map[string]time.Time
}

func New(st *store.Store, httpClient *httpclient.Client, logger *log.Logger) *Pool {
	return &Pool{Store: st, HTTP: httpClient, Log: logger, cooldown: map[string]time.Time{}}
}

func (p *Pool) logf(format string, args ...any) {
	if p.Log != nil {
		p.Log.Printf(format, args...)
	}
}

func (p *Pool) isCooling(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.cooldown[id]
	return ok && time.Now().Before(until)
}

func (p *Pool) coolDown(id string, d time.Duration) {
	p.mu.Lock()
	p.cooldown[id] = time.Now().Add(d)
	p.mu.Unlock()
}

func (p *Pool) candidates() []*model.Key {
	all := p.Store.ListKeys()
	var out []*model.Key
	for _, k := range all {
		if k == nil || !k.Verified || k.Status != "active" || strings.TrimSpace(k.Key) == "" || strings.TrimSpace(k.BaseURL) == "" {
			continue
		}
		out = append(out, k)
	}
	score := func(k *model.Key) int {
		s := 0
		hay := strings.ToLower(k.Provider + " " + k.Model + " " + strings.Join(k.Models, " "))
		if strings.Contains(hay, "deepseek") {
			s += 100
		}
		if strings.Contains(strings.ToLower(k.Provider), "vllm-sr") {
			s += 50
		}
		if k.Model != "" {
			s += 5
		}
		return s
	}
	sort.SliceStable(out, func(i, j int) bool {
		si, sj := score(out[i]), score(out[j])
		if si == sj {
			return out[i].ObtainedAt.After(out[j].ObtainedAt)
		}
		return si > sj
	})
	return out
}

func endpoint(base string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if strings.HasSuffix(base, "/chat/completions") {
		return base
	}
	if strings.HasSuffix(base, "/v1") {
		return base + "/chat/completions"
	}
	return base + "/v1/chat/completions"
}

// Chat sends an OpenAI-compatible chat completion request, rotating through
// active keys and their model variants on 429/5xx/timeouts.
func (p *Pool) Chat(ctx context.Context, messages []Message, tools []Tool) (*Result, error) {
	if p == nil || p.Store == nil || p.HTTP == nil {
		return nil, errors.New("llm pool not configured")
	}
	var lastErr string
	for round := 0; round < 16; round++ {
		cands := p.candidates()
		if len(cands) == 0 {
			return nil, errors.New("no active verified LLM key in pool")
		}
		for _, k := range cands {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if p.isCooling(k.ID) {
				continue
			}
			var modelNames []string
			seenModel := map[string]bool{}
			addModel := func(m string) {
				m = strings.TrimSpace(m)
				if m != "" && !seenModel[m] {
					seenModel[m] = true
					modelNames = append(modelNames, m)
				}
			}
			addModel(k.Model)
			for _, m := range k.Models {
				addModel(m)
			}
			if len(modelNames) == 0 {
				addModel("vllm-sr/mobius-1-flash")
			}
			keyDead := false
			for _, modelName := range modelNames {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				payload := map[string]any{
					"model":       modelName,
					"messages":    messages,
					"temperature": 0,
				}
				if len(tools) > 0 {
					payload["tools"] = tools
					payload["tool_choice"] = "auto"
				}
				body, _ := json.Marshal(payload)
				reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
				resp, err := p.HTTP.PostJSON(reqCtx, endpoint(k.BaseURL),
					map[string]string{"Authorization": "Bearer " + k.Key, "Accept": "application/json"}, body)
				cancel()
				if err != nil {
					lastErr = err.Error()
					p.coolDown(k.ID, time.Second)
					continue
				}
				if resp.Status == 401 || resp.Status == 403 {
					lastErr = fmt.Sprintf("llm key %s rejected http %d", k.ID, resp.Status)
					k.Status = "invalid"
					k.Verified = false
					k.LastError = lastErr
					_ = p.Store.SaveKey(k)
					p.coolDown(k.ID, time.Hour)
					keyDead = true
					break
				}
				if resp.Status == 429 || resp.Status >= 500 {
					lastErr = fmt.Sprintf("llm http %d: %s", resp.Status, truncate(string(resp.Body), 180))
					p.coolDown(k.ID, time.Second)
					continue
				}
				if resp.Status < 200 || resp.Status >= 300 {
					lastErr = fmt.Sprintf("llm http %d: %s", resp.Status, truncate(string(resp.Body), 180))
					p.coolDown(k.ID, 5*time.Second)
					continue
				}
				var out struct {
					Model   string `json:"model"`
					Choices []struct {
						Message struct {
							Content   string     `json:"content"`
							ToolCalls []ToolCall `json:"tool_calls"`
						} `json:"message"`
					} `json:"choices"`
				}
				if err := json.Unmarshal(resp.Body, &out); err != nil {
					lastErr = "llm response parse: " + err.Error()
					continue
				}
				if len(out.Choices) == 0 {
					lastErr = "llm response had no choices"
					continue
				}
				msg := out.Choices[0].Message
				return &Result{
					Content:   msg.Content,
					ToolCalls: msg.ToolCalls,
					Model:     out.Model,
					Provider:  k.Provider,
					KeyID:     k.ID,
				}, nil
			}
			if keyDead {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	if lastErr == "" {
		lastErr = "all LLM keys are cooling down"
	}
	return nil, errors.New("llm pool failed: " + lastErr)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > n {
		return s[:n]
	}
	return s
}
