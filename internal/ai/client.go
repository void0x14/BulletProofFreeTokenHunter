package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
)

type Client struct {
	BaseURL string
	APIKey  string
	Model   string
	HTTP    *httpclient.Client
}

type Analysis struct {
	Score   int      `json:"score"`
	Verdict string   `json:"verdict"`
	Reason  string   `json:"reason"`
	Tags    []string `json:"tags"`
}

func New(baseURL, apiKey, modelName string, timeout time.Duration) *Client {
	if strings.TrimSpace(baseURL) == "" || strings.TrimSpace(apiKey) == "" || strings.TrimSpace(modelName) == "" {
		return nil
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), APIKey: apiKey, Model: modelName, HTTP: httpclient.New(timeout)}
}

func (c *Client) endpoint() string {
	if strings.HasSuffix(c.BaseURL, "/chat/completions") {
		return c.BaseURL
	}
	if strings.HasSuffix(c.BaseURL, "/v1") {
		return c.BaseURL + "/chat/completions"
	}
	return c.BaseURL + "/v1/chat/completions"
}

// Analyze asks an OpenAI-compatible endpoint to judge an ambiguous signal.
func (c *Client) Analyze(ctx context.Context, it *model.Item) (*Analysis, error) {
	if c == nil {
		return nil, fmt.Errorf("ai not configured")
	}
	content := it.Title + "\n" + it.Summary + "\n" + it.Content
	if len(content) > 6000 {
		content = content[:6000]
	}
	system := "You hunt free LLM API tokens/credits/quota. Return ONLY compact JSON: {\"score\":0-100,\"verdict\":\"extreme|freebie|candidate|noise\",\"reason\":\"short\",\"tags\":[\"...\"]}. Score 90+ only if it is a real working free token/API/quota source; noise for ads/help/questions without a free token offer."
	user := "Title: " + it.Title + "\nSource: " + it.Source + "\nURL: " + it.URL + "\n\n" + content
	payload := map[string]any{
		"model":       c.Model,
		"temperature": 0,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
	}
	body, _ := json.Marshal(payload)
	resp, err := c.HTTP.PostJSON(ctx, c.endpoint(), map[string]string{"Authorization": "Bearer " + c.APIKey}, body)
	if err != nil {
		return nil, err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, fmt.Errorf("ai http %d: %s", resp.Status, strings.TrimSpace(string(resp.Body))[:min(len(resp.Body), 200)])
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(resp.Body, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Choices) == 0 {
		return nil, fmt.Errorf("ai: empty choices")
	}
	raw := strings.TrimSpace(parsed.Choices[0].Message.Content)
	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "{"); i > 0 {
		raw = raw[i:]
	}
	if j := strings.LastIndex(raw, "}"); j >= 0 && j+1 < len(raw) {
		raw = raw[:j+1]
	}
	var a Analysis
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return nil, err
	}
	if a.Score < 0 {
		a.Score = 0
	}
	if a.Score > 100 {
		a.Score = 100
	}
	return &a, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
