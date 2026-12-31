package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

func jsonNumberish(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return 0, false
		}
		return f, true
	case float64:
		return x, true
	case string:
		var f float64
		if _, err := fmt.Sscanf(strings.TrimSpace(x), "%f", &f); err != nil {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

func jsonStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// CollectLiteLLM scans BerriAI/litellm's model_prices_and_context_window.json
// for chat models with zero input+output cost (excluding local runtimes).
func CollectLiteLLM(ctx context.Context, client *httpclient.Client, sink Sink, rawURL string) (int, error) {
	resp, err := client.Get(ctx, rawURL, map[string]string{"Accept": "application/json"})
	if err != nil {
		return 0, err
	}
	if resp.Status != 200 {
		return 0, fmt.Errorf("litellm %s: http %d", rawURL, resp.Status)
	}
	dec := json.NewDecoder(bytes.NewReader(resp.Body))
	dec.UseNumber()
	var root map[string]map[string]any
	if err := dec.Decode(&root); err != nil {
		return 0, err
	}
	skipProviders := map[string]bool{
		"ollama": true, "ollama_chat": true, "lemonade": true, "vllm": true, "lm_studio": true,
		"litellm_proxy": true, "openai_compatible": true, "custom_openai": true, "hosted_vllm": true,
	}
	created := 0
	for key, entry := range root {
		if key == "sample_spec" || entry == nil {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(jsonStr(entry["mode"])))
		if mode != "chat" {
			continue
		}
		provider := strings.TrimSpace(jsonStr(entry["litellm_provider"]))
		if provider == "" || skipProviders[strings.ToLower(provider)] {
			continue
		}
		in, inOK := jsonNumberish(entry["input_cost_per_token"])
		out, outOK := jsonNumberish(entry["output_cost_per_token"])
		if !inOK || !outOK || in != 0 || out != 0 {
			continue
		}
		ctxLen := ""
		if v, ok := entry["max_input_tokens"]; ok {
			ctxLen = fmt.Sprint(v)
		}
		outLen := ""
		if v, ok := entry["max_output_tokens"]; ok {
			outLen = fmt.Sprint(v)
		}
		summary := fmt.Sprintf("litellm free chat model on %s (input=0 output=0)", provider)
		content := fmt.Sprintf("provider=%s\nmodel=%s\ninput_cost_per_token=0\noutput_cost_per_token=0\nmax_input_tokens=%s\nmax_output_tokens=%s\nsource=%s",
			provider, key, ctxLen, outLen, rawURL)
		it := &model.Item{
			Source:     "litellm",
			ExternalID: key,
			URL:        rawURL,
			Title:      fmt.Sprintf("litellm free model: %s", key),
			Summary:    summary,
			Content:    textutil.TruncateRunes(content, 4000),
			Kind:       "catalog",
			Category:   "ai",
			Obtain:     "free",
			Provider:   provider,
			Tags:       []string{"catalog", "free-model", "litellm", provider},
		}
		isNew, serr := sink.Submit(ctx, it)
		if serr != nil {
			return created, serr
		}
		if isNew {
			created++
		}
	}
	return created, nil
}
