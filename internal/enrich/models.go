package enrich

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

type ModelInfo struct {
	ID          string
	Name        string
	Description string
	Provider    string
	Free        bool
	FreeReason  string
}

var (
	freeIDRe    = regexp.MustCompile(`(?i)(?:^|[/:_.\-\s(])free(?:$|[/:_.\-\s)])|(?:^|[/:_.-])free$`)
	stealthIDRe = regexp.MustCompile(`(?i)(?:^|[/:_.-])(stealth|unlocked|abliterated|uncensored)(?:$|[/:_.-])`)
)

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func zeroField(v any) (zero bool, found bool) {
	if v == nil {
		return false, false
	}
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return false, false
		}
		return f == 0, true
	case float64:
		return x == 0, true
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return false, false
		}
		f, err := json.Number(s).Float64()
		if err != nil {
			return false, false
		}
		return f == 0, true
	}
	return false, false
}

func mapPath(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm := asMap(cur)
		if mm == nil {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

// CheckModelFree inspects one model object (catalog or /v1/models) for free
// or stealth signals.
func CheckModelFree(entry map[string]any, id, name string) (bool, string) {
	if b, ok := entry["isFree"].(bool); ok && b {
		return true, "isFree"
	}
	if p := asMap(entry["pricing"]); p != nil {
		if z, ok := zeroField(p["prompt"]); ok && z {
			if c, ok2 := zeroField(p["completion"]); !ok2 || c {
				return true, "pricing.prompt=0"
			}
		}
		if z, ok := zeroField(p["input"]); ok && z {
			if o, ok2 := zeroField(p["output"]); !ok2 || o {
				return true, "pricing.input=0"
			}
		}
	}
	if cost := asMap(entry["cost"]); cost != nil {
		if text := asMap(cost["text"]); text != nil {
			zi, oki := zeroField(mapPath(text, "input", "price"))
			zo, oko := zeroField(mapPath(text, "output", "price"))
			if oki && zi && (!oko || zo) {
				return true, "cost.text=0"
			}
		}
	}
	idName := strings.ToLower(id + " " + name)
	if freeIDRe.MatchString(idName) {
		return true, "id-free"
	}
	if stealthIDRe.MatchString(idName) {
		return true, "stealth"
	}
	return false, ""
}

func decodeAny(body []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	return root, nil
}

func entriesFromContainer(v any) []map[string]any {
	switch x := v.(type) {
	case []any:
		var out []map[string]any
		for _, item := range x {
			if m := asMap(item); m != nil {
				out = append(out, m)
			}
		}
		return out
	case map[string]any:
		var out []map[string]any
		for k, val := range x {
			m := asMap(val)
			if m == nil {
				continue
			}
			if asString(m["id"]) == "" {
				m["id"] = k
			}
			out = append(out, m)
		}
		return out
	}
	return nil
}

func extractModelEntries(root any) ([]map[string]any, error) {
	if arr, ok := root.([]any); ok {
		var out []map[string]any
		for _, it := range arr {
			if m := asMap(it); m != nil {
				out = append(out, m)
			}
		}
		return out, nil
	}
	rm := asMap(root)
	if rm == nil {
		return nil, errors.New("unexpected models JSON root")
	}
	for _, key := range []string{"data", "models", "result"} {
		if v, ok := rm[key]; ok {
			if entries := entriesFromContainer(v); entries != nil {
				return entries, nil
			}
		}
	}
	return nil, errors.New("no model array found in JSON")
}

// ParseModels parses the common /v1/models and gateway catalog shapes.
func ParseModels(body []byte) ([]ModelInfo, error) {
	root, err := decodeAny(body)
	if err != nil {
		return nil, err
	}
	entries, err := extractModelEntries(root)
	if err != nil {
		return nil, err
	}
	out := make([]ModelInfo, 0, len(entries))
	for _, e := range entries {
		id := asString(e["id"])
		if id == "" {
			id = asString(e["model"])
		}
		if id == "" {
			continue
		}
		name := asString(e["name"])
		desc := asString(e["description"])
		provider := asString(e["owned_by"])
		if provider == "" {
			provider = asString(e["litellm_provider"])
		}
		free, reason := CheckModelFree(e, id, name)
		out = append(out, ModelInfo{ID: id, Name: name, Description: desc, Provider: provider, Free: free, FreeReason: reason})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no models in response")
	}
	return out, nil
}
