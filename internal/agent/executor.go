package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/mailbox"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
)

type FlowError struct {
	Step   int
	Op     string
	Reason string
	Err    error
}

func (e *FlowError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return fmt.Sprintf("flow step %d (%s): %s: %v", e.Step, e.Op, e.Reason, e.Err)
	}
	return fmt.Sprintf("flow step %d (%s): %s", e.Step, e.Op, e.Reason)
}

func (e *FlowError) Unwrap() error { return e.Err }

func chatEndpoint(base string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if strings.HasSuffix(base, "/chat/completions") {
		return base
	}
	if strings.HasSuffix(base, "/v1") {
		return base + "/chat/completions"
	}
	return base + "/v1/chat/completions"
}

func verifyKeyLive(ctx context.Context, hc *httpclient.Client, baseURL, key, modelName string, models []string) (workingModel, verifyModel, reply string, status int, ms int64, err error) {
	if hc == nil {
		return "", "", "", 0, 0, errors.New("http client missing")
	}
	seen := map[string]bool{}
	var cands []string
	add := func(m string) {
		m = strings.TrimSpace(m)
		if m != "" && !seen[m] {
			seen[m] = true
			cands = append(cands, m)
		}
	}
	add(modelName)
	for _, m := range models {
		add(m)
	}
	if len(cands) == 0 {
		return "", "", "", 0, 0, errors.New("no model to verify")
	}
	lastErr := ""
	for _, m := range cands {
		for attempt := 0; attempt < 2; attempt++ {
			payload, _ := json.Marshal(map[string]any{
				"model":      m,
				"messages":   []map[string]string{{"role": "user", "content": "Reply with exactly: OK"}},
				"max_tokens": 32,
			})
			start := time.Now()
			reqCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			resp, rerr := hc.PostJSON(reqCtx, chatEndpoint(baseURL), map[string]string{"Authorization": "Bearer " + key, "Accept": "application/json"}, payload)
			cancel()
			ms = time.Since(start).Milliseconds()
			if rerr != nil {
				lastErr = rerr.Error()
				break
			}
			status = resp.Status
			if resp.Status == 401 || resp.Status == 403 {
				return "", "", "", status, ms, fmt.Errorf("auth rejected http %d: %s", status, clip(string(resp.Body), 200))
			}
			if resp.Status == 429 || resp.Status >= 500 {
				lastErr = fmt.Sprintf("http %d: %s", resp.Status, clip(string(resp.Body), 200))
				if attempt == 0 {
					if serr := sleep(ctx, 2*time.Second); serr != nil {
						return "", "", "", status, ms, serr
					}
					continue
				}
				break
			}
			if resp.Status < 200 || resp.Status >= 300 {
				lastErr = fmt.Sprintf("http %d: %s", resp.Status, clip(string(resp.Body), 200))
				break
			}
			var out struct {
				Model   string `json:"model"`
				Choices []struct {
					Message struct {
						Content string `json:"content"`
					} `json:"message"`
				} `json:"choices"`
			}
			if json.Unmarshal(resp.Body, &out) != nil || len(out.Choices) == 0 {
				lastErr = "response was not a chat completion"
				break
			}
			verifyModel = out.Model
			reply = strings.TrimSpace(out.Choices[0].Message.Content)
			if len(reply) > 120 {
				reply = reply[:120]
			}
			return m, verifyModel, reply, status, ms, nil
		}
	}
	if lastErr == "" {
		lastErr = "verification failed"
	}
	return "", "", "", status, ms, errors.New(lastErr)
}

func randomPassword() string {
	buf := make([]byte, 10)
	_, _ = rand.Read(buf)
	return "Ht-" + hex.EncodeToString(buf) + "!9"
}

func (r *Runner) ExecuteFlow(ctx context.Context, flow *model.Flow, p *model.Provider) (*model.Key, *FlowError) {
	if flow == nil || p == nil {
		return nil, &FlowError{Reason: "nil flow/provider"}
	}
	p.FlowID = flow.ID
	usesEmail := false
	for _, st := range flow.Steps {
		if st.Op == "email_wait" || st.Op == "gmail_alias_create" || st.Op == "matamail_create" ||
			strings.Contains(st.Text, "{{email}}") || strings.Contains(st.URL, "{{email}}") ||
			strings.Contains(st.Body, "{{email}}") || strings.Contains(st.Expr, "{{email}}") {
			usesEmail = true
			break
		}
	}
	alias := ""
	if usesEmail && r.Mail != nil && r.Mail.Ready() {
		if a, err := r.Mail.GenerateAlias(p.ID); err == nil {
			alias = a
		}
	}
	password := randomPassword()
	seed := make([]byte, 4)
	_, _ = rand.Read(seed)
	runID := hex.EncodeToString(seed)
	ts := &toolSession{
		r: r, p: p, alias: alias, password: password,
		vars: map[string]string{
			"email": alias, "password": password,
			"run_id": runID, "username": "hunter" + runID,
		},
	}
	defer ts.close()

	for i, st := range flow.Steps {
		op := strings.TrimSpace(st.Op)
		stepNo := i + 1
		fail := func(reason string, err error) (*model.Key, *FlowError) {
			return nil, &FlowError{Step: stepNo, Op: op, Reason: reason, Err: err}
		}
		switch op {
		case "navigate":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			if err := as.Navigate(ctx, expandVars(st.URL, ts.vars)); err != nil {
				return fail("navigation failed", err)
			}
		case "wait":
			ms := st.WaitMS
			if ms <= 0 && st.TimeoutSec > 0 {
				ms = st.TimeoutSec * 1000
			}
			if ms <= 0 {
				ms = 500
			}
			if err := sleep(ctx, time.Duration(ms)*time.Millisecond); err != nil {
				return fail("wait cancelled", err)
			}
		case "click":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			if err := as.Click(ctx, st.BackendNodeID, expandVars(st.Selector, ts.vars), st.Role, expandVars(st.Text, ts.vars), st.X, st.Y); err != nil {
				if !st.Optional {
					return fail("click failed", err)
				}
			}
			_ = as.Wait(ctx, 300)
		case "type":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			if err := as.Type(ctx, st.BackendNodeID, expandVars(st.Selector, ts.vars), st.Role, expandVars(st.Text, ts.vars), expandVars(st.Value, ts.vars), st.Clear); err != nil {
				return fail("type failed", err)
			}
			_ = as.Wait(ctx, 150)
		case "press_key":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			if err := as.PressKey(ctx, expandVars(st.Key, ts.vars)); err != nil {
				return fail("key press failed", err)
			}
			_ = as.Wait(ctx, 200)
		case "get_value":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			val, err := as.ValueOf(ctx, st.BackendNodeID, expandVars(st.Selector, ts.vars), st.Role, expandVars(st.Text, ts.vars))
			if err != nil {
				return fail("get_value failed", err)
			}
			name := st.SaveAs
			if name == "" {
				name = "value"
			}
			ts.vars[name] = val
		case "assert_text":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			snap, err := as.Snapshot(ctx)
			if err != nil {
				return fail("snapshot failed", err)
			}
			want := expandVars(st.Text, ts.vars)
			if want != "" && !strings.Contains(snap.Text, want) {
				return fail("expected text not found: "+want, nil)
			}
		case "read_value":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			val, err := as.ValueOf(ctx, 0, expandVars(st.Selector, ts.vars), "", "")
			if err != nil {
				return fail("read_value failed", err)
			}
			name := st.SaveAs
			if name == "" {
				name = "value"
			}
			ts.vars[name] = val
		case "solve_turnstile":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			ok, err := as.SolveTurnstile(ctx)
			if err != nil {
				return fail("solve_turnstile failed", err)
			}
			if !ok {
				return fail("no turnstile widget found", nil)
			}
		case "gmail_alias_create":
			if r.Mail == nil || strings.TrimSpace(r.Mail.Cfg.User) == "" {
				return fail("IMAP user not configured", nil)
			}
			user := strings.TrimSpace(r.Mail.Cfg.User)
			parts := strings.SplitN(user, "@", 2)
			if len(parts) != 2 {
				return fail("invalid IMAP user", nil)
			}
			buf := make([]byte, 5)
			_, _ = rand.Read(buf)
			tag := hex.EncodeToString(buf)
			ts.alias = parts[0] + "+" + tag + "@" + parts[1]
			ts.mailKind = "imap"
			ts.vars["email"] = ts.alias
		case "matamail_create":
			mm := mailbox.NewMatamail()
			email, pass, err := mm.CreateAccount(ctx)
			if err != nil {
				return fail("matamail create failed", err)
			}
			ts.mailKind = "matamail"
			ts.matamail = mm
			ts.alias = email
			ts.password = pass
			ts.vars["email"] = email
			ts.vars["password"] = pass
		case "email_wait":
			ts.usedEmail = true
			timeout := st.TimeoutSec
			if timeout <= 0 {
				timeout = 90
			}
			var msgs []mailbox.Message
			var err error
			if ts.mailKind == "matamail" && ts.matamail != nil {
				msgs, err = ts.matamail.WaitFor(ctx, ts.alias, ts.password, time.Duration(timeout)*time.Second)
			} else {
				if r.Mail == nil || !r.Mail.Ready() || ts.alias == "" {
					return fail("mailbox not configured", nil)
				}
				msgs, err = r.Mail.WaitFor(ctx, ts.alias, time.Duration(timeout)*time.Second)
			}
			if err != nil {
				return fail("email wait failed", err)
			}
			match := expandVars(st.Match, ts.vars)
			var link, code string
			for _, m := range msgs {
				for _, l := range m.Links {
					if match == "" || strings.Contains(l, match) || strings.Contains(m.Text, match) {
						link = l
						break
					}
				}
				if link != "" {
					break
				}
				if match == "" || strings.Contains(m.Text, match) {
					if len(m.Codes) > 0 {
						code = m.Codes[0]
						break
					}
				}
			}
			if link == "" {
				for _, m := range msgs {
					if len(m.Links) > 0 {
						link = m.Links[0]
						break
					}
				}
			}
			if code == "" {
				for _, m := range msgs {
					if len(m.Codes) > 0 {
						code = m.Codes[0]
						break
					}
				}
			}
			if st.SaveAs != "" {
				if link != "" {
					ts.vars[st.SaveAs] = link
				} else if code != "" {
					ts.vars[st.SaveAs] = code
				}
			} else {
				if link != "" {
					ts.vars["verify_link"] = link
				}
				if code != "" {
					ts.vars["code"] = code
				}
			}
			if link == "" && code == "" {
				return fail("email had no link or code", nil)
			}
		case "http":
			method := strings.ToUpper(strings.TrimSpace(st.Method))
			if method == "" {
				method = "GET"
			}
			u := expandVars(st.URL, ts.vars)
			headers := map[string]string{}
			for k, v := range st.Headers {
				headers[k] = expandVars(v, ts.vars)
			}
			reqBody := expandVars(st.Body, ts.vars)
			if strings.Contains(u, "{turnstile}") {
				as, err := ts.browserSession(ctx)
				if err != nil {
					return fail("browser open failed", err)
				}
				tok, _ := as.ValueOf(ctx, 0, `input[name="cf-turnstile-response"]`, "", "")
				if strings.TrimSpace(tok) == "" {
					return fail("turnstile token is empty", nil)
				}
				u = strings.ReplaceAll(u, "{turnstile}", url.QueryEscape(tok))
			}
			if st.PostPow {
				chResp, cerr := r.HTTP.Get(ctx, strings.TrimRight(p.BaseURL, "/")+"/api/pow/challenge?purpose=verification", map[string]string{"Accept": "application/json"})
				if cerr != nil {
					return fail("pow challenge failed", cerr)
				}
				var ch struct {
					Data struct {
						Seed       string `json:"seed"`
						Difficulty int    `json:"difficulty"`
						Token      string `json:"token"`
						Enabled    bool   `json:"enabled"`
					} `json:"data"`
				}
				_ = json.Unmarshal(chResp.Body, &ch)
				if ch.Data.Enabled {
					nonce, perr := solvePoW(ctx, ch.Data.Seed, ch.Data.Difficulty)
					if perr != nil {
						return fail("pow solve failed", perr)
					}
					headers["X-Pow-Token"] = ch.Data.Token
					headers["X-Pow-Nonce"] = strconv.FormatUint(nonce, 10)
				}
			}
			var status int
			var bodyStr string
			if st.InPage {
				as, err := ts.browserSession(ctx)
				if err != nil {
					return fail("browser open failed", err)
				}
				status, bodyStr, err = as.Fetch(ctx, method, u, headers, reqBody)
				if err != nil {
					return fail("in-page fetch failed", err)
				}
			} else {
				if reqBody != "" {
					hasCT := false
					for k := range headers {
						if strings.EqualFold(k, "content-type") {
							hasCT = true
						}
					}
					if !hasCT {
						headers["Content-Type"] = "application/json"
					}
				}
				var bb []byte
				if reqBody != "" {
					bb = []byte(reqBody)
				}
				resp, err := r.HTTP.Request(ctx, method, u, headers, bb)
				if err != nil {
					return fail("http request failed", err)
				}
				status = resp.Status
				bodyStr = string(resp.Body)
			}
			if st.ExpectStatus != 0 && status != st.ExpectStatus {
				return fail(fmt.Sprintf("expected http %d got %d: %s", st.ExpectStatus, status, clip(bodyStr, 180)), nil)
			}
			if exp := expandVars(st.ExpectContains, ts.vars); exp != "" && !strings.Contains(bodyStr, exp) {
				return fail("response missing expected text: "+exp, nil)
			}
			val := bodyStr
			if st.JSONPath != "" {
				extracted, ok := jsonExtract(bodyStr, st.JSONPath)
				if !ok {
					return fail("json_path not found: "+st.JSONPath, nil)
				}
				val = extracted
			}
			name := st.SaveAs
			if name == "" {
				name = "http_body"
			}
			ts.vars[name] = val
		case "eval":
			as, err := ts.browserSession(ctx)
			if err != nil {
				return fail("browser open failed", err)
			}
			val, err := as.Evaluate(ctx, expandVars(st.Expr, ts.vars))
			if err != nil {
				return fail("eval failed", err)
			}
			if st.JSONPath != "" {
				extracted, ok := jsonExtract(val, st.JSONPath)
				if !ok {
					return fail("json_path not found: "+st.JSONPath, nil)
				}
				val = extracted
			}
			name := st.SaveAs
			if name == "" {
				name = "value"
			}
			ts.vars[name] = val
		case "solve_pow":
			nonce, err := solvePoW(ctx, expandVars(st.Challenge, ts.vars), st.Difficulty)
			if err != nil {
				return fail("pow failed", err)
			}
			name := st.SaveAs
			if name == "" {
				name = "nonce"
			}
			ts.vars[name] = strconv.FormatUint(nonce, 10)
		default:
			return fail("unsupported op", nil)
		}
	}

	keyVar := strings.TrimSpace(flow.Verify.KeyVar)
	if keyVar == "" {
		keyVar = "api_key"
	}
	key := strings.TrimSpace(ts.vars[keyVar])
	if key == "" {
		return nil, &FlowError{Step: len(flow.Steps), Op: "verify", Reason: "key variable " + keyVar + " is empty"}
	}
	baseURL := expandVars(flow.Verify.BaseURL, ts.vars)
	modelName := expandVars(flow.Verify.Model, ts.vars)
	var models []string
	for _, m := range flow.Verify.Models {
		models = append(models, expandVars(m, ts.vars))
	}
	args := map[string]any{
		"key": key, "base_url": baseURL, "model": modelName, "models": models,
		"aggressiveness": p.Aggressiveness, "friction_tier": p.FrictionTier,
		"notes": fmt.Sprintf("deterministic flow v%d", flow.Version),
	}
	if _, err := ts.reportDone(ctx, args); err != nil {
		return nil, &FlowError{Step: len(flow.Steps), Op: "verify", Reason: "key verification/save failed", Err: err}
	}
	return ts.key, nil
}

func jsonExtract(body, path string) (string, bool) {
	path = strings.TrimSpace(path)
	path = strings.TrimPrefix(path, "$.")
	path = strings.TrimPrefix(path, "$")
	path = strings.TrimPrefix(path, ".")
	if path == "" {
		return body, true
	}
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return "", false
	}
	for _, part := range strings.Split(path, ".") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.HasSuffix(part, "]") && strings.Contains(part, "[") {
			name := part[:strings.Index(part, "[")]
			idxStr := strings.TrimSuffix(part[strings.Index(part, "[")+1:], "]")
			if name != "" {
				m, ok := v.(map[string]any)
				if !ok {
					return "", false
				}
				v, ok = m[name]
				if !ok {
					return "", false
				}
			}
			idx, err := strconv.Atoi(idxStr)
			if err != nil {
				return "", false
			}
			arr, ok := v.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return "", false
			}
			v = arr[idx]
			continue
		}
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			v, ok = x[part]
			if !ok {
				return "", false
			}
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(x) {
				return "", false
			}
			v = x[idx]
		default:
			return "", false
		}
	}
	switch x := v.(type) {
	case string:
		return x, true
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10), true
		}
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(x), true
	case nil:
		return "", false
	default:
		b, _ := json.Marshal(x)
		return string(b), true
	}
}
