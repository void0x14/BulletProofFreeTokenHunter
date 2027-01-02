package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/browser"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/llmpool"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/mailbox"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
)

type toolSession struct {
	r       *Runner
	p       *model.Provider
	browser *browser.AgentSession

	alias     string
	password  string
	vars      map[string]string
	mailKind  string
	matamail  *mailbox.Matamail
	usedEmail bool

	shellEnabled bool
	done         bool
	outcome      string
	flow         *model.Flow
	key          *model.Key
}

func (ts *toolSession) close() {
	if ts != nil && ts.browser != nil {
		ts.browser.Close()
		ts.browser = nil
	}
}

func (ts *toolSession) browserSession(ctx context.Context) (*browser.AgentSession, error) {
	if ts.browser != nil {
		return ts.browser, nil
	}
	if ts.r.Browser == nil {
		return nil, errors.New("browser not configured")
	}
	as, err := ts.r.Browser.OpenAgentProfile(ctx)
	if err != nil {
		return nil, err
	}
	ts.browser = as
	return as, nil
}

func expandVars(s string, vars map[string]string) string {
	if s == "" || len(vars) == 0 {
		return s
	}
	for k, v := range vars {
		s = strings.ReplaceAll(s, "{{"+k+"}}", v)
	}
	return s
}

func asString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func asInt(m map[string]any, key string) int {
	s := asString(m, key)
	if s == "" {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
		return int(f)
	}
	return 0
}

func asFloat(m map[string]any, key string) float64 {
	s := asString(m, key)
	if s == "" {
		return 0
	}
	f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f
}

func asBool(m map[string]any, key string) bool {
	if v, ok := m[key].(bool); ok {
		return v
	}
	s := strings.ToLower(strings.TrimSpace(asString(m, key)))
	return s == "1" || s == "true" || s == "yes"
}

func asStringSlice(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case []any:
		var out []string
		for _, item := range x {
			s := strings.TrimSpace(fmt.Sprint(item))
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return x
	case string:
		var out []string
		for _, p := range strings.Split(x, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	default:
		return nil
	}
}

func asStringMap(m map[string]any, key string) map[string]string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	out := map[string]string{}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			out[k] = fmt.Sprint(val)
		}
	case map[string]string:
		for k, val := range x {
			out[k] = val
		}
	}
	return out
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func numProp(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func toolDef(name, desc string, props map[string]any, required []string) llmpool.Tool {
	params := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		params["required"] = required
	}
	return llmpool.Tool{
		Type: "function",
		Function: llmpool.FunctionDef{
			Name:        name,
			Description: desc,
			Parameters:  params,
		},
	}
}

func toolSchemas(shellEnabled bool) []llmpool.Tool {
	flowDesc := "Save a deterministic repeatable flow learned from this run. " +
		"steps is an array of objects. Supported op values: " +
		"navigate{url}; wait{ms}; click{selector|text|role|backend_id}; " +
		"type{selector|text|role,value,clear}; press_key{key}; " +
		"email_wait{timeout_sec,save_as,match}; matamail_create{}; gmail_alias_create{}; solve_turnstile{}; read_value{selector,save_as}; " +
		"http{method,url,headers,body,save_as,json_path,expect_status,expect_contains,in_page,post_pow}; " +
		"eval{expr,save_as,json_path}; click{...,optional:true}; " +
		"solve_pow{challenge,difficulty,save_as}; assert_text{text}; get_value{selector|text|role,save_as}. " +
		"Use {{email}}, {{password}}, {{run_id}} and {{username}} variables. verify is {base_url,model,models,key_var,prompt}; key_var defaults to api_key."
	tools := []llmpool.Tool{
		toolDef("browser_navigate", "Open a URL in the isolated browser tab. Cloudflare/CAPTCHA is handled automatically.", map[string]any{"url": strProp("URL to open")}, []string{"url"}),
		toolDef("browser_snapshot", "Return current URL/title, page text, and interactive elements with backend_id, role, name, value, tag, attrs, rect. Use backend_id or selector with click/type.", map[string]any{}, nil),
		toolDef("browser_click", "Click an element using backend_id from snapshot, a CSS selector, or text/role matching. Or click x/y coordinates.", map[string]any{
			"backend_id": intProp("backend_id from browser_snapshot"),
			"selector":   strProp("CSS selector"),
			"role":       strProp("Accessibility role, e.g. button, link, textbox"),
			"text":       strProp("Visible name/text substring"),
			"x":          numProp("Viewport x"), "y": numProp("Viewport y"),
		}, nil),
		toolDef("browser_type", "Focus an input and type text. Use backend_id, selector, or role/text to locate it.", map[string]any{
			"backend_id": intProp("backend_id"), "selector": strProp("CSS selector"),
			"role": strProp("Accessibility role"), "text": strProp("Visible name/text substring"),
			"value": strProp("Text to type"), "clear": boolProp("Clear existing value first"),
		}, []string{"value"}),
		toolDef("browser_press_key", "Press a keyboard key: Enter, Tab, Escape, Backspace, ArrowDown, etc.", map[string]any{"key": strProp("Key name")}, []string{"key"}),
		toolDef("browser_wait", "Wait for milliseconds.", map[string]any{"ms": intProp("Milliseconds")}, []string{"ms"}),
		toolDef("browser_get_value", "Read an element value/name using backend_id or selector. Optionally store it in variable save_as.", map[string]any{
			"backend_id": intProp("backend_id"), "selector": strProp("CSS selector"), "role": strProp("Role"), "text": strProp("Text"), "save_as": strProp("Variable name"),
		}, nil),
		toolDef("browser_eval", "Run a JavaScript expression in the current page (awaitPromise=true) and return its result. Use for SPA state or to read localStorage; avoid injecting JS on Cloudflare challenge pages. Optional save_as stores the result in flow variables.", map[string]any{"expr": strProp("JavaScript expression"), "save_as": strProp("Variable name")}, []string{"expr"}),
		toolDef("browser_fetch", "Run fetch() inside the current page context with profile cookies/session (method, URL, headers, body). Ideal for same-origin API calls such as reading a newly created key. Returns status/body and can save extracted JSON to a flow variable.", map[string]any{
			"method": strProp("HTTP method"), "url": strProp("URL (relative or absolute)"), "headers": map[string]any{"type": "object"}, "body": strProp("Request body"),
			"save_as": strProp("Variable name"), "json_path": strProp("Optional simple JSON path to extract before saving/returning"),
		}, []string{"method", "url"}),
		toolDef("solve_turnstile", "One-shot real mouse click on a visible Turnstile/hCaptcha/reCAPTCHA widget, then wait 1.2s. Use once when a normal page (e.g. signup) shows a captcha checkbox; do not call repeatedly.", map[string]any{}, nil),
		toolDef("read_value", "Read the current value of an input/textarea by CSS selector (works for hidden inputs with no box). Optional save_as stores it in a flow variable.", map[string]any{"selector": strProp("CSS selector"), "save_as": strProp("Variable name")}, []string{"selector"}),
		toolDef("gmail_alias_create", "Create a fresh Gmail plus-alias (baseuser+tag@gmail.com) delivered to the configured IMAP inbox and switch {{email}} to it; password stays {{password}}. Useful when a site rejects the custom domain but accepts gmail.com.", map[string]any{}, nil),
		toolDef("matamail_create", "Create a temporary @haomail.us mailbox via matamail.com and switch this session's {{email}}/{{password}} variables to it. Use ONLY if the site rejects the catch-all domain or the verification email does not arrive (especially Chinese sites).", map[string]any{}, nil),
		toolDef("email_wait", "Wait for an email sent to the generated alias and return subject/text/links/codes. Use for verification links or codes.", map[string]any{"timeout_sec": intProp("Timeout seconds")}, nil),
		toolDef("http_request", "Send an HTTP request (curl-first with browser fallback on GET challenge). Returns status, content type, body.", map[string]any{
			"method": strProp("HTTP method"), "url": strProp("URL"), "headers": map[string]any{"type": "object"}, "body": strProp("Request body"),
		}, []string{"method", "url"}),
		toolDef("solve_pow", "Solve sha256 challenge+':'+nonce with at least difficulty leading zero bits; returns nonce.", map[string]any{"challenge": strProp("Challenge"), "difficulty": intProp("Leading zero bits")}, []string{"challenge", "difficulty"}),
		toolDef("save_flow", flowDesc, map[string]any{
			"steps":  map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"verify": map[string]any{"type": "object"},
		}, []string{"steps", "verify"}),
		toolDef("report_done", "Verify the obtained API key with a live chat completion and deliver it. Call after key works and save_flow is saved.", map[string]any{
			"key": strProp("API key"), "base_url": strProp("OpenAI-compatible base URL, e.g. https://api.example.com/v1"),
			"model": strProp("Working model id"), "models": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"env_key": strProp("Env variable name"), "daily_tokens_per_key": intProp("Daily token quota per key if known"),
			"aggressiveness": strProp("unknown, key_limit, ip, hwid, hostile"), "friction_tier": intProp("1=no account, 2=email only, 3+=discord/phone/paid"),
			"notes": strProp("Notes"), "limits": strProp("Raw limits JSON if any"),
		}, []string{"key", "base_url", "model"}),
		toolDef("report_failure", "Stop and report why this provider cannot be automated (e.g. Discord/phone/KYC/paid/IP+HWID).", map[string]any{
			"reason": strProp("Exact reason"), "status": strProp("manual_required, broken, hostile"),
			"aggressiveness": strProp("unknown, key_limit, ip, hwid, hostile"), "friction_tier": intProp("Friction tier"),
			"notes": strProp("Notes"),
		}, []string{"reason"}),
		toolDef("request_shell", "Only call when browser/email/http genuinely cannot proceed due to friction. Enables the shell tool for this session.", map[string]any{"reason": strProp("Why shell is needed")}, []string{"reason"}),
	}
	if shellEnabled {
		tools = append(tools, toolDef("shell", "Run a shell command. Use sparingly only for real friction that browser/email/http cannot solve.", map[string]any{"command": strProp("Command")}, []string{"command"}))
	}
	return tools
}

func (ts *toolSession) execute(ctx context.Context, name string, args map[string]any) (string, error) {
	if args == nil {
		args = map[string]any{}
	}
	switch name {
	case "browser_navigate":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		u := expandVars(asString(args, "url"), ts.vars)
		if err := as.Navigate(ctx, u); err != nil {
			return "", err
		}
		cur, title := as.URLTitle(ctx)
		return fmt.Sprintf("navigated url=%s title=%q", cur, title), nil
	case "browser_snapshot":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		snap, err := as.Snapshot(ctx)
		if err != nil {
			return "", err
		}
		b, _ := json.Marshal(snap)
		return clip(string(b), 36000), nil
	case "browser_click":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		backendID := asInt(args, "backend_id")
		selector := expandVars(asString(args, "selector"), ts.vars)
		role := asString(args, "role")
		text := expandVars(asString(args, "text"), ts.vars)
		x := asFloat(args, "x")
		y := asFloat(args, "y")
		if err := as.Click(ctx, backendID, selector, role, text, x, y); err != nil {
			return "", err
		}
		_ = as.Wait(ctx, 300)
		cur, title := as.URLTitle(ctx)
		return fmt.Sprintf("clicked url=%s title=%q", cur, title), nil
	case "browser_type":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		val := expandVars(asString(args, "value"), ts.vars)
		if ts.alias != "" && strings.Contains(val, ts.alias) {
			ts.usedEmail = true
		}
		err = as.Type(ctx, asInt(args, "backend_id"), expandVars(asString(args, "selector"), ts.vars), asString(args, "role"), expandVars(asString(args, "text"), ts.vars), val, asBool(args, "clear"))
		if err != nil {
			return "", err
		}
		return "typed", nil
	case "browser_press_key":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		if err := as.PressKey(ctx, asString(args, "key")); err != nil {
			return "", err
		}
		_ = as.Wait(ctx, 300)
		return "pressed", nil
	case "browser_wait":
		ms := asInt(args, "ms")
		if ms <= 0 {
			ms = 500
		}
		if err := sleep(ctx, time.Duration(ms)*time.Millisecond); err != nil {
			return "", err
		}
		return "waited", nil
	case "browser_get_value":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		val, err := as.ValueOf(ctx, asInt(args, "backend_id"), expandVars(asString(args, "selector"), ts.vars), asString(args, "role"), expandVars(asString(args, "text"), ts.vars))
		if err != nil {
			return "", err
		}
		if saveAs := strings.TrimSpace(asString(args, "save_as")); saveAs != "" {
			ts.vars[saveAs] = val
		}
		return val, nil
	case "solve_turnstile":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		ok, err := as.SolveTurnstile(ctx)
		if err != nil {
			return "", err
		}
		if !ok {
			return "no turnstile widget found", nil
		}
		return "turnstile clicked", nil
	case "read_value":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		selector := expandVars(asString(args, "selector"), ts.vars)
		val, err := as.ValueOf(ctx, 0, selector, "", "")
		if err != nil {
			return "", err
		}
		if saveAs := strings.TrimSpace(asString(args, "save_as")); saveAs != "" {
			ts.vars[saveAs] = val
		}
		return val, nil
	case "browser_eval":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		val, err := as.Evaluate(ctx, expandVars(asString(args, "expr"), ts.vars))
		if err != nil {
			return "", err
		}
		if saveAs := strings.TrimSpace(asString(args, "save_as")); saveAs != "" {
			ts.vars[saveAs] = val
		}
		return clip(val, 16000), nil
	case "browser_fetch":
		as, err := ts.browserSession(ctx)
		if err != nil {
			return "", err
		}
		method := strings.ToUpper(strings.TrimSpace(asString(args, "method")))
		if method == "" {
			method = "GET"
		}
		headers := asStringMap(args, "headers")
		for k, v := range headers {
			headers[k] = expandVars(v, ts.vars)
		}
		status, body, err := as.Fetch(ctx, method, expandVars(asString(args, "url"), ts.vars), headers, expandVars(asString(args, "body"), ts.vars))
		if err != nil {
			return "", err
		}
		val := body
		if jp := strings.TrimSpace(asString(args, "json_path")); jp != "" {
			extracted, ok := jsonExtract(body, jp)
			if !ok {
				return "", fmt.Errorf("json_path not found: %s", jp)
			}
			val = extracted
		}
		if saveAs := strings.TrimSpace(asString(args, "save_as")); saveAs != "" {
			ts.vars[saveAs] = val
		}
		out := map[string]any{"status": status, "body": clip(body, 12000)}
		b, _ := json.Marshal(out)
		return string(b), nil
	case "gmail_alias_create":
		ts.usedEmail = true
		if ts.r.Mail == nil || strings.TrimSpace(ts.r.Mail.Cfg.User) == "" {
			return "", errors.New("IMAP user not configured")
		}
		user := strings.TrimSpace(ts.r.Mail.Cfg.User)
		parts := strings.SplitN(user, "@", 2)
		if len(parts) != 2 {
			return "", errors.New("invalid IMAP user")
		}
		buf := make([]byte, 5)
		_, _ = rand.Read(buf)
		tag := hex.EncodeToString(buf)
		ts.alias = parts[0] + "+" + tag + "@" + parts[1]
		ts.mailKind = "imap"
		ts.vars["email"] = ts.alias
		out, _ := json.Marshal(map[string]string{"email": ts.alias})
		return string(out), nil
	case "matamail_create":
		ts.usedEmail = true
		mm := mailbox.NewMatamail()
		email, pass, err := mm.CreateAccount(ctx)
		if err != nil {
			return "", err
		}
		ts.mailKind = "matamail"
		ts.matamail = mm
		ts.alias = email
		ts.password = pass
		ts.vars["email"] = email
		ts.vars["password"] = pass
		out, _ := json.Marshal(map[string]string{"email": email, "password": pass})
		return string(out), nil
	case "email_wait":
		ts.usedEmail = true
		if strings.TrimSpace(ts.alias) == "" {
			return "", errors.New("email alias empty")
		}
		timeout := asInt(args, "timeout_sec")
		if timeout <= 0 {
			timeout = 90
		}
		var msgs []mailbox.Message
		var err error
		if ts.mailKind == "matamail" && ts.matamail != nil {
			msgs, err = ts.matamail.WaitFor(ctx, ts.alias, ts.password, time.Duration(timeout)*time.Second)
		} else {
			if ts.r.Mail == nil || !ts.r.Mail.Ready() {
				return "", errors.New("mailbox not configured")
			}
			msgs, err = ts.r.Mail.WaitFor(ctx, ts.alias, time.Duration(timeout)*time.Second)
		}
		if err != nil {
			return "", err
		}
		b, _ := json.Marshal(msgs)
		return clip(string(b), 20000), nil
	case "http_request":
		method := strings.ToUpper(strings.TrimSpace(asString(args, "method")))
		if method == "" {
			method = "GET"
		}
		u := expandVars(asString(args, "url"), ts.vars)
		headers := asStringMap(args, "headers")
		if headers == nil {
			headers = map[string]string{}
		}
		for k, v := range headers {
			headers[k] = expandVars(v, ts.vars)
		}
		body := expandVars(asString(args, "body"), ts.vars)
		if strings.Contains(u, "{turnstile}") {
			as, berr := ts.browserSession(ctx)
			tok := ""
			if berr == nil {
				tok, _ = as.ValueOf(ctx, 0, `input[name="cf-turnstile-response"]`, "", "")
			}
			if strings.TrimSpace(tok) == "" {
				return "", errors.New("turnstile token is empty; call solve_turnstile and retry")
			}
			u = strings.ReplaceAll(u, "{turnstile}", url.QueryEscape(tok))
		}
		if asBool(args, "post_pow") {
			chResp, cerr := ts.r.HTTP.Get(ctx, strings.TrimRight(ts.p.BaseURL, "/")+"/api/pow/challenge?purpose=verification", map[string]string{"Accept": "application/json"})
			if cerr != nil {
				return "", cerr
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
					return "", perr
				}
				headers["X-Pow-Token"] = ch.Data.Token
				headers["X-Pow-Nonce"] = strconv.FormatUint(nonce, 10)
			}
		}
		if body != "" {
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
		var bodyBytes []byte
		if body != "" {
			bodyBytes = []byte(body)
		}
		resp, err := ts.r.HTTP.Request(ctx, method, u, headers, bodyBytes)
		if err != nil {
			return "", err
		}
		out := map[string]any{"status": resp.Status, "content_type": resp.ContentType, "via": resp.Via, "body": clip(string(resp.Body), 12000)}
		b, _ := json.Marshal(out)
		return string(b), nil
	case "solve_pow":
		nonce, err := solvePoW(ctx, asString(args, "challenge"), asInt(args, "difficulty"))
		if err != nil {
			return "", err
		}
		return strconv.FormatUint(nonce, 10), nil
	case "save_flow":
		return ts.saveFlow(args)
	case "report_done":
		return ts.reportDone(ctx, args)
	case "report_failure":
		return ts.reportFailure(args)
	case "request_shell":
		reason := strings.TrimSpace(asString(args, "reason"))
		if reason == "" {
			return "", errors.New("reason required")
		}
		ts.shellEnabled = true
		if ts.r.Log != nil {
			ts.r.Log.Printf("agent shell enabled provider=%s reason=%s", ts.p.ID, reason)
		}
		return "shell tool enabled; call shell(command)", nil
	case "shell":
		if !ts.shellEnabled {
			return "", errors.New("shell not enabled; call request_shell with a real friction reason first")
		}
		cmd := asString(args, "command")
		if strings.TrimSpace(cmd) == "" {
			return "", errors.New("empty command")
		}
		cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		out, err := exec.CommandContext(cctx, "bash", "-lc", cmd).CombinedOutput()
		res := clip(string(out), 16000)
		if err != nil {
			return fmt.Sprintf("exit error: %v\n%s", err, res), nil
		}
		if strings.TrimSpace(res) == "" {
			res = "(no output)"
		}
		return res, nil
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func (ts *toolSession) saveFlow(args map[string]any) (string, error) {
	rawSteps, ok := args["steps"]
	if !ok || rawSteps == nil {
		return "", errors.New("steps required")
	}
	b, _ := json.Marshal(rawSteps)
	var steps []model.FlowStep
	if err := json.Unmarshal(b, &steps); err != nil {
		return "", fmt.Errorf("invalid steps: %w", err)
	}
	if len(steps) == 0 {
		return "", errors.New("steps empty")
	}
	allowed := map[string]bool{"navigate": true, "wait": true, "click": true, "type": true, "press_key": true, "email_wait": true, "matamail_create": true, "gmail_alias_create": true, "solve_turnstile": true, "read_value": true, "http": true, "eval": true, "solve_pow": true, "assert_text": true, "get_value": true}
	for i, st := range steps {
		if !allowed[st.Op] {
			return "", fmt.Errorf("step %d unsupported op %q", i+1, st.Op)
		}
	}
	var verify model.FlowVerify
	if rawVerify, ok := args["verify"]; ok && rawVerify != nil {
		vb, _ := json.Marshal(rawVerify)
		if err := json.Unmarshal(vb, &verify); err != nil {
			return "", fmt.Errorf("invalid verify: %w", err)
		}
	}
	if strings.TrimSpace(verify.BaseURL) == "" || strings.TrimSpace(verify.Model) == "" {
		return "", errors.New("verify.base_url and verify.model required")
	}
	existing, ok := ts.r.Store.GetFlow(ts.p.ID)
	version := 1
	if ok && existing != nil {
		version = existing.Version + 1
	}
	flow := &model.Flow{
		ID: ts.p.ID, Provider: ts.p.ID, Version: version,
		Steps: steps, Verify: verify, LearnedBy: "llm",
	}
	if err := ts.r.Store.SaveFlow(flow); err != nil {
		return "", err
	}
	ts.p.FlowID = flow.ID
	if ts.p.Status == "candidate" || ts.p.Status == "learning" {
		ts.p.Status = "learning"
	}
	if err := ts.r.Store.SaveProvider(ts.p); err != nil {
		return "", err
	}
	ts.flow = flow
	out, _ := json.Marshal(map[string]any{"saved": true, "flow_id": flow.ID, "version": flow.Version, "steps": len(flow.Steps)})
	return string(out), nil
}

func (ts *toolSession) reportDone(ctx context.Context, args map[string]any) (string, error) {
	key := strings.TrimSpace(asString(args, "key"))
	baseURL := strings.TrimSpace(asString(args, "base_url"))
	modelName := strings.TrimSpace(asString(args, "model"))
	if key == "" || baseURL == "" || modelName == "" {
		return "", errors.New("key, base_url and model are required")
	}
	models := asStringSlice(args, "models")
	if len(models) == 0 {
		models = []string{modelName}
	}
	workingModel, verifyModel, reply, status, ms, err := verifyKeyLive(ctx, ts.r.HTTP, baseURL, key, modelName, models)
	if err != nil {
		return "", fmt.Errorf("key verification failed: %w", err)
	}
	now := time.Now().UTC()
	envKey := strings.TrimSpace(asString(args, "env_key"))
	if envKey == "" {
		envKey = envKeyFor(ts.p.ID)
	}
	k := &model.Key{
		ID:            store.KeyID(ts.p.ID, key),
		Provider:      ts.p.ID,
		Label:         ts.p.Name,
		BaseURL:       baseURL,
		Key:           key,
		Model:         workingModel,
		Models:        models,
		EnvKey:        envKey,
		Limits:        asString(args, "limits"),
		Source:        "agent",
		SourceURL:     ts.p.SourceURL,
		SourceItemID:  ts.p.SourceItemID,
		Status:        "active",
		Verified:      true,
		VerifyStatus:  status,
		VerifyModel:   verifyModel,
		VerifyReply:   reply,
		VerifyMS:      ms,
		ObtainedAt:    now,
		VerifiedAt:    &now,
		LastCheckedAt: &now,
		UsageNote:     "Autonomous agent acquisition; verified live. Base URL=" + baseURL + " model=" + workingModel + ".",
	}
	if err := ts.r.Store.SaveKey(k); err != nil {
		return "", err
	}
	if ts.alias != "" && ts.usedEmail {
		acct := &model.Account{
			ID:       store.Sanitize(ts.p.ID + "-" + ts.alias),
			Provider: ts.p.ID, Username: ts.vars["username"], Email: ts.alias, Password: ts.password,
			Status: "active", KeyID: k.ID,
		}
		_ = ts.r.Store.SaveAccount(acct)
	}
	ts.p.BaseURL = baseURL
	ts.p.Models = mergeStrings(ts.p.Models, models)
	ts.p.Status = "active"
	ts.p.LastError = ""
	if d := int64(asInt(args, "daily_tokens_per_key")); d > 0 {
		ts.p.DailyTokensPerKey = d
	}
	if ag := strings.TrimSpace(asString(args, "aggressiveness")); ag != "" {
		ts.p.Aggressiveness = ag
	} else if ts.p.Aggressiveness == "" {
		ts.p.Aggressiveness = "unknown"
	}
	if ft := asInt(args, "friction_tier"); ft > 0 {
		ts.p.FrictionTier = ft
	}
	if notes := strings.TrimSpace(asString(args, "notes")); notes != "" {
		ts.p.Notes = notes
	}
	if err := ts.r.Store.SaveProvider(ts.p); err != nil {
		return "", err
	}
	ts.key = k
	ts.done = true
	ts.outcome = "done"
	out, _ := json.Marshal(map[string]any{
		"delivered": true, "key_id": k.ID, "model": workingModel, "verify_model": verifyModel,
		"http_status": status, "verify_ms": ms,
	})
	return string(out), nil
}

func (ts *toolSession) reportFailure(args map[string]any) (string, error) {
	reason := strings.TrimSpace(asString(args, "reason"))
	if reason == "" {
		return "", errors.New("reason required")
	}
	status := strings.TrimSpace(asString(args, "status"))
	if status == "" {
		status = "manual_required"
	}
	ts.p.Status = status
	ts.p.LastError = reason
	if ag := strings.TrimSpace(asString(args, "aggressiveness")); ag != "" {
		ts.p.Aggressiveness = ag
	}
	if ft := asInt(args, "friction_tier"); ft > 0 {
		ts.p.FrictionTier = ft
	}
	if notes := strings.TrimSpace(asString(args, "notes")); notes != "" {
		ts.p.Notes = notes
	}
	if err := ts.r.Store.SaveProvider(ts.p); err != nil {
		return "", err
	}
	ts.done = true
	ts.outcome = "failure"
	return "reported: " + reason, nil
}

func envKeyFor(providerID string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(providerID) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		out = "OPENAI"
	}
	return out + "_API_KEY"
}

func mergeStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func solvePoW(ctx context.Context, challenge string, difficulty int) (uint64, error) {
	if difficulty < 0 || difficulty > 32 {
		return 0, fmt.Errorf("invalid difficulty %d", difficulty)
	}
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

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "...[truncated]"
	}
	return s
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
