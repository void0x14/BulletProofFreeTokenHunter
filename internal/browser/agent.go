package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

type browserRPC struct {
	conn *websocket.Conn
	id   int
}

func (b *browserRPC) call(method string, params any) (json.RawMessage, error) {
	b.id++
	msg := map[string]any{"id": b.id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	bb, _ := json.Marshal(msg)
	if err := b.conn.WriteMessage(websocket.TextMessage, bb); err != nil {
		return nil, err
	}
	for {
		_, data, err := b.conn.ReadMessage()
		if err != nil {
			return nil, err
		}
		var m rpcMessage
		if json.Unmarshal(data, &m) != nil || m.ID == nil || *m.ID != b.id {
			continue
		}
		if m.Error != nil {
			return nil, fmt.Errorf("cdp error %d: %s", m.Error.Code, m.Error.Message)
		}
		return m.Result, nil
	}
}

// AgentSession is an interactive CDP tab in an isolated browser context.
// It never touches user tabs/cookies and only closes its own target.
type AgentSession struct {
	client      *Client
	s           *session
	browserConn *websocket.Conn
	browserRPC  *browserRPC
	contextID   string
	locked      bool
}

// OpenAgent opens an interactive tab in a fresh isolated browser context.
// It never touches existing tabs/cookies and closes only its own context/target.
func (c *Client) OpenAgent(ctx context.Context) (*AgentSession, error) {
	return c.openAgent(ctx, false)
}

// OpenAgentProfile opens an interactive tab in the browser's default profile
// context, so profile logins/cookies are available. Use it only with the
// dedicated --agent browser profile; it still closes only its own target.
func (c *Client) OpenAgentProfile(ctx context.Context) (*AgentSession, error) {
	return c.openAgent(ctx, true)
}

func (c *Client) openAgent(ctx context.Context, useProfile bool) (*AgentSession, error) {
	if c == nil {
		return nil, errors.New("browser disabled")
	}
	c.mu.Lock()
	as := &AgentSession{client: c, locked: true}
	fail := func(err error) (*AgentSession, error) {
		as.Close()
		return nil, err
	}
	resp, err := c.httpc.Get(c.CDPURL + "/json/version")
	if err != nil {
		return fail(err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	var ver struct {
		WS string `json:"webSocketDebuggerUrl"`
	}
	if json.Unmarshal(body, &ver) != nil || ver.WS == "" {
		return fail(errors.New("no browser websocket"))
	}
	bconn, _, err := websocket.DefaultDialer.DialContext(ctx, ver.WS, nil)
	if err != nil {
		return fail(err)
	}
	as.browserConn = bconn
	as.browserRPC = &browserRPC{conn: bconn}
	createParams := map[string]any{"url": "about:blank", "background": !useProfile}
	if !useProfile {
		rawCtx, err := as.browserRPC.call("Target.createBrowserContext", map[string]any{"disposeOnDetach": false})
		if err != nil {
			return fail(err)
		}
		var bc struct {
			ID string `json:"browserContextId"`
		}
		if json.Unmarshal(rawCtx, &bc) != nil || bc.ID == "" {
			return fail(errors.New("no browser context"))
		}
		as.contextID = bc.ID
		createParams["browserContextId"] = bc.ID
	}
	rawTgt, err := as.browserRPC.call("Target.createTarget", createParams)
	if err != nil {
		return fail(err)
	}
	var tgt struct {
		ID string `json:"targetId"`
	}
	if json.Unmarshal(rawTgt, &tgt) != nil || tgt.ID == "" {
		return fail(errors.New("no target"))
	}
	var tinfo targetInfo
	for i := 0; i < 40; i++ {
		info, ierr := c.targetInfo(ctx, tgt.ID)
		if ierr == nil && info.WebSocketDebuggerURL != "" {
			tinfo = info
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if tinfo.WebSocketDebuggerURL == "" {
		_, _ = as.browserRPC.call("Target.closeTarget", map[string]any{"targetId": tgt.ID})
		return fail(errors.New("target websocket not found"))
	}
	conn, _, err := websocket.DefaultDialer.DialContext(ctx, tinfo.WebSocketDebuggerURL, nil)
	if err != nil {
		_, _ = as.browserRPC.call("Target.closeTarget", map[string]any{"targetId": tgt.ID})
		return fail(err)
	}
	s := &session{
		client:   c,
		targetID: tgt.ID,
		conn:     conn,
		pending:  make(map[int]chan rpcReply),
		done:     make(chan struct{}),
	}
	as.s = s
	go s.readLoop()
	for _, m := range []string{"Page.enable", "Network.enable", "DOM.enable"} {
		if _, err := s.call(ctx, m, nil); err != nil {
			return fail(err)
		}
	}
	_, _ = s.call(ctx, "Accessibility.enable", nil)
	if raw, err := s.call(ctx, "Page.getFrameTree", nil); err == nil {
		var ft struct {
			FrameTree frameNode `json:"frameTree"`
		}
		if json.Unmarshal(raw, &ft) == nil && ft.FrameTree.Frame.ID != "" {
			s.mainFrameID = ft.FrameTree.Frame.ID
		}
	}
	return as, nil
}

func (as *AgentSession) Close() {
	if as == nil {
		return
	}
	if as.s != nil {
		as.s.close()
		as.s = nil
	}
	if as.browserRPC != nil && as.contextID != "" {
		_, _ = as.browserRPC.call("Target.disposeBrowserContext", map[string]any{"browserContextId": as.contextID})
	}
	if as.browserConn != nil {
		_ = as.browserConn.Close()
		as.browserConn = nil
	}
	if as.locked && as.client != nil {
		as.locked = false
		as.client.mu.Unlock()
	}
}

func (as *AgentSession) Navigate(ctx context.Context, rawurl string) error {
	if as == nil || as.s == nil {
		return errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, as.client.Timeout)
	defer cancel()
	start := time.Now()
	if _, err := as.s.call(cctx, "Page.navigate", map[string]any{"url": rawurl}); err != nil {
		return err
	}
	_, _, err := as.s.waitSettled(cctx, start)
	return err
}

func (as *AgentSession) WaitSettled(ctx context.Context) error {
	if as == nil || as.s == nil {
		return errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, as.client.Timeout)
	defer cancel()
	_, _, err := as.s.waitSettled(cctx, time.Now())
	return err
}

func (as *AgentSession) Wait(ctx context.Context, ms int) error {
	if ms <= 0 {
		ms = 500
	}
	return sleepCtx(ctx, time.Duration(ms)*time.Millisecond)
}

func (as *AgentSession) SolveTurnstile(ctx context.Context) (bool, error) {
	if as == nil || as.s == nil {
		return false, errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	pt := as.s.findWidgetDOM(cctx)
	if pt == nil {
		return false, nil
	}
	if err := as.clickAt(cctx, pt.X, pt.Y); err != nil {
		return false, err
	}
	_ = sleepCtx(cctx, 1200*time.Millisecond)
	return true, nil
}

type SnapshotElement struct {
	BackendID int               `json:"backend_id"`
	Role      string            `json:"role"`
	Name      string            `json:"name,omitempty"`
	Value     string            `json:"value,omitempty"`
	Tag       string            `json:"tag,omitempty"`
	Attrs     map[string]string `json:"attrs,omitempty"`
	Rect      [4]float64        `json:"rect,omitempty"` // x, y, width, height
}

type Snapshot struct {
	URL      string            `json:"url"`
	Title    string            `json:"title"`
	Text     string            `json:"text"`
	Elements []SnapshotElement `json:"elements"`
}

type axNode struct {
	NodeID           string `json:"nodeId"`
	Ignored          bool   `json:"ignored"`
	BackendDOMNodeID int    `json:"backendDOMNodeId"`
	Role             struct {
		Value any `json:"value"`
	} `json:"role"`
	Name struct {
		Value any `json:"value"`
	} `json:"name"`
	Value struct {
		Value any `json:"value"`
	} `json:"value"`
	Properties []struct {
		Name  string `json:"name"`
		Value struct {
			Value any `json:"value"`
		} `json:"value"`
	} `json:"properties"`
}

func axStr(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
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

func axFocused(n axNode) bool {
	for _, p := range n.Properties {
		if strings.EqualFold(p.Name, "focused") {
			if b, ok := p.Value.Value.(bool); ok {
				return b
			}
		}
	}
	return false
}

func focusedBackendID(ctx context.Context, s *session) int {
	nodes, err := axTree(ctx, s)
	if err != nil {
		return 0
	}
	for _, n := range nodes {
		if !n.Ignored && axFocused(n) && n.BackendDOMNodeID > 0 {
			return n.BackendDOMNodeID
		}
	}
	return 0
}

func axTree(ctx context.Context, s *session) ([]axNode, error) {
	raw, err := s.call(ctx, "Accessibility.getFullAXTree", map[string]any{})
	if err != nil {
		return nil, err
	}
	var out struct {
		Nodes []axNode `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out.Nodes, nil
}

func parseQuad(quad []float64) (x, y, w, h float64, ok bool) {
	if len(quad) != 8 {
		return 0, 0, 0, 0, false
	}
	minX, minY := quad[0], quad[1]
	maxX, maxY := quad[0], quad[1]
	for i := 0; i < 8; i += 2 {
		if quad[i] < minX {
			minX = quad[i]
		}
		if quad[i] > maxX {
			maxX = quad[i]
		}
		if quad[i+1] < minY {
			minY = quad[i+1]
		}
		if quad[i+1] > maxY {
			maxY = quad[i+1]
		}
	}
	return minX, minY, maxX - minX, maxY - minY, true
}

func boxModel(ctx context.Context, s *session, params map[string]any) (x, y, w, h float64, ok bool) {
	raw, err := s.call(ctx, "DOM.getBoxModel", params)
	if err != nil {
		return 0, 0, 0, 0, false
	}
	var bm struct {
		Model struct {
			Content []float64 `json:"content"`
			Border  []float64 `json:"border"`
		} `json:"model"`
	}
	if json.Unmarshal(raw, &bm) != nil {
		return 0, 0, 0, 0, false
	}
	quad := bm.Model.Content
	if len(quad) != 8 {
		quad = bm.Model.Border
	}
	return parseQuad(quad)
}

func describeAttrs(ctx context.Context, s *session, backendID int) (tag string, attrs map[string]string) {
	raw, err := s.call(ctx, "DOM.describeNode", map[string]any{"backendNodeId": backendID, "depth": 0})
	if err != nil {
		return "", nil
	}
	var out struct {
		Node struct {
			NodeName   string   `json:"nodeName"`
			LocalName  string   `json:"localName"`
			Attributes []string `json:"attributes"`
		} `json:"node"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return "", nil
	}
	tag = strings.ToLower(out.Node.LocalName)
	if tag == "" {
		tag = strings.ToLower(out.Node.NodeName)
	}
	attrs = map[string]string{}
	keep := map[string]bool{"id": true, "name": true, "type": true, "placeholder": true, "aria-label": true, "href": true, "value": true, "autocomplete": true, "role": true, "title": true, "for": true, "action": true, "method": true}
	for i := 0; i+1 < len(out.Node.Attributes); i += 2 {
		k := strings.ToLower(out.Node.Attributes[i])
		if keep[k] {
			v := out.Node.Attributes[i+1]
			if len(v) > 300 {
				v = v[:300]
			}
			attrs[k] = v
		}
	}
	return tag, attrs
}

func (as *AgentSession) Snapshot(ctx context.Context) (*Snapshot, error) {
	if as == nil || as.s == nil {
		return nil, errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ts, _ := as.client.targetInfo(cctx, as.s.targetID)
	nodes, err := axTree(cctx, as.s)
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{URL: ts.URL, Title: ts.Title}
	interactive := map[string]bool{
		"button": true, "link": true, "textbox": true, "searchbox": true, "checkbox": true,
		"radio": true, "combobox": true, "listbox": true, "menuitem": true, "menuitemcheckbox": true,
		"menuitemradio": true, "tab": true, "switch": true, "slider": true, "spinbutton": true, "option": true,
	}
	textRoles := map[string]bool{
		"statictext": true, "heading": true, "paragraph": true, "link": true, "button": true,
		"textbox": true, "searchbox": true, "checkbox": true, "radio": true, "combobox": true,
		"listbox": true, "menuitem": true, "tab": true, "alert": true, "status": true, "note": true,
	}
	var textParts []string
	seenText := map[string]bool{}
	for _, n := range nodes {
		if n.Ignored {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(axStr(n.Role.Value)))
		name := strings.TrimSpace(axStr(n.Name.Value))
		val := strings.TrimSpace(axStr(n.Value.Value))
		if textRoles[role] {
			t := name
			if val != "" {
				if t != "" {
					t += " = " + val
				} else {
					t = val
				}
			}
			if t != "" && !seenText[t] {
				seenText[t] = true
				textParts = append(textParts, t)
			}
		}
		if !interactive[role] || n.BackendDOMNodeID <= 0 || len(snap.Elements) >= 160 {
			continue
		}
		x, y, w, h, ok := boxModel(cctx, as.s, map[string]any{"backendNodeId": n.BackendDOMNodeID})
		if !ok || w < 1 || h < 1 {
			continue
		}
		tag, attrs := describeAttrs(cctx, as.s, n.BackendDOMNodeID)
		if len(name) > 240 {
			name = name[:240]
		}
		if len(val) > 240 {
			val = val[:240]
		}
		snap.Elements = append(snap.Elements, SnapshotElement{
			BackendID: n.BackendDOMNodeID,
			Role:      role,
			Name:      name,
			Value:     val,
			Tag:       tag,
			Attrs:     attrs,
			Rect:      [4]float64{x, y, w, h},
		})
	}
	text := strings.Join(textParts, "\n")
	if len(text) > 16000 {
		text = text[:16000]
	}
	snap.Text = text
	sort.SliceStable(snap.Elements, func(i, j int) bool {
		if snap.Elements[i].Rect[1] == snap.Elements[j].Rect[1] {
			return snap.Elements[i].Rect[0] < snap.Elements[j].Rect[0]
		}
		return snap.Elements[i].Rect[1] < snap.Elements[j].Rect[1]
	})
	return snap, nil
}

type resolvedTarget struct {
	NodeID     int
	BackendID  int
	X, Y, W, H float64
}

func (as *AgentSession) resolve(ctx context.Context, backendID int, selector, role, text string) (*resolvedTarget, error) {
	s := as.s
	if selector != "" {
		rawDoc, err := s.call(ctx, "DOM.getDocument", map[string]any{"depth": 0})
		if err != nil {
			return nil, err
		}
		var d struct {
			Root struct {
				NodeID int `json:"nodeId"`
			} `json:"root"`
		}
		if json.Unmarshal(rawDoc, &d) != nil || d.Root.NodeID <= 0 {
			return nil, errors.New("no document root")
		}
		rawQ, err := s.call(ctx, "DOM.querySelector", map[string]any{"nodeId": d.Root.NodeID, "selector": selector})
		if err != nil {
			return nil, err
		}
		var q struct {
			NodeID int `json:"nodeId"`
		}
		if json.Unmarshal(rawQ, &q) != nil || q.NodeID <= 0 {
			return nil, fmt.Errorf("selector not found: %s", selector)
		}
		x, y, w, h, ok := boxModel(ctx, s, map[string]any{"nodeId": q.NodeID})
		if !ok {
			return nil, fmt.Errorf("selector has no box: %s", selector)
		}
		backend := 0
		if rawDesc, derr := s.call(ctx, "DOM.describeNode", map[string]any{"nodeId": q.NodeID, "depth": 0}); derr == nil {
			var dn struct {
				Node struct {
					BackendNodeID int `json:"backendNodeId"`
				} `json:"node"`
			}
			if json.Unmarshal(rawDesc, &dn) == nil {
				backend = dn.Node.BackendNodeID
			}
		}
		return &resolvedTarget{NodeID: q.NodeID, BackendID: backend, X: x, Y: y, W: w, H: h}, nil
	}
	if backendID > 0 {
		x, y, w, h, ok := boxModel(ctx, s, map[string]any{"backendNodeId": backendID})
		if !ok {
			return nil, fmt.Errorf("backend node has no box: %d", backendID)
		}
		return &resolvedTarget{BackendID: backendID, X: x, Y: y, W: w, H: h}, nil
	}
	if text != "" || role != "" {
		nodes, err := axTree(ctx, s)
		if err != nil {
			return nil, err
		}
		role = strings.ToLower(strings.TrimSpace(role))
		textLower := strings.ToLower(strings.TrimSpace(text))
		for _, n := range nodes {
			if n.Ignored || n.BackendDOMNodeID <= 0 {
				continue
			}
			r := strings.ToLower(strings.TrimSpace(axStr(n.Role.Value)))
			if role != "" && r != role {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(axStr(n.Name.Value)))
			if textLower != "" && !strings.Contains(name, textLower) {
				continue
			}
			x, y, w, h, ok := boxModel(ctx, s, map[string]any{"backendNodeId": n.BackendDOMNodeID})
			if !ok {
				continue
			}
			return &resolvedTarget{BackendID: n.BackendDOMNodeID, X: x, Y: y, W: w, H: h}, nil
		}
	}
	return nil, errors.New("no target: provide backend_id, selector, or text/role")
}

func (as *AgentSession) Click(ctx context.Context, backendID int, selector, role, text string, x, y float64) error {
	if as == nil || as.s == nil {
		return errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if x > 0 && y > 0 && backendID == 0 && selector == "" && text == "" {
		return as.clickAt(cctx, x, y)
	}
	t, err := as.resolve(cctx, backendID, selector, role, text)
	if err != nil {
		return err
	}
	return as.clickAt(cctx, t.X+t.W/2, t.Y+t.H/2)
}

func (as *AgentSession) clickAt(ctx context.Context, x, y float64) error {
	if _, err := as.s.call(ctx, "Input.dispatchMouseEvent", map[string]any{"type": "mouseMoved", "x": x, "y": y, "button": "none"}); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 40*time.Millisecond); err != nil {
		return err
	}
	if _, err := as.s.call(ctx, "Input.dispatchMouseEvent", map[string]any{"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1}); err != nil {
		return err
	}
	if err := sleepCtx(ctx, 45*time.Millisecond); err != nil {
		return err
	}
	_, err := as.s.call(ctx, "Input.dispatchMouseEvent", map[string]any{"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1})
	return err
}

func (as *AgentSession) Type(ctx context.Context, backendID int, selector, role, text, value string, clear bool) error {
	if as == nil || as.s == nil {
		return errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, err := as.resolve(cctx, backendID, selector, role, text)
	if err != nil {
		return err
	}
	params := map[string]any{}
	if t.NodeID > 0 {
		params["nodeId"] = t.NodeID
	} else {
		params["backendNodeId"] = t.BackendID
	}
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := as.s.call(cctx, "DOM.focus", params); err != nil {
			return err
		}
		if clear {
			_ = as.pressWithMods(cctx, "a", "KeyA", 65, 2)
			_ = as.pressKey(cctx, "Backspace")
		}
		if value != "" {
			if _, err := as.s.call(cctx, "Input.insertText", map[string]any{"text": value}); err != nil {
				return err
			}
		}
		if err := sleepCtx(cctx, 80*time.Millisecond); err != nil {
			return err
		}
		if t.BackendID > 0 {
			cur, _ := as.ValueOf(cctx, t.BackendID, "", "", "")
			if cur == "" || strings.Contains(cur, value) || strings.ContainsAny(cur, "•*") {
				return nil
			}
			clear = true
			continue
		}
		return nil
	}
	return errors.New("typing failed: value did not stick")
}
func (as *AgentSession) ValueOf(ctx context.Context, backendID int, selector, role, text string) (string, error) {
	if as == nil || as.s == nil {
		return "", errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var t *resolvedTarget
	var err error
	if selector != "" {
		t, err = as.resolveSelector(cctx, selector)
	} else {
		t, err = as.resolve(cctx, backendID, "", role, text)
	}
	if err != nil {
		return "", err
	}
	if t.BackendID > 0 {
		_, attrs := describeAttrs(cctx, as.s, t.BackendID)
		if v := strings.TrimSpace(attrs["value"]); v != "" {
			return v, nil
		}
		nodes, err := axTree(cctx, as.s)
		if err == nil {
			for _, n := range nodes {
				if n.BackendDOMNodeID == t.BackendID {
					if v := strings.TrimSpace(axStr(n.Value.Value)); v != "" {
						return v, nil
					}
					if v := strings.TrimSpace(axStr(n.Name.Value)); v != "" {
						return v, nil
					}
				}
			}
		}
	}
	if t.NodeID > 0 {
		raw, err := as.s.call(cctx, "DOM.getAttributes", map[string]any{"nodeId": t.NodeID})
		if err == nil {
			var out struct {
				Attributes []string `json:"attributes"`
			}
			if json.Unmarshal(raw, &out) == nil {
				for i := 0; i+1 < len(out.Attributes); i += 2 {
					if strings.EqualFold(out.Attributes[i], "value") {
						return out.Attributes[i+1], nil
					}
				}
			}
		}
	}
	return "", nil
}

func (as *AgentSession) resolveSelector(ctx context.Context, selector string) (*resolvedTarget, error) {
	s := as.s
	rawDoc, err := s.call(ctx, "DOM.getDocument", map[string]any{"depth": 1})
	if err != nil {
		return nil, err
	}
	var d struct {
		Root struct {
			NodeID int `json:"nodeId"`
		} `json:"root"`
	}
	if json.Unmarshal(rawDoc, &d) != nil || d.Root.NodeID <= 0 {
		return nil, errors.New("no document root")
	}
	rawQ, err := s.call(ctx, "DOM.querySelector", map[string]any{"nodeId": d.Root.NodeID, "selector": selector})
	if err != nil {
		return nil, err
	}
	var q struct {
		NodeID int `json:"nodeId"`
	}
	if json.Unmarshal(rawQ, &q) != nil || q.NodeID <= 0 {
		return nil, fmt.Errorf("selector not found: %s", selector)
	}
	backend := 0
	if rawDesc, derr := s.call(ctx, "DOM.describeNode", map[string]any{"nodeId": q.NodeID, "depth": 0}); derr == nil {
		var dn struct {
			Node struct {
				BackendNodeID int `json:"backendNodeId"`
			} `json:"node"`
		}
		if json.Unmarshal(rawDesc, &dn) == nil {
			backend = dn.Node.BackendNodeID
		}
	}
	return &resolvedTarget{NodeID: q.NodeID, BackendID: backend}, nil
}

func (as *AgentSession) pressWithMods(ctx context.Context, key, code string, vk, mods int) error {
	down := map[string]any{"type": "rawKeyDown", "key": key, "code": code, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk, "modifiers": mods}
	if _, err := as.s.call(ctx, "Input.dispatchKeyEvent", down); err != nil {
		return err
	}
	up := map[string]any{"type": "keyUp", "key": key, "code": code, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk, "modifiers": mods}
	_, err := as.s.call(ctx, "Input.dispatchKeyEvent", up)
	return err
}

type keySpec struct {
	code string
	vk   int
	text string
}

var keySpecs = map[string]keySpec{
	"Enter": {"Enter", 13, "\r"}, "Tab": {"Tab", 9, ""}, "Escape": {"Escape", 27, ""},
	"Backspace": {"Backspace", 8, ""}, "Delete": {"Delete", 46, ""}, "Space": {"Space", 32, " "},
	"ArrowUp": {"ArrowUp", 38, ""}, "ArrowDown": {"ArrowDown", 40, ""}, "ArrowLeft": {"ArrowLeft", 37, ""}, "ArrowRight": {"ArrowRight", 39, ""},
	"Home": {"Home", 36, ""}, "End": {"End", 35, ""}, "PageUp": {"PageUp", 33, ""}, "PageDown": {"PageDown", 34, ""},
}

func (as *AgentSession) pressKey(ctx context.Context, key string) error {
	sp, ok := keySpecs[key]
	if !ok {
		sp = keySpec{code: key, vk: 0, text: key}
	}
	down := map[string]any{"type": "keyDown", "key": key, "code": sp.code, "windowsVirtualKeyCode": sp.vk, "nativeVirtualKeyCode": sp.vk}
	if sp.text != "" {
		down["text"] = sp.text
	}
	if _, err := as.s.call(ctx, "Input.dispatchKeyEvent", down); err != nil {
		return err
	}
	up := map[string]any{"type": "keyUp", "key": key, "code": sp.code, "windowsVirtualKeyCode": sp.vk, "nativeVirtualKeyCode": sp.vk}
	_, err := as.s.call(ctx, "Input.dispatchKeyEvent", up)
	return err
}

func (as *AgentSession) PressKey(ctx context.Context, key string) error {
	if as == nil || as.s == nil {
		return errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return as.pressKey(cctx, key)
}

func (as *AgentSession) Screenshot(ctx context.Context) ([]byte, error) {
	if as == nil || as.s == nil {
		return nil, errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	raw, err := as.s.call(cctx, "Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		return nil, err
	}
	var out struct {
		Data string `json:"data"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Data == "" {
		return nil, errors.New("empty screenshot")
	}
	return base64.StdEncoding.DecodeString(out.Data)
}

func (as *AgentSession) URLTitle(ctx context.Context) (string, string) {
	if as == nil || as.s == nil {
		return "", ""
	}
	ts, err := as.client.targetInfo(ctx, as.s.targetID)
	if err != nil {
		return "", ""
	}
	return ts.URL, ts.Title
}

// Evaluate executes a JavaScript expression in this tab and returns its value as text.
func (as *AgentSession) Evaluate(ctx context.Context, expr string) (string, error) {
	if as == nil || as.s == nil {
		return "", errors.New("agent session closed")
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := as.s.call(cctx, "Runtime.evaluate", map[string]any{
		"expression": expr, "awaitPromise": true, "returnByValue": true, "userGesture": true,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text      string `json:"text"`
			Exception struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	if out.ExceptionDetails != nil {
		desc := strings.TrimSpace(out.ExceptionDetails.Exception.Description)
		if desc == "" {
			desc = out.ExceptionDetails.Text
		}
		return "", fmt.Errorf("javascript error: %s", desc)
	}
	switch v := out.Result.Value.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	default:
		b, _ := json.Marshal(v)
		return string(b), nil
	}
}

// Fetch runs fetch() inside the current page context, so profile cookies/session and the
// page origin apply. It returns the HTTP status and response body text.
func (as *AgentSession) Fetch(ctx context.Context, method, rawurl string, headers map[string]string, body string) (int, string, error) {
	if strings.TrimSpace(method) == "" {
		method = "GET"
	}
	if headers == nil {
		headers = map[string]string{}
	}
	mb, _ := json.Marshal(strings.ToUpper(strings.TrimSpace(method)))
	ub, _ := json.Marshal(rawurl)
	hb, _ := json.Marshal(headers)
	bb, _ := json.Marshal(body)
	expr := `(async () => {
  const method = ` + string(mb) + `;
  const url = ` + string(ub) + `;
  const headers = ` + string(hb) + `;
  const body = ` + string(bb) + `;
  if (body && !Object.keys(headers).some(k => k.toLowerCase() === 'content-type')) {
    headers['Content-Type'] = 'application/json';
  }
  const r = await fetch(url, {method, headers, body: body || undefined, credentials: 'include'});
  const text = await r.text();
  return JSON.stringify({status: r.status, body: text});
})()`
	out, err := as.Evaluate(ctx, expr)
	if err != nil {
		return 0, "", err
	}
	var res struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return 0, "", fmt.Errorf("unexpected fetch result: %w", err)
	}
	return res.Status, res.Body, nil
}
