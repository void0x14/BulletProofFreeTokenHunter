// Package browser drives the locally running VoidChrome / Chrome through CDP.
//
// Lessons from VoidChrome's zemin layer (cdp-kahin-mcp docs/zemin-cf-gecis.md):
// injecting JS into a Cloudflare-challenged page poisons the session; the
// native TamOtonomCaptchaSolver runs with zero page JS while it works (frame
// tree geometry + one real mouse click at view_x+20, view_y+h/2). This client
// therefore never calls Runtime.evaluate: it navigates its own target, watches
// protocol-level state (network document response, frame tree, DOM iframe
// geometry, /json/list title+url), lets the native solver work, and also clicks
// provider widgets (including OOPIF Turnstile) with real Input.dispatchMouseEvent
// events immediately and every 700ms. Existing user tabs are never touched;
// only the target created here is closed.
package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/gorilla/websocket"
)

// Client talks to one Chrome DevTools endpoint. It opens a dedicated tab per
// request and always closes only that tab.
type Client struct {
	CDPURL  string
	Timeout time.Duration
	mu      sync.Mutex
	httpc   *http.Client
}

func New(cdpURL string, timeout time.Duration) *Client {
	cdpURL = strings.TrimSpace(cdpURL)
	if cdpURL == "" {
		return nil
	}
	if timeout <= 0 {
		timeout = 35 * time.Second
	}
	return &Client{
		CDPURL:  strings.TrimRight(cdpURL, "/"),
		Timeout: timeout,
		httpc:   &http.Client{Timeout: 8 * time.Second},
	}
}

// Page is the final rendered state of a browser tab.
type Page struct {
	URL         string `json:"url"`
	Title       string `json:"title"`
	ContentType string `json:"content_type"`
	Status      int    `json:"status"`
	Content     string `json:"content"`
	HTML        string `json:"html,omitempty"`
	Text        string `json:"text,omitempty"`
	Challenge   bool   `json:"challenge"`
	Clicked     int    `json:"clicked"`
	Via         string `json:"via"`
}

type targetInfo struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	Title                string `json:"title"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

type frameNode struct {
	Frame struct {
		ID          string `json:"id"`
		ParentID    string `json:"parentId"`
		URL         string `json:"url"`
		URLFragment string `json:"urlFragment"`
		Name        string `json:"name"`
	} `json:"frame"`
	ChildFrames []frameNode `json:"childFrames"`
}

type widgetFrame struct {
	ID  string
	URL string
	CF  bool
}

type rpcMessage struct {
	ID     *int            `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type rpcReply struct {
	result json.RawMessage
	err    error
}

type session struct {
	client   *Client
	targetID string
	conn     *websocket.Conn

	writeMu sync.Mutex
	mu      sync.Mutex
	nextID  int
	pending map[int]chan rpcReply
	closed  bool
	done    chan struct{}

	// Protocol-level state, updated by the reader goroutine (no page JS).
	mainFrameID string
	docReqID    string
	docStatus   int
	docMime     string
	docLoaded   bool
	clicked     int
}

func (c *Client) openTarget(ctx context.Context) (*targetInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.CDPURL+"/json/new?about:blank", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cdp new tab: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cdp new tab: http %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var t targetInfo
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, fmt.Errorf("cdp new tab: %w", err)
	}
	if t.ID == "" || t.WebSocketDebuggerURL == "" {
		return nil, errors.New("cdp new tab: empty target")
	}
	return &t, nil
}

func (c *Client) closeTarget(ctx context.Context, id string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.CDPURL+"/json/close/"+id, nil)
	if err != nil {
		return
	}
	resp, err := c.httpc.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func (c *Client) targetInfo(ctx context.Context, id string) (targetInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.CDPURL+"/json/list", nil)
	if err != nil {
		return targetInfo{}, err
	}
	resp, err := c.httpc.Do(req)
	if err != nil {
		return targetInfo{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return targetInfo{}, err
	}
	var list []targetInfo
	if err := json.Unmarshal(body, &list); err != nil {
		return targetInfo{}, err
	}
	for _, t := range list {
		if t.ID == id {
			return t, nil
		}
	}
	return targetInfo{}, errors.New("target not found")
}

func (c *Client) openSession(ctx context.Context) (*session, error) {
	t, err := c.openTarget(ctx)
	if err != nil {
		return nil, err
	}
	dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	conn, _, err := dialer.DialContext(ctx, t.WebSocketDebuggerURL, nil)
	if err != nil {
		c.closeTarget(context.Background(), t.ID)
		return nil, fmt.Errorf("cdp dial: %w", err)
	}
	s := &session{
		client:   c,
		targetID: t.ID,
		conn:     conn,
		pending:  make(map[int]chan rpcReply),
		done:     make(chan struct{}),
	}
	go s.readLoop()
	for _, m := range []string{"Page.enable", "Network.enable", "DOM.enable"} {
		if _, err := s.call(ctx, m, nil); err != nil {
			s.close()
			return nil, err
		}
	}
	// Record the main frame id (protocol call; no page script).
	if raw, err := s.call(ctx, "Page.getFrameTree", nil); err == nil {
		var ft struct {
			FrameTree frameNode `json:"frameTree"`
		}
		if json.Unmarshal(raw, &ft) == nil && ft.FrameTree.Frame.ID != "" {
			s.mu.Lock()
			s.mainFrameID = ft.FrameTree.Frame.ID
			s.mu.Unlock()
		}
	}
	return s, nil
}

func (s *session) readLoop() {
	defer func() {
		s.mu.Lock()
		s.closed = true
		for id, ch := range s.pending {
			delete(s.pending, id)
			ch <- rpcReply{err: errors.New("cdp connection closed")}
		}
		s.mu.Unlock()
		close(s.done)
	}()
	for {
		_, data, err := s.conn.ReadMessage()
		if err != nil {
			return
		}
		var m rpcMessage
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if m.ID != nil {
			s.mu.Lock()
			ch := s.pending[*m.ID]
			delete(s.pending, *m.ID)
			s.mu.Unlock()
			if ch != nil {
				if m.Error != nil {
					ch <- rpcReply{err: fmt.Errorf("cdp error %d: %s", m.Error.Code, m.Error.Message)}
				} else {
					ch <- rpcReply{result: m.Result}
				}
			}
			continue
		}
		s.handleEvent(m.Method, m.Params)
	}
}

// handleEvent tracks document navigation/lifecycle from protocol events only.
func (s *session) handleEvent(method string, params json.RawMessage) {
	switch method {
	case "Network.responseReceived":
		var p struct {
			RequestID string `json:"requestId"`
			Type      string `json:"type"`
			FrameID   string `json:"frameId"`
			Response  struct {
				Status   int               `json:"status"`
				MimeType string            `json:"mimeType"`
				Headers  map[string]string `json:"headers"`
			} `json:"response"`
		}
		if json.Unmarshal(params, &p) != nil || p.Type != "Document" {
			return
		}
		s.mu.Lock()
		if s.mainFrameID == "" || p.FrameID == "" || p.FrameID == s.mainFrameID {
			s.docReqID = p.RequestID
			s.docStatus = p.Response.Status
			mime := p.Response.MimeType
			if mime == "" {
				for k, v := range p.Response.Headers {
					if strings.EqualFold(k, "content-type") {
						mime = v
						break
					}
				}
			}
			s.docMime = mime
			s.docLoaded = false
		}
		s.mu.Unlock()
	case "Network.loadingFinished", "Network.loadingFailed":
		var p struct {
			RequestID string `json:"requestId"`
		}
		if json.Unmarshal(params, &p) != nil {
			return
		}
		s.mu.Lock()
		if p.RequestID != "" && p.RequestID == s.docReqID {
			s.docLoaded = true
		}
		s.mu.Unlock()
	case "Page.frameNavigated":
		var p struct {
			Frame struct {
				ID       string `json:"id"`
				ParentID string `json:"parentId"`
			} `json:"frame"`
		}
		if json.Unmarshal(params, &p) == nil && p.Frame.ParentID == "" && p.Frame.ID != "" {
			s.mu.Lock()
			s.mainFrameID = p.Frame.ID
			s.mu.Unlock()
		}
	}
}

func (s *session) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("cdp connection closed")
	}
	s.nextID++
	id := s.nextID
	ch := make(chan rpcReply, 1)
	s.pending[id] = ch
	s.mu.Unlock()

	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	s.writeMu.Lock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.client.Timeout))
	err = s.conn.WriteMessage(websocket.TextMessage, b)
	s.writeMu.Unlock()
	if err != nil {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return nil, err
	}
	timer := time.NewTimer(s.client.Timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.result, r.err
	case <-s.done:
		return nil, errors.New("cdp connection closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, fmt.Errorf("cdp %s timeout", method)
	}
}

func (s *session) close() {
	// Close only the tab this session created.
	if s.conn != nil {
		_ = s.conn.Close()
	}
	<-s.done
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	s.client.closeTarget(ctx, s.targetID)
}

func (s *session) frameTree(ctx context.Context) (frameNode, error) {
	raw, err := s.call(ctx, "Page.getFrameTree", nil)
	if err != nil {
		return frameNode{}, err
	}
	var out struct {
		FrameTree frameNode `json:"frameTree"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return frameNode{}, err
	}
	return out.FrameTree, nil
}

var (
	challengeTitleRe = regexp.MustCompile(`(?i)just a moment|checking your browser|verify you are human|attention required|ddos-guard|please wait`)
	challengeURLRe   = regexp.MustCompile(`(?i)/cdn-cgi/challenge-platform/|__cf_chl|cf_chl_|/cdn-cgi/l/chk_`)
)

func findWidgetFrame(root frameNode) *widgetFrame {
	var walk func(n frameNode, main bool) *widgetFrame
	walk = func(n frameNode, main bool) *widgetFrame {
		if !main && n.Frame.ID != "" {
			u := n.Frame.URL
			lower := strings.ToLower(u)
			name := strings.ToLower(n.Frame.Name)
			if !strings.Contains(lower, "frame=challenge") && !strings.Contains(lower, "bframe") {
				cf := strings.Contains(lower, "challenges.cloudflare.com") || strings.Contains(lower, "turnstile") || strings.HasPrefix(name, "cf-chl-widget")
				hc := strings.Contains(lower, "hcaptcha.com")
				rc := strings.Contains(lower, "recaptcha")
				if cf || hc || rc {
					return &widgetFrame{ID: n.Frame.ID, URL: u, CF: cf}
				}
			}
		}
		for _, ch := range n.ChildFrames {
			if w := walk(ch, false); w != nil {
				return w
			}
		}
		return nil
	}
	return walk(root, true)
}

type domNode struct {
	NodeID          int       `json:"nodeId"`
	NodeName        string    `json:"nodeName"`
	LocalName       string    `json:"localName"`
	Attributes      []string  `json:"attributes"`
	ContentDocument *domNode  `json:"contentDocument"`
	ShadowRoots     []domNode `json:"shadowRoots"`
	Children        []domNode `json:"children"`
}

type widgetPoint struct {
	X    float64
	Y    float64
	URL  string
	CF   bool
	Node int
}

func domAttr(attrs []string, name string) string {
	for i := 0; i+1 < len(attrs); i += 2 {
		if strings.EqualFold(attrs[i], name) {
			return attrs[i+1]
		}
	}
	return ""
}

// findWidgetDOM locates a provider iframe through the protocol DOM tree. CDP
// Page.getFrameTree omits out-of-process iframes, which is where Turnstile,
// hCaptcha and reCAPTCHA widgets live; DOM.getDocument(pierce=true) returns the
// iframe node and DOM.getBoxModel yields its viewport rectangle. This mirrors
// TamOtonomCaptchaSolver.cc FindWidgetPoint without executing any page JS.
func (s *session) findWidgetDOM(ctx context.Context) *widgetPoint {
	raw, err := s.call(ctx, "DOM.getDocument", map[string]any{"depth": -1, "pierce": true})
	if err != nil {
		return nil
	}
	var doc struct {
		Root domNode `json:"root"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var nodes []*domNode
	var walk func(n *domNode)
	walk = func(n *domNode) {
		if n == nil {
			return
		}
		if strings.EqualFold(n.LocalName, "iframe") || strings.EqualFold(n.NodeName, "iframe") {
			src := domAttr(n.Attributes, "src")
			lower := strings.ToLower(src)
			if lower != "" && !strings.Contains(lower, "frame=challenge") && !strings.Contains(lower, "bframe") {
				cf := strings.Contains(lower, "challenges.cloudflare.com") || strings.Contains(lower, "turnstile")
				hc := strings.Contains(lower, "hcaptcha.com")
				rc := strings.Contains(lower, "recaptcha")
				if cf || hc || rc {
					nodes = append(nodes, n)
				}
			}
		}
		for i := range n.ShadowRoots {
			walk(&n.ShadowRoots[i])
		}
		for i := range n.Children {
			walk(&n.Children[i])
		}
		if n.ContentDocument != nil {
			walk(n.ContentDocument)
		}
	}
	walk(&doc.Root)
	for _, n := range nodes {
		rawBox, err := s.call(ctx, "DOM.getBoxModel", map[string]any{"nodeId": n.NodeID})
		if err != nil {
			continue
		}
		var bm struct {
			Model struct {
				Content []float64 `json:"content"`
				Border  []float64 `json:"border"`
			} `json:"model"`
		}
		if json.Unmarshal(rawBox, &bm) != nil {
			continue
		}
		quad := bm.Model.Content
		if len(quad) != 8 {
			quad = bm.Model.Border
		}
		if len(quad) != 8 {
			continue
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
		wpx, hpx := maxX-minX, maxY-minY
		if wpx < 40 || hpx < 20 {
			continue
		}
		src := domAttr(n.Attributes, "src")
		lower := strings.ToLower(src)
		cf := strings.Contains(lower, "challenges.cloudflare.com") || strings.Contains(lower, "turnstile")
		rx := wpx / 2
		if wpx >= 120 {
			if cf {
				rx = 20
			} else {
				rx = 26
			}
		}
		x := minX + rx
		y := minY + hpx/2
		if x <= 0 || y <= 0 {
			continue
		}
		return &widgetPoint{X: x, Y: y, URL: src, CF: cf, Node: n.NodeID}
	}
	return nil
}

func (s *session) state() (reqID string, status int, mime string, loaded bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.docReqID, s.docStatus, s.docMime, s.docLoaded
}

// clickFrame resolves the provider frame owner via CDP DOM geometry and sends
// a real mouse click. It mirrors TamOtonomCaptchaSolver.cc FindWidgetPoint:
// rx = 20 for Cloudflare when the widget is >= 120 CSS px wide, 26 for other
// providers, otherwise the frame center; y = frame center.
func (s *session) clickFrame(ctx context.Context, w *widgetFrame, salt uint32) (bool, error) {
	raw, err := s.call(ctx, "DOM.getFrameOwner", map[string]any{"frameId": w.ID})
	if err != nil {
		return false, err
	}
	var owner struct {
		BackendNodeID int `json:"backendNodeId"`
		NodeID        int `json:"nodeId"`
	}
	if err := json.Unmarshal(raw, &owner); err != nil {
		return false, err
	}
	params := map[string]any{}
	if owner.BackendNodeID > 0 {
		params["backendNodeId"] = owner.BackendNodeID
	} else if owner.NodeID > 0 {
		params["nodeId"] = owner.NodeID
	} else {
		return false, errors.New("frame owner has no node id")
	}
	raw, err = s.call(ctx, "DOM.getBoxModel", params)
	if err != nil {
		return false, err
	}
	var bm struct {
		Model struct {
			Content []float64 `json:"content"`
			Border  []float64 `json:"border"`
			Width   float64   `json:"width"`
			Height  float64   `json:"height"`
		} `json:"model"`
	}
	if err := json.Unmarshal(raw, &bm); err != nil {
		return false, err
	}
	quad := bm.Model.Content
	if len(quad) != 8 {
		quad = bm.Model.Border
	}
	if len(quad) != 8 {
		return false, errors.New("frame has no box quad")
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
	wpx := maxX - minX
	hpx := maxY - minY
	if wpx < 40 || hpx < 20 {
		return false, nil
	}
	rx := wpx / 2
	if wpx >= 120 {
		if w.CF {
			rx = 20
		} else {
			rx = 26
		}
	}
	x := minX + rx
	y := minY + hpx/2
	if x <= 0 || y <= 0 {
		return false, nil
	}
	if err := s.HumanClickAt(ctx, x, y, salt); err != nil {
		return false, err
	}
	return true, nil
}

// JitterF mirrors TamOtonomCaptchaSolver.cc's deterministic jitter.
func JitterF(amp int32, salt uint32) float64 {
	if amp <= 0 {
		return 0
	}
	h := salt*2654435761 + 0x9e3779b9
	h ^= h >> 13
	h *= 0x5bd1e995
	h ^= h >> 15
	r := int32(h%uint32(2*amp+1)) - amp
	return float64(r)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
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

// HumanClickAt ports the real-mouse approach + press/release path from
// TamOtonomCaptchaSolver.cc and sends it through CDP Input events.
func (s *session) HumanClickAt(ctx context.Context, x, y float64, salt uint32) error {
	steps := 7 + int(salt%4)
	sx := x - 110 - float64(salt%45)
	sy := y - 60 - float64((salt*7)%35)
	for i := 1; i <= steps; i++ {
		t := float64(i) / float64(steps)
		e := t * t * (3 - 2*t)
		px := sx + (x-sx)*e + JitterF(2, salt+uint32(i)*17)
		py := sy + (y-sy)*e + JitterF(2, salt+uint32(i)*31)
		if _, err := s.call(ctx, "Input.dispatchMouseEvent", map[string]any{
			"type": "mouseMoved", "x": px, "y": py, "button": "none",
		}); err != nil {
			return err
		}
		if err := sleepCtx(ctx, time.Duration(12+(salt+uint32(i)*7)%13)*time.Millisecond); err != nil {
			return err
		}
	}
	fx := x + JitterF(1, salt+91)
	fy := y + JitterF(1, salt+57)
	if _, err := s.call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseMoved", "x": fx, "y": fy, "button": "none",
	}); err != nil {
		return err
	}
	if err := sleepCtx(ctx, time.Duration(6+(salt*13)%18)*time.Millisecond); err != nil {
		return err
	}
	if _, err := s.call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type": "mousePressed", "x": fx, "y": fy, "button": "left", "clickCount": 1,
	}); err != nil {
		return err
	}
	if err := sleepCtx(ctx, time.Duration(55+(salt*5)%55)*time.Millisecond); err != nil {
		return err
	}
	_, err := s.call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseReleased", "x": fx, "y": fy, "button": "left", "clickCount": 1,
	})
	return err
}

// waitSettled polls only protocol level state. No page JavaScript is executed.
// While a challenge is active it mirrors TamOtonomCaptchaSolver.cc: locate the
// provider widget via frame tree and DOM iframe geometry, click immediately
// with a real mouse event, and retry once every 700ms until the page clears.
func (s *session) waitSettled(ctx context.Context, start time.Time) (targetInfo, bool, error) {
	const (
		clickDelay = 700 * time.Millisecond
		pollEvery  = 200 * time.Millisecond
		domEvery   = 250 * time.Millisecond
	)
	lastClick := time.Time{}
	lastDOM := time.Time{}
	var domWidget *widgetPoint
	activeSeen := false
	for {
		ts, _ := s.client.targetInfo(ctx, s.targetID)
		title := ts.Title
		url := ts.URL
		root, ftErr := s.frameTree(ctx)
		var widget *widgetFrame
		if ftErr == nil {
			widget = findWidgetFrame(root)
		}
		_, status, mime, loaded := s.state()
		_ = status
		_ = mime
		active := challengeTitleRe.MatchString(title) || challengeURLRe.MatchString(url) || widget != nil
		if active {
			activeSeen = true
			if time.Since(lastDOM) >= domEvery {
				domWidget = s.findWidgetDOM(ctx)
				lastDOM = time.Now()
			}
			if time.Since(lastClick) >= clickDelay {
				salt := uint32(s.clicked)*977 + uint32(time.Now().UnixNano()&0xffff)
				clickedOK := false
				if domWidget != nil {
					if err := s.HumanClickAt(ctx, domWidget.X, domWidget.Y, salt); err == nil {
						clickedOK = true
					}
				} else if widget != nil {
					if ok, err := s.clickFrame(ctx, widget, salt); err == nil && ok {
						clickedOK = true
					}
				}
				if clickedOK {
					s.mu.Lock()
					s.clicked++
					s.mu.Unlock()
					lastClick = time.Now()
				}
			}
		} else {
			domWidget = nil
		}
		elapsed := time.Since(start)
		if !active && title != "" && strings.HasPrefix(url, "http") && (loaded || elapsed > 2500*time.Millisecond) {
			// Settle: confirm the challenge did not come back.
			if err := sleepCtx(ctx, 350*time.Millisecond); err != nil {
				return ts, active, err
			}
			ts2, err := s.client.targetInfo(ctx, s.targetID)
			if err == nil {
				ts = ts2
			}
			root2, ftErr2 := s.frameTree(ctx)
			widget2 := (*widgetFrame)(nil)
			if ftErr2 == nil {
				widget2 = findWidgetFrame(root2)
			}
			if widget2 == nil && !challengeTitleRe.MatchString(ts.Title) && !challengeURLRe.MatchString(ts.URL) {
				return ts, false, nil
			}
			activeSeen = true
		}
		if elapsed >= s.client.Timeout {
			if activeSeen || widget != nil {
				return ts, true, fmt.Errorf("challenge not solved within %s", s.client.Timeout)
			}
			return ts, false, fmt.Errorf("browser page did not settle within %s", s.client.Timeout)
		}
		if err := sleepCtx(ctx, pollEvery); err != nil {
			return ts, active, err
		}
	}
}

// readContent recovers the main document body without evaluating page JS.
// Preferred source is the raw network response (works for RSS/XML/JSON/HTML);
// DOM.getOuterHTML is the protocol-level fallback.
func (s *session) readContent(ctx context.Context) (raw, mime string, status int) {
	reqID, st, mime, _ := s.state()
	if reqID != "" {
		if out, err := s.call(ctx, "Network.getResponseBody", map[string]any{"requestId": reqID}); err == nil {
			var body struct {
				Body          string `json:"body"`
				Base64Encoded bool   `json:"base64Encoded"`
			}
			if json.Unmarshal(out, &body) == nil && body.Body != "" {
				if body.Base64Encoded {
					if dec, err := base64.StdEncoding.DecodeString(body.Body); err == nil {
						return string(dec), mime, st
					}
				}
				return body.Body, mime, st
			}
		}
	}
	rawDoc, err := s.call(ctx, "DOM.getDocument", map[string]any{"depth": 0})
	if err == nil {
		var d struct {
			Root struct {
				NodeID int `json:"nodeId"`
			} `json:"root"`
		}
		if json.Unmarshal(rawDoc, &d) == nil && d.Root.NodeID > 0 {
			if out, err := s.call(ctx, "DOM.getOuterHTML", map[string]any{"nodeId": d.Root.NodeID}); err == nil {
				var o struct {
					OuterHTML string `json:"outerHTML"`
				}
				if json.Unmarshal(out, &o) == nil && o.OuterHTML != "" {
					if mime == "" {
						mime = "text/html"
					}
					if st == 0 {
						st = 200
					}
					return o.OuterHTML, mime, st
				}
			}
		}
	}
	if st == 0 {
		st = 200
	}
	return "", mime, st
}

var tagRe = regexp.MustCompile(`(?s)<script[^>]*>.*?</script>|<style[^>]*>.*?</style>|<[^>]+>`)

func stripHTML(s string) string {
	s = tagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	var b strings.Builder
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !space && b.Len() > 0 {
				b.WriteByte(' ')
				space = true
			}
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// Fetch opens a temporary tab, waits through Cloudflare/CAPTCHA, and returns
// the final page content. Only the tab created here is closed afterwards.
func (c *Client) Fetch(ctx context.Context, rawurl string) (*Page, error) {
	if c == nil {
		return nil, errors.New("browser disabled")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	start := time.Now()
	s, err := c.openSession(ctx)
	if err != nil {
		return nil, err
	}
	defer s.close()
	if _, err := s.call(ctx, "Page.navigate", map[string]any{"url": rawurl}); err != nil {
		return nil, err
	}
	ts, challenged, err := s.waitSettled(ctx, start)
	if err != nil {
		// Return whatever final state we can still read, flagged as challenge.
		raw, mime, status := s.readContent(ctx)
		p := buildPage(rawurl, ts, raw, mime, status, challenged, s.clicked)
		return p, err
	}
	raw, mime, status := s.readContent(ctx)
	p := buildPage(rawurl, ts, raw, mime, status, false, s.clicked)
	return p, nil
}

func buildPage(reqURL string, ts targetInfo, raw, mime string, status int, challenged bool, clicked int) *Page {
	if status == 0 {
		status = 200
	}
	lowerMime := strings.ToLower(mime)
	trimmed := strings.TrimSpace(raw)
	isHTML := strings.Contains(lowerMime, "html") || (mime == "" && (strings.HasPrefix(strings.ToLower(trimmed), "<!doctype html") || strings.HasPrefix(strings.ToLower(trimmed), "<html")))
	page := &Page{
		URL:         ts.URL,
		Title:       ts.Title,
		ContentType: mime,
		Status:      status,
		Content:     raw,
		Challenge:   challenged,
		Clicked:     clicked,
		Via:         "cdp-browser",
	}
	if page.URL == "" || page.URL == "about:blank" {
		page.URL = reqURL
	}
	if isHTML {
		page.HTML = raw
		page.Text = stripHTML(raw)
	} else {
		page.Text = raw
	}
	return page
}
