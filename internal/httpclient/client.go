package httpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const DefaultUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// Client prefers the system curl binary (same TLS/HTTP fingerprint as a real
// browser request; this is what gets around Linux.do's 403 for Go/Node
// clients), with a Go net/http fallback when curl is missing. FlareSolverr is
// an optional fallback for 403/503 responses.
type Client struct {
	Timeout         time.Duration
	UserAgent       string
	FlareSolverrURL string
	curlPath        string
}

type Response struct {
	Body        []byte
	Status      int
	ContentType string
	Latency     time.Duration
	Via         string
}

func New(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	c := &Client{Timeout: timeout, UserAgent: DefaultUA}
	if p, err := exec.LookPath("curl"); err == nil {
		c.curlPath = p
	}
	return c
}

func (c *Client) Get(ctx context.Context, rawurl string, headers map[string]string) (*Response, error) {
	return c.do(ctx, http.MethodGet, rawurl, headers, nil)
}

func (c *Client) PostJSON(ctx context.Context, rawurl string, headers map[string]string, body []byte) (*Response, error) {
	h := map[string]string{"Content-Type": "application/json", "Accept": "application/json"}
	for k, v := range headers {
		h[k] = v
	}
	return c.do(ctx, http.MethodPost, rawurl, h, body)
}

func (c *Client) do(ctx context.Context, method, rawurl string, headers map[string]string, body []byte) (*Response, error) {
	cctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	var resp *Response
	var err error
	if c.curlPath != "" {
		resp, err = c.viaCurl(cctx, method, rawurl, headers, body)
	} else {
		resp, err = c.viaGo(cctx, method, rawurl, headers, body)
	}
	if err != nil {
		return resp, err
	}
	if method == http.MethodGet && c.FlareSolverrURL != "" && (resp.Status == 403 || resp.Status == 503) {
		if fs, ferr := c.viaFlareSolverr(ctx, rawurl); ferr == nil && len(fs.Body) > 0 {
			return fs, nil
		}
	}
	return resp, nil
}

func hasHeader(headers map[string]string, name string) bool {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

func (c *Client) viaCurl(ctx context.Context, method, rawurl string, headers map[string]string, body []byte) (*Response, error) {
	tmp, err := os.CreateTemp("", "hunter-http-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)

	ua := c.UserAgent
	if ua == "" {
		ua = DefaultUA
	}
	args := []string{
		"-sS", "-L", "--compressed",
		"--max-time", strconv.FormatFloat(c.Timeout.Seconds(), 'f', -1, 64),
		"-o", tmpPath,
		"-w", "%{http_code}\t%{content_type}",
	}
	if !hasHeader(headers, "User-Agent") {
		args = append(args, "-A", ua)
	}
	for k, v := range headers {
		args = append(args, "-H", k+": "+v)
	}
	if method != http.MethodGet {
		args = append(args, "-X", method)
	}
	if body != nil {
		args = append(args, "--data-binary", "@-")
	}
	args = append(args, rawurl)

	cmd := exec.CommandContext(ctx, c.curlPath, args...)
	var metaBuf, errBuf bytes.Buffer
	cmd.Stdout = &metaBuf
	cmd.Stderr = &errBuf
	if body != nil {
		cmd.Stdin = bytes.NewReader(body)
	}
	start := time.Now()
	err = cmd.Run()
	latency := time.Since(start)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("curl %s: %s", rawurl, msg)
	}
	meta := strings.TrimSpace(metaBuf.String())
	parts := strings.SplitN(meta, "\t", 2)
	if len(parts) == 0 {
		return nil, errors.New("curl: missing response metadata")
	}
	status, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
	ctype := ""
	if len(parts) == 2 {
		ctype = strings.TrimSpace(parts[1])
	}
	b, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, err
	}
	return &Response{Body: b, Status: status, ContentType: ctype, Latency: latency, Via: "curl"}, nil
}

func (c *Client) viaGo(ctx context.Context, method, rawurl string, headers map[string]string, body []byte) (*Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawurl, rd)
	if err != nil {
		return nil, err
	}
	ua := c.UserAgent
	if ua == "" {
		ua = DefaultUA
	}
	if !hasHeader(headers, "User-Agent") {
		req.Header.Set("User-Agent", ua)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	hc := &http.Client{Timeout: c.Timeout}
	start := time.Now()
	resp, err := hc.Do(req)
	latency := time.Since(start)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return &Response{Body: b, Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), Latency: latency, Via: "go"}, nil
}

func (c *Client) viaFlareSolverr(ctx context.Context, rawurl string) (*Response, error) {
	payload := map[string]any{"cmd": "request.get", "url": rawurl, "maxTimeout": int(c.Timeout.Milliseconds())}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.FlareSolverrURL, "/")+"/v1", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := &http.Client{Timeout: c.Timeout + 10*time.Second}
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Solution struct {
			Response string `json:"response"`
			Status   int    `json:"status"`
		} `json:"solution"`
	}
	if err := json.Unmarshal(b, &parsed); err != nil {
		return nil, err
	}
	if parsed.Solution.Response == "" {
		return nil, errors.New("flaresolverr: empty response")
	}
	status := parsed.Solution.Status
	if status == 0 {
		status = http.StatusOK
	}
	return &Response{Body: []byte(parsed.Solution.Response), Status: status, ContentType: "text/html", Latency: time.Since(start), Via: "flaresolverr"}, nil
}
