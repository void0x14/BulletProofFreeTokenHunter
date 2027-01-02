package mailbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Matamail is a fallback mailbox backed by matamail.com (haomail.us) for
// Chinese sites that reject custom catch-all domains.
type Matamail struct {
	Base string
}

func NewMatamail() *Matamail {
	return &Matamail{Base: "https://matamail.com"}
}

type mmSession struct {
	client *http.Client
	logged bool
	seen   map[uint32]bool
}

func newMMSession() *mmSession {
	jar, _ := cookiejar.New(nil)
	return &mmSession{
		client: &http.Client{Jar: jar, Timeout: 25 * time.Second},
		seen:   map[uint32]bool{},
	}
}

func (m *Matamail) base() string {
	b := strings.TrimRight(strings.TrimSpace(m.Base), "/")
	if b == "" {
		b = "https://matamail.com"
	}
	return b
}

func randomUser() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "hunter" + hex.EncodeToString(b)
}

var (
	mmCSRFRe  = regexp.MustCompile(`name="_csrf" value="([^"]+)"`)
	mmTokenRe = regexp.MustCompile(`name="_token" value="([^"]+)"`)
	mmRowRe   = regexp.MustCompile(`this\.add_message_row\((\d+),`)
)

// CreateAccount registers a temporary haomail.us mailbox and returns its
// address and password.
func (m *Matamail) CreateAccount(ctx context.Context) (string, string, error) {
	s := newMMSession()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, m.base()+"/register/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", "", err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()
	match := mmCSRFRe.FindSubmatch(body)
	if len(match) < 2 {
		return "", "", errors.New("matamail: csrf token not found")
	}
	csrf := string(match[1])
	user := randomUser()
	pass := "Ht-" + user[6:] + "!9"
	form := url.Values{}
	form.Set("_method", "put")
	form.Set("_csrf", csrf)
	form.Set("action_type", "normal")
	form.Set("name", user)
	form.Set("zhudedomain", "haomail.us")
	form.Set("password", pass)
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, m.base()+"/rajax/", strings.NewReader(form.Encode()))
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	resp, err = s.client.Do(req)
	if err != nil {
		return "", "", err
	}
	body, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	var out struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			Email string `json:"email"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &out) != nil || out.Code != 200 || strings.TrimSpace(out.Data.Email) == "" {
		return "", "", fmt.Errorf("matamail register failed: %s", strings.TrimSpace(string(body)))
	}
	return strings.TrimSpace(out.Data.Email), pass, nil
}

func (s *mmSession) login(ctx context.Context, base, email, password string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()
	match := mmTokenRe.FindSubmatch(body)
	token := ""
	if len(match) >= 2 {
		token = string(match[1])
	}
	form := url.Values{}
	form.Set("_token", token)
	form.Set("_task", "login")
	form.Set("_action", "login")
	form.Set("_timezone", "_default_")
	form.Set("_url", "")
	form.Set("_user", email)
	form.Set("_pass", password)
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, base+"/?_task=login", strings.NewReader(form.Encode()))
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = s.client.Do(req)
	if err != nil {
		return err
	}
	body, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if strings.Contains(strings.ToLower(resp.Request.URL.Path), "login") || strings.Contains(string(body), "rcmloginuser") {
		return errors.New("matamail login failed")
	}
	s.logged = true
	return nil
}

func (s *mmSession) listUIDs(ctx context.Context, base, mbox string) ([]uint32, error) {
	u := base + "/?" + url.Values{
		"_task": {"mail"}, "_action": {"list"}, "_mbox": {mbox}, "_remote": {"1"}, "_unlock": {"0"},
	}.Encode()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("matamail list http %d", resp.StatusCode)
	}
	var out struct {
		Exec string `json:"exec"`
	}
	if json.Unmarshal(body, &out) != nil {
		return nil, errors.New("matamail list: not json")
	}
	var uids []uint32
	for _, m := range mmRowRe.FindAllStringSubmatch(out.Exec, -1) {
		if len(m) >= 2 {
			if n, err := strconv.ParseUint(m[1], 10, 32); err == nil {
				uids = append(uids, uint32(n))
			}
		}
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	return uids, nil
}

func (s *mmSession) fetchMessage(ctx context.Context, base string, uid uint32, mbox string) (Message, error) {
	u := base + "/?" + url.Values{
		"_task": {"mail"}, "_action": {"viewsource"}, "_uid": {strconv.FormatUint(uint64(uid), 10)},
		"_mbox": {mbox}, "_framed": {"1"},
	}.Encode()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := s.client.Do(req)
	if err != nil {
		return Message{}, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	resp.Body.Close()
	if resp.StatusCode != 200 || len(body) == 0 {
		return Message{}, fmt.Errorf("matamail viewsource http %d", resp.StatusCode)
	}
	return ParseMessage(uid, body), nil
}

// WaitFor logs in and polls INBOX (then Junk) for new messages.
func (m *Matamail) WaitFor(ctx context.Context, email, password string, timeout time.Duration) ([]Message, error) {
	if strings.TrimSpace(email) == "" || strings.TrimSpace(password) == "" {
		return nil, errors.New("matamail email/password required")
	}
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	base := m.base()
	s := newMMSession()
	if err := s.login(ctx, base, email, password); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, mbox := range []string{"INBOX", "Junk"} {
			uids, err := s.listUIDs(ctx, base, mbox)
			if err != nil {
				s.logged = false
				_ = s.login(ctx, base, email, password)
				continue
			}
			var out []Message
			for _, uid := range uids {
				if s.seen[uid] {
					continue
				}
				msg, err := s.fetchMessage(ctx, base, uid, mbox)
				if err != nil {
					continue
				}
				s.seen[uid] = true
				out = append(out, msg)
			}
			if len(out) > 0 {
				return out, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("matamail timeout waiting for %s", email)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
