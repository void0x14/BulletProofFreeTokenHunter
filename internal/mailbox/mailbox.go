package mailbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Host       string
	Port       int
	User       string
	Pass       string
	Folder     string
	SpamFolder string
	Domain     string
}

type Message struct {
	UID     uint32    `json:"uid"`
	Subject string    `json:"subject"`
	From    string    `json:"from"`
	Date    time.Time `json:"date"`
	Text    string    `json:"text"`
	Links   []string  `json:"links,omitempty"`
	Codes   []string  `json:"codes,omitempty"`
}

type Client struct {
	Cfg Config
}

func New(cfg Config) *Client {
	if strings.TrimSpace(cfg.Host) == "" {
		cfg.Host = "imap.gmail.com"
	}
	if cfg.Port == 0 {
		cfg.Port = 993
	}
	if strings.TrimSpace(cfg.Folder) == "" {
		cfg.Folder = "INBOX"
	}
	if strings.TrimSpace(cfg.SpamFolder) == "" {
		cfg.SpamFolder = "[Gmail]/Spam"
	}
	return &Client{Cfg: cfg}
}

func (c *Client) Ready() bool {
	return strings.TrimSpace(c.Cfg.Domain) != "" && strings.TrimSpace(c.Cfg.User) != "" && strings.TrimSpace(c.Cfg.Pass) != ""
}

func (c *Client) GenerateAlias(provider string) (string, error) {
	if strings.TrimSpace(c.Cfg.Domain) == "" {
		return "", errors.New("email domain not configured")
	}
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	slug := strings.ToLower(strings.TrimSpace(provider))
	var b strings.Builder
	for _, r := range slug {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	prefix := b.String()
	if prefix == "" {
		prefix = "prov"
	}
	if len(prefix) > 20 {
		prefix = prefix[:20]
	}
	return "hunter-" + prefix + "-" + hex.EncodeToString(buf) + "@" + strings.TrimSpace(c.Cfg.Domain), nil
}

type imapConn struct {
	conn net.Conn
	br   *bufio.Reader
	bw   *bufio.Writer
	tag  int
}

func dial(cfg Config) (*imapConn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: cfg.Host})
	if err != nil {
		return nil, err
	}
	ic := &imapConn{conn: conn, br: bufio.NewReaderSize(conn, 64<<10), bw: bufio.NewWriter(conn)}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	line, err := ic.br.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, err
	}
	if !strings.HasPrefix(line, "* OK") && !strings.HasPrefix(line, "* PREAUTH") {
		conn.Close()
		return nil, fmt.Errorf("imap greeting: %s", strings.TrimSpace(line))
	}
	return ic, nil
}

func (ic *imapConn) close() {
	if ic != nil && ic.conn != nil {
		_ = ic.conn.Close()
	}
}

func imapQuote(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	return "\"" + s + "\""
}

func (ic *imapConn) nextTag() string {
	ic.tag++
	return fmt.Sprintf("A%03d", ic.tag)
}

func (ic *imapConn) writeLine(line string) error {
	_ = ic.conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := ic.bw.WriteString(line + "\r\n"); err != nil {
		return err
	}
	return ic.bw.Flush()
}

func (ic *imapConn) command(cmd string) (string, []string, error) {
	tag := ic.nextTag()
	if err := ic.writeLine(tag + " " + cmd); err != nil {
		return "", nil, err
	}
	var untagged []string
	for {
		_ = ic.conn.SetDeadline(time.Now().Add(20 * time.Second))
		line, err := ic.br.ReadString('\n')
		if err != nil {
			return "", untagged, err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, tag+" ") {
			rest := strings.TrimPrefix(line, tag+" ")
			parts := strings.SplitN(rest, " ", 2)
			if len(parts) == 0 || !strings.EqualFold(parts[0], "OK") {
				return line, untagged, fmt.Errorf("imap %s: %s", cmd, line)
			}
			return line, untagged, nil
		}
		untagged = append(untagged, line)
	}
}

func (ic *imapConn) login(user, pass string) error {
	_, _, err := ic.command("LOGIN " + imapQuote(user) + " " + imapQuote(pass))
	return err
}

func (ic *imapConn) selectFolder(folder string) error {
	_, _, err := ic.command("SELECT " + imapQuote(folder))
	return err
}

func parseSearchUIDs(untagged []string) []uint32 {
	var out []uint32
	for _, line := range untagged {
		if !strings.HasPrefix(strings.ToUpper(line), "* SEARCH") {
			continue
		}
		fields := strings.Fields(line)
		for _, f := range fields[2:] {
			if n, err := strconv.ParseUint(f, 10, 32); err == nil {
				out = append(out, uint32(n))
			}
		}
	}
	return out
}

func (ic *imapConn) fetchRaw(uid uint32) ([]byte, error) {
	tag := ic.nextTag()
	cmd := fmt.Sprintf("UID FETCH %d (BODY.PEEK[])", uid)
	if err := ic.writeLine(tag + " " + cmd); err != nil {
		return nil, err
	}
	var raw []byte
	for {
		_ = ic.conn.SetDeadline(time.Now().Add(25 * time.Second))
		line, err := ic.br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, tag+" ") {
			rest := strings.TrimPrefix(trimmed, tag+" ")
			if !strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return nil, fmt.Errorf("imap fetch: %s", trimmed)
			}
			break
		}
		if idx := strings.LastIndex(trimmed, "{"); idx >= 0 && strings.HasSuffix(trimmed, "}") {
			sizeStr := trimmed[idx+1 : len(trimmed)-1]
			n, perr := strconv.Atoi(sizeStr)
			if perr == nil && n >= 0 {
				buf := make([]byte, n)
				if _, err := io.ReadFull(ic.br, buf); err != nil {
					return nil, err
				}
				raw = append(raw, buf...)
			}
		}
	}
	return raw, nil
}

func (ic *imapConn) markSeen(uid uint32) {
	_, _, _ = ic.command(fmt.Sprintf("UID STORE %d +FLAGS (\\Seen)", uid))
}

func (ic *imapConn) searchAndFetch(folder, to string) ([]Message, error) {
	if err := ic.selectFolder(folder); err != nil {
		return nil, err
	}
	_, untagged, err := ic.command("UID SEARCH UNSEEN TO " + imapQuote(to))
	if err != nil {
		return nil, err
	}
	uids := parseSearchUIDs(untagged)
	if len(uids) == 0 {
		return nil, nil
	}
	if len(uids) > 3 {
		uids = uids[len(uids)-3:]
	}
	var out []Message
	for _, uid := range uids {
		raw, err := ic.fetchRaw(uid)
		if err != nil || len(raw) == 0 {
			continue
		}
		msg := ParseMessage(uid, raw)
		ic.markSeen(uid)
		out = append(out, msg)
	}
	return out, nil
}

// WaitFor polls INBOX (and Spam) until a message addressed to the alias arrives.
func (c *Client) WaitFor(ctx context.Context, to string, timeout time.Duration) ([]Message, error) {
	if !c.Ready() {
		return nil, errors.New("mailbox not configured (HUNTER_EMAIL_DOMAIN/HUNTER_IMAP_USER/HUNTER_IMAP_PASS)")
	}
	if !strings.Contains(to, "@") {
		to = to + "@" + c.Cfg.Domain
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	deadline := time.Now().Add(timeout)
	var ic *imapConn
	defer func() {
		if ic != nil {
			ic.close()
		}
	}()
	for {
		if ic == nil {
			conn, err := dial(c.Cfg)
			if err == nil {
				if err = conn.login(c.Cfg.User, c.Cfg.Pass); err != nil {
					conn.close()
				} else {
					ic = conn
				}
			}
		}
		if ic != nil {
			msgs, err := ic.searchAndFetch(c.Cfg.Folder, to)
			if err == nil && len(msgs) > 0 {
				return msgs, nil
			}
			if err != nil {
				ic.close()
				ic = nil
			}
			if ic != nil && strings.TrimSpace(c.Cfg.SpamFolder) != "" && c.Cfg.SpamFolder != c.Cfg.Folder {
				if msgs, serr := ic.searchAndFetch(c.Cfg.SpamFolder, to); serr == nil && len(msgs) > 0 {
					return msgs, nil
				}
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("email timeout waiting for %s", to)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

var (
	linkRe  = regexp.MustCompile(`https?://[^\s"'<>]+`)
	tagRe   = regexp.MustCompile(`(?s)<script[^>]*>.*?</script>|<style[^>]*>.*?</style>|<[^>]+>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

func ParseMessage(uid uint32, raw []byte) Message {
	m := Message{UID: uid}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		m.Text = string(raw)
		return m
	}
	m.Subject = decodeHeader(msg.Header.Get("Subject"))
	m.From = decodeHeader(msg.Header.Get("From"))
	if d, err := msg.Header.Date(); err == nil {
		m.Date = d
	}
	body := collectPart(textproto.MIMEHeader(msg.Header), msg.Body)
	body = html.UnescapeString(body)
	m.Text = strings.TrimSpace(spaceRe.ReplaceAllString(body, " "))
	if len(m.Text) > 12000 {
		m.Text = m.Text[:12000]
	}
	seenLinks := map[string]bool{}
	for _, l := range linkRe.FindAllString(body, -1) {
		l = strings.TrimRight(l, ".,);]}")
		if !seenLinks[l] {
			seenLinks[l] = true
			m.Links = append(m.Links, l)
		}
	}
	m.Codes = extractCodes(body)
	return m
}

var (
	codeHintRe = regexp.MustCompile(`(?i)(?:verification code|verify code|code is|login code|security code|验证码|驗證碼|校驗碼|校验码|动态码|動態碼|动态密码)[^\n]{0,48}?([A-Za-z0-9]{4,12})`)
	codeRe     = regexp.MustCompile(`\b(?:[A-Z0-9]{4,12}|\d{4,8})\b`)
)

func extractCodes(body string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(code string) {
		code = strings.TrimSpace(code)
		if len(code) < 4 || seen[code] || len(out) >= 20 {
			return
		}
		seen[code] = true
		out = append(out, code)
	}
	for _, m := range codeHintRe.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 && strings.ContainsAny(m[1], "0123456789") {
			add(m[1])
		}
	}
	for _, code := range codeRe.FindAllString(body, -1) {
		if strings.ContainsAny(code, "0123456789") {
			add(code)
		}
	}
	return out
}

func decodeHeader(s string) string {
	if s == "" {
		return ""
	}
	if dec, err := new(mime.WordDecoder).DecodeHeader(s); err == nil {
		return dec
	}
	return s
}

func collectPart(h textproto.MIMEHeader, r io.Reader) string {
	mediaType, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || mediaType == "" {
		mediaType = "text/plain"
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		mr := multipart.NewReader(r, params["boundary"])
		var b strings.Builder
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			b.WriteString(collectPart(part.Header, part))
			b.WriteByte('\n')
		}
		return b.String()
	}
	if !strings.HasPrefix(mediaType, "text/") && mediaType != "message/rfc822" {
		return ""
	}
	var reader io.Reader = r
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		reader = base64.NewDecoder(base64.StdEncoding, reader)
	case "quoted-printable":
		reader = quotedprintable.NewReader(reader)
	}
	b, _ := io.ReadAll(io.LimitReader(reader, 2<<20))
	s := string(b)
	if strings.Contains(mediaType, "html") {
		s = tagRe.ReplaceAllString(s, " ")
	}
	return s
}
