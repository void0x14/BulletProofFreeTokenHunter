package push

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/store"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

// FormatItem renders a signal as a compact Telegram HTML message.
func FormatItem(it *model.Item) string {
	var b strings.Builder
	label := strings.ToUpper(it.Verdict)
	if label == "" {
		label = "SIGNAL"
	}
	fmt.Fprintf(&b, "<b>[%s] score %d</b>\n", html.EscapeString(label), it.Score)
	fmt.Fprintf(&b, "<b>%s</b>\n", html.EscapeString(textutil.TruncateRunes(it.Title, 240)))
	fmt.Fprintf(&b, "source: %s", html.EscapeString(it.Source))
	if it.Provider != "" {
		fmt.Fprintf(&b, " · provider: %s", html.EscapeString(it.Provider))
	}
	if it.Category != "" {
		fmt.Fprintf(&b, " · cat: %s", html.EscapeString(it.Category))
	}
	b.WriteByte('\n')
	if it.QuotaDaily > 0 || it.QuotaTotal > 0 {
		fmt.Fprintf(&b, "quota: daily=%d total=%d", it.QuotaDaily, it.QuotaTotal)
		if it.QuotaText != "" {
			fmt.Fprintf(&b, " (%s)", html.EscapeString(textutil.TruncateRunes(it.QuotaText, 160)))
		}
		b.WriteByte('\n')
	}
	if it.Obtain != "" {
		fmt.Fprintf(&b, "obtain: %s", html.EscapeString(it.Obtain))
	}
	if len(it.Friction) > 0 {
		fmt.Fprintf(&b, " · friction: %s", html.EscapeString(strings.Join(it.Friction, ", ")))
	}
	b.WriteByte('\n')
	if len(it.Codes) > 0 {
		fmt.Fprintf(&b, "codes: <code>%s</code>\n", html.EscapeString(strings.Join(it.Codes, ", ")))
	}
	if len(it.Keys) > 0 {
		fmt.Fprintf(&b, "keys: <code>%s</code>\n", html.EscapeString(strings.Join(it.Keys, ", ")))
	}
	if it.BaseURL != "" {
		fmt.Fprintf(&b, "base: <code>%s</code>\n", html.EscapeString(it.BaseURL))
	}
	if it.URL != "" {
		fmt.Fprintf(&b, "<a href=\"%s\">open source</a>", html.EscapeString(it.URL))
	}
	return strings.TrimSpace(b.String())
}

type Service struct {
	Store   *store.Store
	HTTP    *httpclient.Client
	Token   string
	ChatIDs []string
	Enabled bool
	Log     *log.Logger
}

func (s *Service) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = s.Flush(ctx)
		}
	}
}

// Flush sends queued outbox messages. No locks: each message is its own file.
func (s *Service) Flush(ctx context.Context) error {
	if !s.Enabled {
		return nil
	}
	msgs := s.Store.ListOutbox()
	if len(msgs) == 0 {
		return nil
	}
	for _, msg := range msgs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if msg.Attempts > 0 {
			backoff := time.Duration(msg.Attempts) * 30 * time.Second
			if backoff > 10*time.Minute {
				backoff = 10 * time.Minute
			}
			if time.Since(msg.CreatedAt) < backoff {
				continue
			}
		}
		if err := s.send(ctx, msg.Text); err != nil {
			msg.Attempts++
			msg.LastError = textutil.TruncateRunes(err.Error(), 300)
			msg.CreatedAt = time.Now().UTC()
			_ = s.Store.UpdatePush(msg)
			s.logf("push %s failed (attempt %d): %v", msg.Key, msg.Attempts, err)
			continue
		}
		if it, ok := s.Store.GetItemByID(msg.ItemID); ok {
			now := time.Now().UTC()
			it.PushedAt = &now
			_ = s.Store.SaveItem(it)
		}
		_ = s.Store.DeletePush(msg.Key)
		s.logf("pushed %s", msg.ItemID)
	}
	return nil
}

func (s *Service) send(ctx context.Context, text string) error {
	var lastErr error
	for _, chatID := range s.ChatIDs {
		payload := map[string]any{
			"chat_id":                  chatID,
			"text":                     text,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		}
		body, _ := json.Marshal(payload)
		url := "https://api.telegram.org/bot" + s.Token + "/sendMessage"
		resp, err := s.HTTP.PostJSON(ctx, url, nil, body)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Status < 200 || resp.Status >= 300 {
			lastErr = fmt.Errorf("telegram http %d: %s", resp.Status, textutil.TruncateRunes(strings.TrimSpace(string(resp.Body)), 200))
			continue
		}
	}
	return lastErr
}

func (s *Service) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log.Printf(format, args...)
	}
}
