package collector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

func classTokens(n *html.Node) []string {
	for _, a := range n.Attr {
		if a.Key == "class" {
			return strings.Fields(a.Val)
		}
	}
	return nil
}

func hasClass(n *html.Node, cls string) bool {
	for _, t := range classTokens(n) {
		if t == cls {
			return true
		}
	}
	return false
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func findNodes(n *html.Node, pred func(*html.Node) bool, out *[]*html.Node) {
	if pred(n) {
		*out = append(*out, n)
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		findNodes(c, pred, out)
	}
}

func nodeText(n *html.Node, b *strings.Builder) {
	if n.Type == html.TextNode {
		b.WriteString(n.Data)
		return
	}
	if n.Type == html.ElementNode {
		switch n.DataAtom {
		case atom.Br:
			b.WriteString("\n")
			return
		case atom.P:
			b.WriteString("\n")
		case atom.Div:
			b.WriteString("\n")
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		nodeText(c, b)
	}
	if n.Type == html.ElementNode && (n.DataAtom == atom.P || n.DataAtom == atom.Div) {
		b.WriteString("\n")
	}
}

func collapseText(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	for _, l := range lines {
		l = strings.Join(strings.Fields(l), " ")
		if l != "" {
			out = append(out, l)
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func collectTelegramMessage(n *html.Node, channel string) *model.Item {
	post := attr(n, "data-post")
	if post == "" {
		return nil
	}
	parts := strings.Split(post, "/")
	idPart := parts[len(parts)-1]
	if idPart == "" {
		return nil
	}
	textNodes := []*html.Node{}
	findNodes(n, func(x *html.Node) bool { return x.Type == html.ElementNode && hasClass(x, "tgme_widget_message_text") }, &textNodes)
	var tb strings.Builder
	for _, tn := range textNodes {
		nodeText(tn, &tb)
		tb.WriteString("\n")
	}
	text := collapseText(tb.String())

	// Collect external links from text + previews.
	var links []string
	var anchors []*html.Node
	findNodes(n, func(x *html.Node) bool {
		return x.Type == html.ElementNode && x.DataAtom == atom.A && attr(x, "href") != ""
	}, &anchors)
	for _, a := range anchors {
		href := strings.TrimSpace(attr(a, "href"))
		low := strings.ToLower(href)
		if !strings.HasPrefix(low, "http") {
			continue
		}
		if strings.Contains(low, "t.me/") || strings.Contains(low, "telegram.me/") {
			continue
		}
		links = append(links, href)
	}
	links = textutil.Uniq(links)
	if len(links) > 0 {
		if text != "" {
			text += "\n\n"
		}
		text += "links:\n" + strings.Join(links, "\n")
	}
	if strings.TrimSpace(text) == "" {
		return nil
	}

	var dt string
	var times []*html.Node
	findNodes(n, func(x *html.Node) bool { return x.Type == html.ElementNode && x.DataAtom == atom.Time }, &times)
	if len(times) > 0 {
		dt = attr(times[len(times)-1], "datetime")
	}
	var pub *time.Time
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(dt)); err == nil {
		u := t.UTC()
		pub = &u
	}
	first := textutil.FirstLine(text)
	title := first
	if title == "" {
		title = "Telegram @" + channel + " #" + idPart
	}
	return &model.Item{
		Source:      "telegram",
		ExternalID:  post,
		URL:         "https://t.me/" + post,
		Title:       textutil.TruncateRunes(title, 240),
		Summary:     textutil.TruncateRunes(text, 600),
		Content:     textutil.TruncateRunes(text, 20000),
		Author:      "@" + channel,
		PublishedAt: pub,
		Tags:        []string{"telegram", "channel:" + channel},
	}
}

// CollectTelegram scrapes public t.me/s previews for alert channels.
func CollectTelegram(ctx context.Context, client *httpclient.Client, sink Sink, channels []string) (int, error) {
	created := 0
	var errs []string
	for _, ch := range channels {
		ch = strings.TrimPrefix(strings.TrimSpace(ch), "@")
		if ch == "" {
			continue
		}
		u := "https://t.me/s/" + ch
		resp, err := client.Get(ctx, u, map[string]string{"Accept": "text/html,application/xhtml+xml"})
		if err != nil {
			errs = append(errs, ch+": "+err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("%s: http %d", ch, resp.Status))
			continue
		}
		doc, err := html.Parse(strings.NewReader(string(resp.Body)))
		if err != nil {
			errs = append(errs, ch+": "+err.Error())
			continue
		}
		var msgs []*html.Node
		findNodes(doc, func(x *html.Node) bool {
			return x.Type == html.ElementNode && attr(x, "data-post") != "" && hasClass(x, "tgme_widget_message")
		}, &msgs)
		if len(msgs) > 30 {
			msgs = msgs[len(msgs)-30:]
		}
		for _, m := range msgs {
			it := collectTelegramMessage(m, ch)
			if it == nil {
				continue
			}
			isNew, serr := sink.Submit(ctx, it)
			if serr != nil {
				errs = append(errs, ch+": "+serr.Error())
				continue
			}
			if isNew {
				created++
			}
		}
	}
	if created == 0 && len(errs) > 0 {
		return 0, errors.New(strings.Join(errs, "; "))
	}
	return created, nil
}
