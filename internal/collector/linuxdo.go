package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

type LinuxDoOptions struct {
	FeedURL     string
	FallbackURL string
	Cookie      string
	APIKey      string
	APIUsername string
}

func linuxDoHeaders(opt LinuxDoOptions, rss bool) map[string]string {
	if rss {
		h := map[string]string{"Accept": "application/rss+xml, application/xml;q=0.9, */*;q=0.8"}
		if strings.TrimSpace(opt.Cookie) != "" {
			h["Cookie"] = strings.TrimSpace(opt.Cookie)
		}
		return h
	}
	h := map[string]string{"Accept": "application/json"}
	if strings.TrimSpace(opt.APIKey) != "" {
		h["Api-Key"] = strings.TrimSpace(opt.APIKey)
	}
	if strings.TrimSpace(opt.APIUsername) != "" {
		h["Api-Username"] = strings.TrimSpace(opt.APIUsername)
	}
	return h
}

func linuxDoJSONURL(feedURL string) string {
	u := strings.TrimSpace(feedURL)
	if strings.HasSuffix(u, ".rss") {
		return strings.TrimSuffix(u, ".rss") + ".json"
	}
	if strings.Contains(u, "?") {
		return u + "&format=json"
	}
	return u + ".json"
}

func fetchLinuxDoRSS(ctx context.Context, client *httpclient.Client, opt LinuxDoOptions, feedURL string) ([]*model.Item, error) {
	headers := linuxDoHeaders(opt, true)
	resp, err := client.Get(ctx, feedURL, headers)
	if err != nil {
		return nil, err
	}
	if resp.Status == 403 || resp.Status == 503 {
		return nil, fmt.Errorf("linuxdo %s: http %d (Cloudflare challenge; set LINUXDO_COOKIE from a browser session or expose VoidChrome CDP via HUNTER_CDP_URL)", feedURL, resp.Status)
	}
	if resp.Status != 200 {
		return nil, fmt.Errorf("linuxdo %s: http %d", feedURL, resp.Status)
	}
	feed, err := parseRSS(resp.Body)
	if err != nil {
		return nil, err
	}
	items := feed.Channel.Items
	if len(items) > 60 {
		items = items[:60]
	}
	out := make([]*model.Item, 0, len(items))
	for _, ri := range items {
		if it := makeRSSItem("linuxdo", strings.TrimSpace(feed.Channel.Title), ri); it != nil {
			out = append(out, it)
		}
	}
	return out, nil
}

func collectLinuxDoAPI(ctx context.Context, client *httpclient.Client, opt LinuxDoOptions, feedURL string) ([]*model.Item, error) {
	apiURL := linuxDoJSONURL(feedURL)
	headers := linuxDoHeaders(opt, false)
	resp, err := client.Get(ctx, apiURL, headers)
	if err != nil {
		return nil, err
	}
	if resp.Status != 200 {
		return nil, fmt.Errorf("linuxdo api %s: http %d", apiURL, resp.Status)
	}
	var parsed struct {
		TopicList struct {
			Topics []struct {
				ID           int64    `json:"id"`
				Title        string   `json:"title"`
				FancyTitle   string   `json:"fancy_title"`
				Slug         string   `json:"slug"`
				Excerpt      string   `json:"excerpt"`
				CreatedAt    string   `json:"created_at"`
				LastPostedAt string   `json:"last_posted_at"`
				PostsCount   int      `json:"posts_count"`
				Tags         []string `json:"tags"`
			} `json:"topics"`
		} `json:"topic_list"`
	}
	if err := json.Unmarshal(resp.Body, &parsed); err != nil {
		return nil, err
	}
	topics := parsed.TopicList.Topics
	if len(topics) > 60 {
		topics = topics[:60]
	}
	out := make([]*model.Item, 0, len(topics))
	for _, t := range topics {
		if t.ID == 0 {
			continue
		}
		title := textutil.StripHTML(t.Title)
		if title == "" {
			title = html.UnescapeString(t.FancyTitle)
		}
		if title == "" {
			continue
		}
		link := "https://linux.do/t/" + strconv.FormatInt(t.ID, 10)
		if t.Slug != "" {
			link = "https://linux.do/t/" + t.Slug + "/" + strconv.FormatInt(t.ID, 10)
		}
		excerpt := textutil.StripHTML(t.Excerpt)
		var pub *time.Time
		for _, s := range []string{t.CreatedAt, t.LastPostedAt} {
			if tm, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s)); err == nil {
				u := tm.UTC()
				pub = &u
				break
			}
		}
		tags := []string{"linuxdo"}
		for _, tg := range t.Tags {
			if tg = strings.TrimSpace(tg); tg != "" {
				tags = append(tags, "tag:"+tg)
			}
		}
		out = append(out, &model.Item{
			Source:      "linuxdo",
			ExternalID:  strconv.FormatInt(t.ID, 10),
			URL:         link,
			Title:       textutil.TruncateRunes(title, 400),
			Summary:     textutil.TruncateRunes(excerpt, 600),
			Content:     textutil.TruncateRunes(excerpt, 20000),
			PublishedAt: pub,
			Tags:        tags,
		})
	}
	return out, nil
}

// CollectLinuxDo fetches one Discourse feed. curl-first avoids Cloudflare's
// client fingerprint block when the IP is not challenged; API key/username or
// a browser Cookie header can be supplied for challenged datacenter IPs.
func CollectLinuxDo(ctx context.Context, client *httpclient.Client, sink Sink, opt LinuxDoOptions) (int, error) {
	fetch := func(feed string) ([]*model.Item, error) {
		if strings.TrimSpace(opt.APIKey) != "" && strings.TrimSpace(opt.APIUsername) != "" {
			items, err := collectLinuxDoAPI(ctx, client, opt, feed)
			if err == nil {
				return items, nil
			}
			// fall through to RSS
		}
		return fetchLinuxDoRSS(ctx, client, opt, feed)
	}
	items, err := fetch(opt.FeedURL)
	if err != nil && opt.FallbackURL != "" && opt.FallbackURL != opt.FeedURL {
		if fb, ferr := fetch(opt.FallbackURL); ferr == nil {
			items, err = fb, nil
		}
	}
	if err != nil {
		return 0, err
	}
	created := 0
	var firstErr error
	for _, it := range items {
		isNew, serr := sink.Submit(ctx, it)
		if serr != nil {
			if firstErr == nil {
				firstErr = serr
			}
			continue
		}
		if isNew {
			created++
		}
	}
	return created, firstErr
}

// CollectRSS collects a generic custom RSS feed.
func CollectRSS(ctx context.Context, client *httpclient.Client, sink Sink, feedURL string) (int, error) {
	resp, err := client.Get(ctx, feedURL, map[string]string{"Accept": "application/rss+xml, application/xml, application/json;q=0.5, */*;q=0.8"})
	if err != nil {
		return 0, err
	}
	if resp.Status != 200 {
		return 0, fmt.Errorf("rss %s: http %d", feedURL, resp.Status)
	}
	feed, err := parseRSS(resp.Body)
	if err != nil {
		return 0, err
	}
	source := "rss"
	created := 0
	items := feed.Channel.Items
	if len(items) > 50 {
		items = items[:50]
	}
	var firstErr error
	for _, ri := range items {
		it := makeRSSItem(source, strings.TrimSpace(feed.Channel.Title), ri)
		if it == nil {
			continue
		}
		it.Tags = append(it.Tags, "custom-rss", feedURL)
		isNew, serr := sink.Submit(ctx, it)
		if serr != nil {
			if firstErr == nil {
				firstErr = serr
			}
			continue
		}
		if isNew {
			created++
		}
	}
	return created, firstErr
}
