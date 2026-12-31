package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

// CollectReddit fetches new submissions for the configured subreddits. Reddit
// blocks datacenter IPs on its public JSON endpoint, so the URL template is
// configurable (proxy/mirror/OAuth gateway) and failures are isolated per sub.
func CollectReddit(ctx context.Context, client *httpclient.Client, sink Sink, subs []string, urlFormat string) (int, error) {
	if strings.TrimSpace(urlFormat) == "" {
		urlFormat = "https://www.reddit.com/r/%s/new.json?limit=15"
	}
	created := 0
	var errs []string
	for _, sub := range subs {
		sub = strings.TrimPrefix(strings.TrimSpace(sub), "r/")
		if sub == "" {
			continue
		}
		u := fmt.Sprintf(urlFormat, url.PathEscape(sub))
		resp, err := client.Get(ctx, u, map[string]string{"Accept": "application/json"})
		if err != nil {
			errs = append(errs, sub+": "+err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("%s: http %d", sub, resp.Status))
			continue
		}
		var parsed struct {
			Data struct {
				Children []struct {
					Data struct {
						ID         string  `json:"id"`
						Title      string  `json:"title"`
						Selftext   string  `json:"selftext"`
						URL        string  `json:"url"`
						Permalink  string  `json:"permalink"`
						Author     string  `json:"author"`
						Subreddit  string  `json:"subreddit"`
						LinkFlair  string  `json:"link_flair_text"`
						CreatedUTC float64 `json:"created_utc"`
					} `json:"data"`
				} `json:"children"`
			} `json:"data"`
		}
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			errs = append(errs, sub+": "+err.Error())
			continue
		}
		for _, ch := range parsed.Data.Children {
			d := ch.Data
			if d.ID == "" || d.Title == "" {
				continue
			}
			link := d.URL
			if d.Permalink != "" {
				link = "https://www.reddit.com" + d.Permalink
			}
			pub := time.Unix(int64(d.CreatedUTC), 0).UTC()
			body := d.Selftext
			if strings.TrimSpace(body) == "" {
				body = d.URL
			}
			content := body
			if d.URL != "" && !strings.Contains(content, d.URL) {
				content += "\n\n" + d.URL
			}
			tags := []string{"reddit", "sub:" + strings.ToLower(sub)}
			if d.LinkFlair != "" {
				tags = append(tags, "flair:"+d.LinkFlair)
			}
			it := &model.Item{
				Source:      "reddit",
				ExternalID:  "t3_" + d.ID,
				URL:         link,
				Title:       textutil.TruncateRunes(d.Title, 400),
				Summary:     textutil.TruncateRunes(body, 600),
				Content:     textutil.TruncateRunes(content, 12000),
				Author:      d.Author,
				PublishedAt: &pub,
				Tags:        tags,
			}
			isNew, serr := sink.Submit(ctx, it)
			if serr != nil {
				errs = append(errs, d.ID+": "+serr.Error())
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
