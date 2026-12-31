package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

// DefaultRedditURL is PullPush's public Reddit archive API. Reddit's own
// public JSON endpoints answer datacenter IPs with HTTP 403, which no browser
// challenge can clear; PullPush serves the same submission data without auth.
const DefaultRedditURL = "https://api.pullpush.io/reddit/search/submission/?subreddit=%s&size=15"

type redditPost struct {
	ID         string  `json:"id"`
	Title      string  `json:"title"`
	Selftext   string  `json:"selftext"`
	URL        string  `json:"url"`
	Permalink  string  `json:"permalink"`
	Author     string  `json:"author"`
	Subreddit  string  `json:"subreddit"`
	LinkFlair  string  `json:"link_flair_text"`
	CreatedUTC float64 `json:"created_utc"`
}

// CollectReddit fetches new submissions for the configured subreddits through
// the configured URL template (PullPush by default). Both PullPush's
// {"data":[...]} shape and Reddit's {"data":{"children":[...]}} listing shape
// are accepted. Per-sub failures are isolated; the job fails only when every
// configured subreddit failed.
func CollectReddit(ctx context.Context, client *httpclient.Client, sink Sink, subs []string, urlFormat string) (int, error) {
	if strings.TrimSpace(urlFormat) == "" {
		urlFormat = DefaultRedditURL
	}
	created := 0
	okSubs := 0
	var errs []string
	for _, sub := range subs {
		sub = strings.TrimPrefix(strings.TrimSpace(sub), "r/")
		if sub == "" {
			continue
		}
		u := fmt.Sprintf(urlFormat, url.PathEscape(sub))
		if parsedURL, perr := url.Parse(u); perr == nil && strings.Contains(strings.ToLower(parsedURL.Host), "pullpush.io") {
			q := parsedURL.Query()
			if q.Get("after") == "" {
				q.Set("after", strconv.FormatInt(time.Now().AddDate(0, 0, -365).Unix(), 10))
				parsedURL.RawQuery = q.Encode()
				u = parsedURL.String()
			}
		}
		var posts []redditPost
		var lastErr string
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				lastErr = ctx.Err().Error()
				break
			}
			resp, err := client.Get(ctx, u, map[string]string{"Accept": "application/json"})
			if err != nil {
				lastErr = err.Error()
			} else if resp.Status != 200 {
				lastErr = fmt.Sprintf("http %d", resp.Status)
			} else if parsed, perr := parseRedditPosts(resp.Body); perr != nil {
				lastErr = perr.Error()
			} else {
				posts = parsed
				lastErr = ""
				break
			}
			if attempt == 0 {
				if err := waitRetry(ctx, 1500*time.Millisecond); err != nil {
					lastErr = err.Error()
					break
				}
			}
		}
		if lastErr != "" {
			errs = append(errs, sub+": "+lastErr)
			continue
		}
		okSubs++
		for _, d := range posts {
			if d.ID == "" || d.Title == "" {
				continue
			}
			link := d.URL
			if d.Permalink != "" {
				link = "https://www.reddit.com" + d.Permalink
			}
			if link == "" {
				link = "https://www.reddit.com/comments/" + d.ID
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
	if okSubs == 0 && len(errs) > 0 {
		return 0, errors.New(strings.Join(errs, "; "))
	}
	return created, nil
}

func parseRedditPosts(body []byte) ([]redditPost, error) {
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, err
	}
	data := bytes.TrimSpace(env.Data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil, errors.New("reddit response has no data")
	}
	if data[0] == '[' {
		var posts []redditPost
		if err := json.Unmarshal(data, &posts); err != nil {
			return nil, err
		}
		return posts, nil
	}
	if data[0] == '{' {
		var listing struct {
			Children []struct {
				Data redditPost `json:"data"`
			} `json:"children"`
		}
		if err := json.Unmarshal(data, &listing); err != nil {
			return nil, err
		}
		posts := make([]redditPost, 0, len(listing.Children))
		for _, ch := range listing.Children {
			posts = append(posts, ch.Data)
		}
		return posts, nil
	}
	return nil, errors.New("unexpected reddit response shape")
}

func waitRetry(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
