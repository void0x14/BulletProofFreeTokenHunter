package collector

import (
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

const nodeLocBase = "https://www.nodeloc.com"

type nodelocList struct {
	Topics []struct {
		ID           int64           `json:"id"`
		Title        string          `json:"title"`
		Excerpt      string          `json:"excerpt"`
		NodeSlug     string          `json:"node_slug"`
		NodeName     string          `json:"node_name"`
		Author       string          `json:"author"`
		Tags         json.RawMessage `json:"tags"`
		CreatedAt    string          `json:"created_at"`
		LastPostedAt string          `json:"last_posted_at"`
	} `json:"topics"`
}

type nodelocTopicDetail struct {
	Topic struct {
		ID    int64  `json:"id"`
		Title string `json:"title"`
		Slug  string `json:"slug"`
	} `json:"topic"`
	Posts []struct {
		ID         int64  `json:"id"`
		PostNumber int    `json:"post_number"`
		Author     string `json:"author"`
		HTML       string `json:"html"`
	} `json:"posts"`
}

func parseNodeLocTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, l := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(l, s); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

// CollectNodeLoc uses the public JSON API (fast, no auth) for each node,
// falling back to latest.rss only if every JSON endpoint fails.
func CollectNodeLoc(ctx context.Context, client *httpclient.Client, sink Sink, nodes []string, maxDetails int) (int, error) {
	if maxDetails <= 0 {
		maxDetails = 8
	}
	createdTotal := 0
	var errs []string
	for _, node := range nodes {
		node = strings.TrimSpace(node)
		if node == "" {
			continue
		}
		apiURL := nodeLocBase + "/api/v1/topics?node=" + url.QueryEscape(node) + "&limit=50"
		resp, err := client.Get(ctx, apiURL, map[string]string{"Accept": "application/json"})
		if err != nil {
			errs = append(errs, node+": "+err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("%s: http %d", node, resp.Status))
			continue
		}
		var list nodelocList
		if err := json.Unmarshal(resp.Body, &list); err != nil {
			errs = append(errs, node+": "+err.Error())
			continue
		}
		details := 0
		for _, t := range list.Topics {
			if t.ID == 0 || strings.TrimSpace(t.Title) == "" {
				continue
			}
			ext := strconv.FormatInt(t.ID, 10)
			summary := textutil.StripHTML(t.Excerpt)
			content := summary
			slug := ""
			if !sink.Known(ctx, "nodeloc", ext) && details < maxDetails {
				details++
				if detail, derr := fetchNodeLocDetail(ctx, client, t.ID); derr == nil && detail != nil {
					first := ""
					for _, post := range detail.Posts {
						if post.PostNumber == 1 || first == "" {
							first = post.HTML
							if post.PostNumber == 1 {
								break
							}
						}
					}
					if first != "" {
						content = textutil.StripHTML(first)
					}
					if strings.TrimSpace(detail.Topic.Title) != "" {
						t.Title = detail.Topic.Title
					}
					slug = strings.TrimSpace(detail.Topic.Slug)
				}
			}
			if content == "" {
				content = summary
			}
			link := nodeLocBase + "/t/" + ext
			if slug != "" {
				link = nodeLocBase + "/t/" + slug + "/" + ext
			}
			tags := []string{"nodeloc", "node:" + node}
			if t.NodeName != "" {
				tags = append(tags, t.NodeName)
			}
			it := &model.Item{
				Source:      "nodeloc",
				ExternalID:  ext,
				URL:         link,
				Title:       textutil.TruncateRunes(textutil.StripHTML(t.Title), 400),
				Summary:     textutil.TruncateRunes(summary, 600),
				Content:     textutil.TruncateRunes(content, 20000),
				Author:      t.Author,
				PublishedAt: parseNodeLocTime(t.CreatedAt),
				Tags:        tags,
			}
			isNew, serr := sink.Submit(ctx, it)
			if serr != nil {
				errs = append(errs, ext+": "+serr.Error())
				continue
			}
			if isNew {
				createdTotal++
			}
		}
	}
	if createdTotal == 0 && len(errs) > 0 {
		return 0, errors.New(strings.Join(errs, "; "))
	}
	return createdTotal, nil
}

func fetchNodeLocDetail(ctx context.Context, client *httpclient.Client, id int64) (*nodelocTopicDetail, error) {
	u := nodeLocBase + "/api/v1/topics/" + strconv.FormatInt(id, 10)
	resp, err := client.Get(ctx, u, map[string]string{"Accept": "application/json"})
	if err != nil {
		return nil, err
	}
	if resp.Status != 200 {
		return nil, fmt.Errorf("detail http %d", resp.Status)
	}
	var d nodelocTopicDetail
	if err := json.Unmarshal(resp.Body, &d); err != nil {
		return nil, err
	}
	return &d, nil
}
