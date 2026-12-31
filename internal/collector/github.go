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

func githubGet(ctx context.Context, client *httpclient.Client, rawurl, token string) ([]byte, int, error) {
	headers := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if strings.TrimSpace(token) != "" {
		headers["Authorization"] = "Bearer " + token
	}
	resp, err := client.Get(ctx, rawurl, headers)
	if err != nil {
		return nil, 0, err
	}
	return resp.Body, resp.Status, nil
}

func parseGHTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		u := t.UTC()
		return &u
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		u := t.UTC()
		return &u
	}
	return nil
}

type ghSearchResult struct {
	Items []struct {
		ID              int64    `json:"id"`
		FullName        string   `json:"full_name"`
		HTMLURL         string   `json:"html_url"`
		Description     string   `json:"description"`
		PushedAt        string   `json:"pushed_at"`
		CreatedAt       string   `json:"created_at"`
		Language        string   `json:"language"`
		StargazersCount int      `json:"stargazers_count"`
		Topics          []string `json:"topics"`
		Owner           struct {
			Login string `json:"login"`
		} `json:"owner"`
	} `json:"items"`
}

type ghEvent struct {
	Type      string `json:"type"`
	CreatedAt string `json:"created_at"`
	Actor     struct {
		Login string `json:"login"`
	} `json:"actor"`
	Repo struct {
		Name string `json:"name"`
	} `json:"repo"`
	Payload json.RawMessage `json:"payload"`
}

// CollectGitHub searches fresh repos for free-token keywords and watches
// releases/PRs/commits in known relay/catalog repos.
func CollectGitHub(ctx context.Context, client *httpclient.Client, sink Sink, token string, queries, watchRepos []string) (int, error) {
	created := 0
	var errs []string
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		v := url.Values{}
		v.Set("q", q)
		v.Set("sort", "updated")
		v.Set("order", "desc")
		v.Set("per_page", "20")
		apiURL := "https://api.github.com/search/repositories?" + v.Encode()
		body, status, err := githubGet(ctx, client, apiURL, token)
		if err != nil {
			errs = append(errs, q+": "+err.Error())
			continue
		}
		if status != 200 {
			errs = append(errs, fmt.Sprintf("search %s: http %d", q, status))
			continue
		}
		var res ghSearchResult
		if err := json.Unmarshal(body, &res); err != nil {
			errs = append(errs, q+": "+err.Error())
			continue
		}
		for _, r := range res.Items {
			if r.FullName == "" {
				continue
			}
			pub := parseGHTime(r.PushedAt)
			if pub == nil {
				pub = parseGHTime(r.CreatedAt)
			}
			desc := strings.TrimSpace(r.Description)
			summary := fmt.Sprintf("%s — ★%d", desc, r.StargazersCount)
			if r.Language != "" {
				summary += " · " + r.Language
			}
			content := fmt.Sprintf("repo=%s\nstars=%d\nlanguage=%s\ntopics=%s\n\n%s",
				r.FullName, r.StargazersCount, r.Language, strings.Join(r.Topics, ", "), desc)
			tags := []string{"github", "repo"}
			for _, t := range r.Topics {
				if t = strings.TrimSpace(t); t != "" {
					tags = append(tags, t)
				}
			}
			it := &model.Item{
				Source:      "github",
				ExternalID:  "repo:" + r.FullName,
				URL:         r.HTMLURL,
				Title:       fmt.Sprintf("[GitHub repo] %s", r.FullName),
				Summary:     textutil.TruncateRunes(summary, 600),
				Content:     textutil.TruncateRunes(content, 4000),
				Author:      r.Owner.Login,
				PublishedAt: pub,
				Kind:        "opensource",
				Tags:        tags,
			}
			isNew, serr := sink.Submit(ctx, it)
			if serr != nil {
				errs = append(errs, r.FullName+": "+serr.Error())
				continue
			}
			if isNew {
				created++
			}
		}
	}

	for _, repo := range watchRepos {
		repo = strings.TrimSpace(strings.Trim(repo, "/"))
		if repo == "" || !strings.Contains(repo, "/") {
			continue
		}
		apiURL := "https://api.github.com/repos/" + repo + "/events?per_page=15"
		body, status, err := githubGet(ctx, client, apiURL, token)
		if err != nil {
			errs = append(errs, repo+": "+err.Error())
			continue
		}
		if status != 200 {
			errs = append(errs, fmt.Sprintf("events %s: http %d", repo, status))
			continue
		}
		var events []ghEvent
		if err := json.Unmarshal(body, &events); err != nil {
			errs = append(errs, repo+": "+err.Error())
			continue
		}
		commitCount := 0
		for _, ev := range events {
			pub := parseGHTime(ev.CreatedAt)
			switch ev.Type {
			case "PushEvent":
				var payload struct {
					Commits []struct {
						SHA     string `json:"sha"`
						Message string `json:"message"`
					} `json:"commits"`
				}
				if err := json.Unmarshal(ev.Payload, &payload); err != nil {
					continue
				}
				for _, c := range payload.Commits {
					if commitCount >= 10 || c.SHA == "" {
						break
					}
					commitCount++
					first := textutil.FirstLine(c.Message)
					it := &model.Item{
						Source:      "github",
						ExternalID:  "commit:" + repo + ":" + c.SHA,
						URL:         "https://github.com/" + repo + "/commit/" + c.SHA,
						Title:       fmt.Sprintf("[commit] %s: %s", repo, textutil.TruncateRunes(first, 180)),
						Summary:     textutil.TruncateRunes(c.Message, 500),
						Content:     c.Message,
						Author:      ev.Actor.Login,
						PublishedAt: pub,
						Kind:        "opensource",
						Tags:        []string{"github", "commit", "watch-repo", repo},
					}
					isNew, serr := sink.Submit(ctx, it)
					if serr != nil {
						errs = append(errs, repo+" commit: "+serr.Error())
						continue
					}
					if isNew {
						created++
					}
				}
			case "PullRequestEvent":
				var payload struct {
					Action      string `json:"action"`
					PullRequest struct {
						Number  int    `json:"number"`
						Title   string `json:"title"`
						HTMLURL string `json:"html_url"`
						Body    string `json:"body"`
						User    struct {
							Login string `json:"login"`
						} `json:"user"`
					} `json:"pull_request"`
				}
				if err := json.Unmarshal(ev.Payload, &payload); err != nil {
					continue
				}
				if payload.Action != "opened" && payload.Action != "reopened" {
					continue
				}
				pr := payload.PullRequest
				if pr.Number == 0 || pr.Title == "" {
					continue
				}
				it := &model.Item{
					Source:      "github",
					ExternalID:  fmt.Sprintf("pr:%s:%d", repo, pr.Number),
					URL:         pr.HTMLURL,
					Title:       fmt.Sprintf("[PR] %s#%d: %s", repo, pr.Number, textutil.TruncateRunes(pr.Title, 180)),
					Summary:     textutil.TruncateRunes(pr.Body, 500),
					Content:     pr.Body,
					Author:      pr.User.Login,
					PublishedAt: pub,
					Kind:        "opensource",
					Tags:        []string{"github", "pr", "watch-repo", repo},
				}
				isNew, serr := sink.Submit(ctx, it)
				if serr != nil {
					errs = append(errs, repo+" pr: "+serr.Error())
					continue
				}
				if isNew {
					created++
				}
			case "ReleaseEvent":
				var payload struct {
					Action  string `json:"action"`
					Release struct {
						TagName     string `json:"tag_name"`
						Name        string `json:"name"`
						HTMLURL     string `json:"html_url"`
						Body        string `json:"body"`
						PublishedAt string `json:"published_at"`
					} `json:"release"`
				}
				if err := json.Unmarshal(ev.Payload, &payload); err != nil {
					continue
				}
				if payload.Action != "published" {
					continue
				}
				rel := payload.Release
				if rel.TagName == "" {
					continue
				}
				rpub := parseGHTime(rel.PublishedAt)
				if rpub == nil {
					rpub = pub
				}
				it := &model.Item{
					Source:      "github",
					ExternalID:  "release:" + repo + ":" + rel.TagName,
					URL:         rel.HTMLURL,
					Title:       fmt.Sprintf("[release] %s %s", repo, textutil.FirstNonEmpty(rel.Name, rel.TagName)),
					Summary:     textutil.TruncateRunes(rel.Body, 500),
					Content:     rel.Body,
					Author:      ev.Actor.Login,
					PublishedAt: rpub,
					Kind:        "opensource",
					Tags:        []string{"github", "release", "watch-repo", repo},
				}
				isNew, serr := sink.Submit(ctx, it)
				if serr != nil {
					errs = append(errs, repo+" release: "+serr.Error())
					continue
				}
				if isNew {
					created++
				}
			}
		}
	}
	if created == 0 && len(errs) > 0 {
		return 0, errors.New(strings.Join(errs, "; "))
	}
	return created, nil
}
