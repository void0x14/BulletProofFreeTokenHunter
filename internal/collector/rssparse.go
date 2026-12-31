package collector

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

type rssFeed struct {
	Channel struct {
		Title string    `xml:"title"`
		Items []rssItem `xml:"item"`
	} `xml:"channel"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
	Content     string `xml:"encoded"`
	Creator     string `xml:"creator"`
	Author      string `xml:"author"`
	Category    string `xml:"category"`
	PubDate     string `xml:"pubDate"`
	Updated     string `xml:"updated"`
	GUID        string `xml:"guid"`
}

func parseRSS(body []byte) (*rssFeed, error) {
	body = bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF})
	body = bytes.TrimSpace(body)
	var f rssFeed
	if err := xml.Unmarshal(body, &f); err != nil {
		return nil, err
	}
	if len(f.Channel.Items) == 0 && f.Channel.Title == "" {
		return &f, fmt.Errorf("rss: no channel/items")
	}
	return &f, nil
}

func parseFeedTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	layouts := []string{
		time.RFC1123Z, time.RFC1123, time.RFC822Z, time.RFC822,
		time.RFC3339Nano, time.RFC3339, "Mon, 2 Jan 2006 15:04:05 -0700",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

func makeRSSItem(source, feedTitle string, ri rssItem) *model.Item {
	link := strings.TrimSpace(ri.Link)
	title := textutil.StripHTML(ri.Title)
	if title == "" {
		title = textutil.TruncateRunes(textutil.StripHTML(ri.Description), 120)
	}
	if title == "" && link == "" {
		return nil
	}
	body := ri.Content
	if strings.TrimSpace(body) == "" {
		body = ri.Description
	}
	plain := textutil.StripHTML(body)
	creator := strings.TrimSpace(ri.Creator)
	if creator == "" {
		creator = strings.TrimSpace(ri.Author)
	}
	ext := strings.TrimSpace(ri.GUID)
	if ext == "" {
		ext = link
	}
	if ext == "" {
		ext = title
	}
	pub := parseFeedTime(ri.PubDate)
	if pub == nil {
		pub = parseFeedTime(ri.Updated)
	}
	tags := []string{source}
	if ft := strings.TrimSpace(feedTitle); ft != "" {
		tags = append(tags, "feed:"+ft)
	}
	if c := strings.TrimSpace(ri.Category); c != "" {
		tags = append(tags, "cat:"+c)
	}
	return &model.Item{
		Source:      source,
		ExternalID:  ext,
		URL:         link,
		Title:       textutil.TruncateRunes(title, 400),
		Summary:     textutil.TruncateRunes(plain, 600),
		Content:     textutil.TruncateRunes(plain, 20000),
		Author:      creator,
		PublishedAt: pub,
		Tags:        tags,
	}
}
