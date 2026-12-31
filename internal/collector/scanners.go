package collector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/enrich"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/httpclient"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

func normalizeIfGateway(raw string) (string, string) {
	return enrich.CandidateBaseURL(raw)
}

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// collectScannerHit turns one scanner hit into a signal item and registers any
// candidate gateway bases found in the hit.
func collectScannerHit(ctx context.Context, sink Sink, source, externalID, rawURL, title, content string, bases []string, pub *time.Time, tags ...string) (bool, error) {
	pubBase := ""
	if len(bases) > 0 {
		pubBase = bases[0]
	}
	for _, b := range bases {
		if err := sink.AddGateway(ctx, b, source, rawURL, source); err != nil {
			return false, err
		}
	}
	it := &model.Item{
		Source:      source,
		ExternalID:  externalID,
		URL:         rawURL,
		Title:       textutil.TruncateRunes(title, 300),
		Summary:     textutil.TruncateRunes(content, 600),
		Content:     textutil.TruncateRunes(content, 8000),
		BaseURL:     pubBase,
		Host:        hostFromURL(pubBase),
		Kind:        "info",
		Category:    "ai",
		PublishedAt: pub,
		Tags:        append([]string{"scanner", source}, tags...),
	}
	return sink.Submit(ctx, it)
}

// CollectURLScan searches urlscan.io for pages embedding gateway keywords.
// It works unauthenticated (rate-limited) and uses URLSCAN_API_KEY if set.
func CollectURLScan(ctx context.Context, client *httpclient.Client, sink Sink, queries []string, apiKey string, maxItems int) (int, error) {
	if maxItems <= 0 {
		maxItems = 20
	}
	created := 0
	var errs []string
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		apiURL := "https://urlscan.io/api/v1/search/?q=" + url.QueryEscape(q) + "&size=20"
		headers := map[string]string{"Accept": "application/json"}
		if apiKey != "" {
			headers["API-Key"] = apiKey
		}
		resp, err := client.Get(ctx, apiURL, headers)
		if err != nil {
			errs = append(errs, q+": "+err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("urlscan %s: http %d", q, resp.Status))
			continue
		}
		var parsed struct {
			Results []struct {
				ID   string `json:"_id"`
				Task struct {
					Time   string `json:"time"`
					URL    string `json:"url"`
					Domain string `json:"domain"`
				} `json:"task"`
				Page struct {
					URL    string `json:"url"`
					Domain string `json:"domain"`
					IP     string `json:"ip"`
					Title  string `json:"title"`
				} `json:"page"`
				Stats struct {
					DataLength int `json:"data_length"`
				} `json:"stats"`
			} `json:"results"`
		}
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			errs = append(errs, q+": "+err.Error())
			continue
		}
		count := 0
		for _, r := range parsed.Results {
			if count >= maxItems {
				break
			}
			link := r.Page.URL
			if link == "" {
				link = r.Task.URL
			}
			host := r.Page.Domain
			if host == "" {
				host = r.Task.Domain
			}
			if host == "" && link == "" {
				continue
			}
			id := r.ID
			if id == "" {
				id = link
			}
			var pub *time.Time
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(r.Task.Time)); err == nil {
				u := t.UTC()
				pub = &u
			}
			content := fmt.Sprintf("query=%s\nhost=%s\nip=%s\npage_title=%s\nurl=%s\nurlscan=https://urlscan.io/result/%s/",
				q, host, r.Page.IP, r.Page.Title, link, r.ID)
			// Register the host as gateway candidate when it looks API-ish or
			// was found by a gateway-specific query.
			base := ""
			if b, _ := gatewayCandidateForHost(link, host); b != "" {
				base = b
			}
			title := host
			if r.Page.Title != "" {
				title += " — " + r.Page.Title
			}
			isNew, serr := collectScannerHit(ctx, sink, "urlscan", "urlscan:"+id, link, title, content, nonEmptySlice(base), pub, "query:"+q)
			if serr != nil {
				errs = append(errs, id+": "+serr.Error())
				continue
			}
			count++
			if isNew {
				created++
			}
		}
	}
	if created == 0 && len(errs) > 0 {
		return 0, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return created, nil
}

func nonEmptySlice(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return []string{s}
}

func gatewayCandidateForHost(link, host string) (string, string) {
	// If the URL itself has an API path /v1, let NormalizeBaseURL validate it.
	if base, h := normalizeIfGateway(link); base != "" {
		return base, h
	}
	host = strings.TrimSpace(strings.Split(host, ":")[0])
	if host == "" {
		return "", ""
	}
	raw := "https://" + host + "/v1"
	// Let the pipeline validate via NormalizeBaseURL through AddGateway; but
	// avoid registering plain blogs/forums. We only add when host looks API-ish.
	lower := strings.ToLower(host)
	if strings.Contains(lower, "api") || strings.Contains(lower, "gateway") || strings.Contains(lower, "llm") ||
		strings.Contains(lower, "openai") || strings.Contains(lower, "claude") || strings.Contains(lower, "gpt") ||
		strings.Contains(lower, "chat") || strings.Contains(lower, "model") || strings.Contains(lower, "proxy") {
		return raw, host
	}
	return "", ""
}

// CollectShodan queries Shodan's host search (needs SHODAN_API_KEY).
func CollectShodan(ctx context.Context, client *httpclient.Client, sink Sink, apiKey string, queries []string, maxItems int) (int, error) {
	if strings.TrimSpace(apiKey) == "" {
		return 0, nil
	}
	if maxItems <= 0 {
		maxItems = 20
	}
	created := 0
	var errs []string
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		apiURL := "https://api.shodan.io/shodan/host/search?key=" + url.QueryEscape(apiKey) + "&query=" + url.QueryEscape(q)
		resp, err := client.Get(ctx, apiURL, map[string]string{"Accept": "application/json"})
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("shodan %q: http %d", q, resp.Status))
			continue
		}
		var parsed struct {
			Matches []struct {
				IPStr     string   `json:"ip_str"`
				Port      int      `json:"port"`
				Hostnames []string `json:"hostnames"`
				Title     string   `json:"title"`
				Product   string   `json:"product"`
				Data      string   `json:"data"`
				HTTP      struct {
					Title string `json:"title"`
					Host  string `json:"host"`
					HTML  string `json:"html"`
				} `json:"http"`
			} `json:"matches"`
		}
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		for i, m := range parsed.Matches {
			if i >= maxItems || m.IPStr == "" {
				continue
			}
			scheme := "http"
			portSuffix := ":" + strconv.Itoa(m.Port)
			if m.Port == 443 || m.Port == 8443 || strings.Contains(strings.ToLower(m.Data), "https") {
				scheme = "https"
			}
			if (scheme == "http" && m.Port == 80) || (scheme == "https" && m.Port == 443) {
				portSuffix = ""
			}
			host := m.IPStr
			if len(m.Hostnames) > 0 {
				host = m.Hostnames[0]
			}
			base := scheme + "://" + host + portSuffix + "/v1"
			text := m.Data
			if m.HTTP.HTML != "" {
				text += "\n" + m.HTTP.HTML
			}
			title := m.Title
			if title == "" {
				title = m.HTTP.Title
			}
			if title == "" {
				title = host
			}
			content := fmt.Sprintf("query=%s\nip=%s\nport=%d\nhost=%s\ntitle=%s\nproduct=%s\nbasis=%s\n\n%s",
				q, m.IPStr, m.Port, host, title, m.Product, base, textutil.TruncateRunes(text, 3000))
			id := fmt.Sprintf("shodan:%s:%d", m.IPStr, m.Port)
			isNew, serr := collectScannerHit(ctx, sink, "shodan", id, "https://"+m.IPStr+portSuffix, title, content, []string{base}, nil, "query:"+q)
			if serr != nil {
				errs = append(errs, serr.Error())
				continue
			}
			if isNew {
				created++
			}
		}
	}
	if created == 0 && len(errs) > 0 {
		return 0, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return created, nil
}

// CollectCensys queries the Censys host search API (needs CENSYS_API_ID/SECRET).
func CollectCensys(ctx context.Context, client *httpclient.Client, sink Sink, apiID, secret string, queries []string, maxItems int) (int, error) {
	if strings.TrimSpace(apiID) == "" || strings.TrimSpace(secret) == "" {
		return 0, nil
	}
	if maxItems <= 0 {
		maxItems = 20
	}
	created := 0
	var errs []string
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		reqBody, _ := json.Marshal(map[string]any{"q": q, "per_page": maxItems})
		auth := "Basic " + basicAuth(apiID, secret)
		resp, err := client.PostJSON(ctx, "https://search.censys.io/api/v2/hosts/search", map[string]string{"Authorization": auth}, reqBody)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("censys %q: http %d", q, resp.Status))
			continue
		}
		var parsed struct {
			Result struct {
				Hits []struct {
					IP       string `json:"ip"`
					Services []struct {
						Port        int    `json:"port"`
						Transport   string `json:"transport_protocol"`
						ServiceName string `json:"service_name"`
						HTTP        struct {
							Response struct {
								HTML   string `json:"html"`
								Title  string `json:"title"`
								Status int    `json:"status_code"`
							} `json:"response"`
						} `json:"http"`
					} `json:"services"`
				} `json:"hits"`
			} `json:"result"`
		}
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		for i, h := range parsed.Result.Hits {
			if i >= maxItems || h.IP == "" {
				continue
			}
			basePort := 443
			scheme := "https"
			var html, title string
			for _, svc := range h.Services {
				if svc.Port > 0 {
					basePort = svc.Port
				}
				if svc.ServiceName == "HTTP" || svc.Port == 80 || svc.Port == 8080 {
					scheme = "http"
				}
				if svc.HTTP.Response.HTML != "" {
					html = svc.HTTP.Response.HTML
				}
				if svc.HTTP.Response.Title != "" {
					title = svc.HTTP.Response.Title
				}
			}
			portSuffix := ":" + strconv.Itoa(basePort)
			if basePort == 80 || basePort == 443 {
				portSuffix = ""
			}
			base := scheme + "://" + h.IP + portSuffix + "/v1"
			content := fmt.Sprintf("query=%s\nip=%s\nport=%d\nbase=%s\ntitle=%s\n\n%s",
				q, h.IP, basePort, base, title, textutil.TruncateRunes(html, 3000))
			if title == "" {
				title = h.IP
			}
			id := fmt.Sprintf("censys:%s:%d", h.IP, basePort)
			isNew, serr := collectScannerHit(ctx, sink, "censys", id, "https://"+h.IP+portSuffix, title, content, []string{base}, nil, "query:"+q)
			if serr != nil {
				errs = append(errs, serr.Error())
				continue
			}
			if isNew {
				created++
			}
		}
	}
	if created == 0 && len(errs) > 0 {
		return 0, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return created, nil
}

// CollectFOFA queries fofa.info (needs FOFA_EMAIL/FOFA_KEY).
func CollectFOFA(ctx context.Context, client *httpclient.Client, sink Sink, email, key string, queries []string, maxItems int) (int, error) {
	if strings.TrimSpace(email) == "" || strings.TrimSpace(key) == "" {
		return 0, nil
	}
	if maxItems <= 0 {
		maxItems = 20
	}
	created := 0
	var errs []string
	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		apiURL := "https://fofa.info/api/v1/search/all?email=" + url.QueryEscape(email) +
			"&key=" + url.QueryEscape(key) + "&qbase64=" + base64Std(q) + "&size=" + strconv.Itoa(maxItems) +
			"&fields=host,ip,port,protocol,title,server"
		resp, err := client.Get(ctx, apiURL, map[string]string{"Accept": "application/json"})
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if resp.Status != 200 {
			errs = append(errs, fmt.Sprintf("fofa %q: http %d", q, resp.Status))
			continue
		}
		var parsed struct {
			Error   bool       `json:"error"`
			ErrMsg  string     `json:"errmsg"`
			Results [][]string `json:"results"`
		}
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if parsed.Error {
			errs = append(errs, "fofa: "+parsed.ErrMsg)
			continue
		}
		for i, row := range parsed.Results {
			if i >= maxItems || len(row) < 3 {
				continue
			}
			host, ip, port, proto, title := row[0], row[1], row[2], "", ""
			if len(row) > 3 {
				proto = row[3]
			}
			if len(row) > 4 {
				title = row[4]
			}
			if !strings.HasPrefix(host, "http") {
				scheme := "http"
				if proto == "https" || port == "443" || port == "8443" {
					scheme = "https"
				}
				portSuffix := ""
				if port != "" && !((scheme == "http" && port == "80") || (scheme == "https" && port == "443")) {
					portSuffix = ":" + port
				}
				host = scheme + "://" + host + portSuffix
			}
			base, _ := gatewayCandidateForHost(host, hostFromURL(host))
			if base == "" {
				base = strings.TrimRight(host, "/") + "/v1"
			}
			if title == "" {
				title = host
			}
			content := fmt.Sprintf("query=%s\nhost=%s\nip=%s\nport=%s\nprotocol=%s\ntitle=%s\nbase=%s", q, host, ip, port, proto, title, base)
			id := fmt.Sprintf("fofa:%s:%s", ip, port)
			isNew, serr := collectScannerHit(ctx, sink, "fofa", id, host, title, content, []string{base}, nil, "query:"+q)
			if serr != nil {
				errs = append(errs, serr.Error())
				continue
			}
			if isNew {
				created++
			}
		}
	}
	if created == 0 && len(errs) > 0 {
		return 0, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return created, nil
}
