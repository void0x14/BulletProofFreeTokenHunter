package enrich

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

var (
	reURL = regexp.MustCompile(`https?://[^\s<>"'\)\]（），,；;]+`)
	// Hosts that are content/social/source sites, never model gateways.
	skipHosts = map[string]bool{
		"linux.do": true, "www.linux.do": true,
		"nodeloc.com": true, "www.nodeloc.com": true,
		"t.me": true, "telegram.me": true, "telegram.org": true,
		"github.com": true, "raw.githubusercontent.com": true, "githubusercontent.com": true,
		"youtube.com": true, "www.youtube.com": true, "youtu.be": true, "bilibili.com": true, "www.bilibili.com": true,
		"reddit.com": true, "www.reddit.com": true, "old.reddit.com": true,
		"x.com": true, "twitter.com": true, "discord.com": true, "discord.gg": true,
		"weibo.com": true, "wikipedia.org": true, "zh.wikipedia.org": true, "en.wikipedia.org": true,
		"google.com": true, "www.google.com": true, "bing.com": true, "baidu.com": true, "www.baidu.com": true,
		"cloudflare.com": true, "www.cloudflare.com": true, "icann.org": true, "iana.org": true,
		"gnu.org": true, "opensource.org": true, "apache.org": true,
	}
	skipHostSuffix = []string{
		".github.com", ".githubusercontent.com", ".t.me", ".telegram.org", ".linux.do", ".nodeloc.com",
		".reddit.com", ".youtube.com", ".bilibili.com", ".twitter.com", ".discord.com", ".discord.gg",
		".wikipedia.org", ".google.com", ".gstatic.com", ".googleapis.com", ".cloudflare.com",
	}
	hostKeywordRe = regexp.MustCompile(`(?i)(^|\.)(api|apis|gateway|gw|inference|llm|router|routerai|proxy|relay|openai|anthropic|claude|chat|model|models|token|tokens)(\.|$)`)
	staticExtRe   = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|webp|svg|ico|css|js|mjs|map|woff2?|ttf|pdf|zip|tar|gz|mp4|mp3|apk|exe|dmg)$`)
)

func shouldSkipHost(host string) bool {
	host = strings.ToLower(host)
	if skipHosts[host] {
		return true
	}
	for _, suf := range skipHostSuffix {
		if strings.HasSuffix(host, suf) || host == strings.TrimPrefix(suf, ".") {
			return true
		}
	}
	return false
}

// NormalizeBaseURL turns a discovered API URL into the base URL used for
// OpenAI-style probing (keeps /v1 or /api/v1 or /zen/v1 etc. when present).
func NormalizeBaseURL(raw string) (base string, host string) {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "<>\"'()[]{}")
	raw = strings.TrimRight(raw, ".,;:!?，。；：")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", ""
	}
	host = u.Host
	hostname := strings.ToLower(u.Hostname())
	if shouldSkipHost(hostname) {
		return "", ""
	}
	path := strings.TrimRight(u.Path, "/")
	lowerPath := strings.ToLower(path)
	if staticExtRe.MatchString(lowerPath) {
		return "", ""
	}
	// Strip common endpoint suffixes before looking for /v1.
	for _, suf := range []string{"/chat/completions", "/completions", "/responses", "/embeddings", "/images/generations", "/audio/speech", "/models"} {
		if strings.HasSuffix(lowerPath, suf) {
			path = path[:len(path)-len(suf)]
			lowerPath = strings.ToLower(path)
		}
	}
	// Cut after /v1 or /v1beta if present.
	if idx := strings.Index(lowerPath, "/v1"); idx >= 0 {
		rest := lowerPath[idx:]
		// Make sure it's a path segment boundary.
		if len(rest) == 3 || (len(rest) > 3 && (rest[3] == '/' || rest[3] == 'b' || rest[3] == '?')) {
			if strings.HasPrefix(rest, "/v1beta") {
				path = path[:idx+7]
			} else {
				path = path[:idx+3]
			}
			lowerPath = strings.ToLower(path)
		}
	}
	apiHost := hostKeywordRe.MatchString(hostname) || strings.Contains(hostname, "api") || strings.Contains(hostname, "gateway")
	// Host-only API-looking URLs get /v1 appended; generic websites are skipped.
	if path == "" {
		if apiHost {
			path = "/v1"
		} else {
			return "", ""
		}
	}
	path = strings.TrimRight(path, "/")
	lowerPath = strings.ToLower(path)
	apiPath := strings.Contains(lowerPath, "/v1") || lowerPath == "/api" || strings.Contains(lowerPath, "/gateway") || strings.HasSuffix(lowerPath, "/models")
	if !apiPath && !apiHost {
		return "", ""
	}
	return u.Scheme + "://" + u.Host + path, host
}

// CandidateBaseURL normalizes only URLs that look like API gateways.
func CandidateBaseURL(raw string) (base string, host string) {
	if !isGatewayURL(raw) {
		return "", ""
	}
	return NormalizeBaseURL(raw)
}

func isGatewayURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	hostname := strings.ToLower(u.Hostname())
	if shouldSkipHost(hostname) {
		return false
	}
	lowerPath := strings.ToLower(u.Path)
	if strings.Contains(lowerPath, "/v1") || strings.HasSuffix(lowerPath, "/models") || strings.Contains(lowerPath, "chat/completions") {
		return true
	}
	if hostKeywordRe.MatchString(hostname) {
		return true
	}
	return false
}

// ExtractBaseURLs finds candidate API base URLs in text.
func ExtractBaseURLs(text string) []string {
	var out []string
	for _, m := range reURL.FindAllString(text, -1) {
		raw := strings.TrimRight(m, ".,;:!?，。；：）)]}>\"'")
		if !isGatewayURL(raw) {
			continue
		}
		base, _ := NormalizeBaseURL(raw)
		if base == "" {
			continue
		}
		out = append(out, base)
	}
	return textutil.Uniq(out)
}
