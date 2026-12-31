package enrich

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

var (
	reTokenSignal = regexp.MustCompile(`(?i)(\btokens?\b|\bapis?\b|\bapi[_\s-]?keys?\b|\bapikey\b|\bllms?\b|\bgpt\b|\bchatgpt\b|openai|anthropic|claude|gemini|deepseek|\bglm\b|\bkimi\b|\bqwen\b|llama|mistral|\bgrok\b|ollama|base_url|new-api|one-api|veloera|额度|积分|quota|credits?|中转|公益|模型|大模型|推理|算力)`)
	reFreeSignal  = regexp.MustCompile(`(?i)(免费|白嫖|羊毛|福利|赠送|注册送|每天送|免费领|0\s*元|免单|\bfree\b|bedava|ücretsiz|gratis|giveaway|credits?|额度|兑换码|邀请码|签到|试用|体验|\btrial\b|\bdaily\b|每日|每天)`)
	reDealSignal  = regexp.MustCompile(`(?i)(特价|优惠|折扣|拼车|二手|出售|转让|discount|deal|coupon|promo|indirim|fırsat)`)
	reOpenSource  = regexp.MustCompile(`(?i)(github\.com|开源|open[-\s]?source|açık kaynak)`)
	reNewsSignal  = regexp.MustCompile(`(?i)(新闻|发布|宣布|融资|launch|announc|release|duyuru)`)
)

func hasTag(it *model.Item, tag string) bool {
	for _, t := range it.Tags {
		if strings.EqualFold(t, tag) {
			return true
		}
	}
	return false
}

func addTag(it *model.Item, tag string) {
	if tag == "" || hasTag(it, tag) {
		return
	}
	it.Tags = append(it.Tags, tag)
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func providerFromHost(host string) string {
	host = strings.ToLower(host)
	if h, _, ok := strings.Cut(host, ":"); ok {
		host = h
	}
	parts := strings.Split(host, ".")
	if len(parts) == 0 {
		return ""
	}
	if (parts[0] == "api" || parts[0] == "www") && len(parts) >= 2 {
		return parts[1]
	}
	return parts[0]
}

func fmtTokens(n int64) string {
	if n <= 0 {
		return "0"
	}
	switch {
	case n >= 1_000_000_000_000:
		return fmt.Sprintf("%.2fT", float64(n)/1e12)
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.2fB", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fK", float64(n)/1e3)
	}
	return fmt.Sprintf("%d", n)
}

// Analyze enriches an item, scores it, and returns false when the item is not
// token/AI/freebie relevant and should not be stored at all.
func Analyze(it *model.Item, minDaily, minTotal int64) bool {
	if it == nil {
		return false
	}
	raw := strings.TrimSpace(it.Title + "\n" + it.Summary + "\n" + it.Content)
	lower := strings.ToLower(raw)

	forced := it.Source == "catalog" || it.Source == "gateway" || it.Source == "certstream" || it.Source == "nrd" ||
		it.Source == "urlscan" || it.Source == "shodan" || it.Source == "censys" || it.Source == "fofa" ||
		hasTag(it, "catalog") || hasTag(it, "watch-repo") || hasTag(it, "scanner") || hasTag(it, "certstream") || hasTag(it, "nrd")
	tokenRelevant := forced || reTokenSignal.MatchString(lower)
	if !tokenRelevant {
		return false
	}
	freeFound := reFreeSignal.MatchString(lower)
	isCatalog := it.Source == "catalog" || hasTag(it, "catalog")
	isGateway := it.Source == "gateway" || hasTag(it, "gateway")

	// --- extraction ---
	body := it.Summary + "\n" + it.Content
	it.Codes = textutil.Uniq(append(it.Codes, ExtractCodes(it.Title, body, 8)...))
	it.Keys = textutil.Uniq(append(it.Keys, ExtractKeys(it.Title, body)...))
	it.Friction = textutil.Uniq(append(it.Friction, DetectFriction(raw)...))

	// Catalog/price metadata describe model limits (context window, parameter
	// count, trajectory size), not a free quota offer. Parsing those numbers as
	// quotas produced false "extreme" hits like "3.8B" or "5 million tokens".
	skipQuota := it.Source == "catalog" || it.Source == "litellm" || hasTag(it, "catalog")
	if !skipQuota {
		total, daily, qtext := ParseQuota(raw)
		if total > it.QuotaTotal {
			it.QuotaTotal = total
		}
		if daily > it.QuotaDaily {
			it.QuotaDaily = daily
		}
		if qtext != "" {
			if it.QuotaText == "" {
				it.QuotaText = qtext
			} else if !strings.Contains(it.QuotaText, qtext) {
				it.QuotaText = textutil.TruncateRunes(it.QuotaText+" | "+qtext, 300)
			}
		}
	}
	if it.RateLimit == "" {
		it.RateLimit = ExtractRateLimit(raw)
	}

	baseURLs := ExtractBaseURLs(raw)
	if it.BaseURL == "" && len(baseURLs) > 0 {
		it.BaseURL = baseURLs[0]
	}
	if it.BaseURL != "" {
		if it.Host == "" {
			it.Host = hostOf(it.BaseURL)
		}
		if base, host := NormalizeBaseURL(it.BaseURL); base != "" {
			it.BaseURL = base
			if it.Host == "" {
				it.Host = host
			}
		}
	}
	if it.Provider == "" && it.Host != "" {
		it.Provider = providerFromHost(it.Host)
	}

	obtain := DetectObtain(lower, it.Friction)
	if it.Obtain == "" || it.Obtain == "unknown" || (it.Obtain == "paid" && freeFound && (it.Codes != nil || it.Keys != nil || it.QuotaTotal > 0 || it.QuotaDaily > 0)) {
		it.Obtain = obtain
	}
	if (it.Obtain == "" || it.Obtain == "unknown") && (isCatalog || (isGateway && hasTag(it, "free-models"))) {
		it.Obtain = "free"
	}

	// --- category ---
	if it.Category == "" || it.Category == "other" {
		switch {
		case tokenRelevant || isCatalog || isGateway:
			it.Category = "ai"
		case containsAny(lower, "邀请码", "invite", "davet"):
			it.Category = "invite"
		case containsAny(lower, "抽奖", "开奖", "lottery", "çekiliş"):
			it.Category = "lottery"
		case containsAny(lower, "网盘", "夸克", "阿里云盘", "百度网盘", "onedrive", "google drive", "mega.nz"):
			it.Category = "pan"
		case containsAny(lower, "课程", "教程", "网课", "course", "udemy", "coursera"):
			it.Category = "course"
		case containsAny(lower, "软件", "激活码", "license", "正版", "windows", "office", "jetbrains", "software"):
			it.Category = "software"
		case containsAny(lower, "vps", "服务器", "hosting", "云服务器", "vds"):
			it.Category = "vps"
		case containsAny(lower, "云服务", "cloud", "aws", "azure", "gcp", "oracle cloud", "cloudflare", "heroku", "render.com", "fly.io"):
			it.Category = "cloud"
		case containsAny(lower, "域名", "domain", "dns", "ssl", "证书"):
			it.Category = "domain"
		default:
			it.Category = "other"
		}
	}

	// --- kind ---
	if isCatalog {
		it.Kind = "catalog"
	} else if isGateway {
		it.Kind = "gateway"
	} else if it.Kind == "" || it.Kind == "info" {
		switch {
		case freeFound || it.QuotaTotal > 0 || it.QuotaDaily > 0 || len(it.Keys) > 0 || len(it.Codes) > 0 || it.Obtain == "free" || it.Obtain == "conditional" || it.Obtain == "trial" || it.Obtain == "lottery":
			it.Kind = "freebie"
		case reOpenSource.MatchString(lower):
			it.Kind = "opensource"
		case reDealSignal.MatchString(lower):
			it.Kind = "deal"
		case reNewsSignal.MatchString(lower):
			it.Kind = "news"
		default:
			it.Kind = "info"
		}
	}

	// --- tags ---
	if it.QuotaTotal > 0 || it.QuotaDaily > 0 {
		addTag(it, "quota")
	}
	if len(it.Codes) > 0 {
		addTag(it, "codes")
	}
	if len(it.Keys) > 0 {
		addTag(it, "api-key")
	}
	if it.BaseURL != "" || len(baseURLs) > 0 {
		addTag(it, "gateway-candidate")
	}
	if freeFound {
		addTag(it, "free")
	}
	if isCatalog {
		addTag(it, "catalog")
	}
	if isGateway {
		addTag(it, "gateway")
	}

	// --- score ---
	score := 10
	if tokenRelevant {
		score += 25
	}
	if freeFound {
		score += 15
	}
	if it.QuotaDaily > 0 || it.QuotaTotal > 0 {
		score += 10
	}
	if minDaily > 0 && it.QuotaDaily >= minDaily {
		score += 25
	} else if it.QuotaDaily >= 50_000_000 {
		score += 18
	} else if it.QuotaDaily >= 1_000_000 {
		score += 10
	}
	if minTotal > 0 && it.QuotaTotal >= minTotal {
		score += 20
	} else if it.QuotaTotal >= 100_000_000 {
		score += 12
	} else if it.QuotaTotal >= 1_000_000 {
		score += 5
	}
	if len(it.Keys) > 0 {
		score += 15
	}
	if len(it.Codes) > 0 {
		score += 8
	}
	if (it.BaseURL != "" || len(baseURLs) > 0) && !isCatalog {
		score += 10
	}
	if isCatalog {
		// Catalog listings are reference signals, not breaking news: keep them
		// below the Telegram push threshold unless a quota/key/extreme hits.
		score += 10
	}
	if isGateway && (hasTag(it, "open") || hasTag(it, "key-valid")) {
		score += 25
		if hasTag(it, "free-models") {
			score += 10
		}
	}
	switch it.Source {
	case "linuxdo", "telegram", "nodeloc":
		score += 5
	case "github":
		score += 3
	}
	if hasTag(it, "watch-repo") {
		score += 3
	}
	for _, f := range it.Friction {
		switch f {
		case "card_required":
			score -= 12
		case "edu_required":
			score -= 10
		case "physical_ship":
			score -= 10
		case "kyc_required":
			score -= 8
		case "phone_required":
			score -= 5
		case "auto_renew":
			score -= 5
		case "invite_only":
			score -= 4
		case "realname_cn":
			score -= 4
		case "discord_required", "github_required":
			score -= 2
		}
	}
	if len(it.Friction) == 0 {
		score += 5
	}
	if it.PublishedAt != nil {
		age := time.Since(*it.PublishedAt)
		if age < 48*time.Hour {
			score += 5
		} else if age < 7*24*time.Hour {
			score += 2
		}
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	extreme := (minDaily > 0 && it.QuotaDaily >= minDaily) || (minTotal > 0 && it.QuotaTotal >= minTotal)
	it.Extreme = extreme
	if extreme {
		addTag(it, "extreme")
		if score < 85 {
			score = 85
		}
	}
	it.Score = score

	switch {
	case extreme:
		it.Verdict = "extreme"
	case isGateway && (hasTag(it, "open") || hasTag(it, "key-valid")):
		it.Verdict = "verified"
	case score >= 60 && (freeFound || it.QuotaTotal > 0 || it.QuotaDaily > 0 || len(it.Keys) > 0 || len(it.Codes) > 0 || isCatalog):
		it.Verdict = "freebie"
	case score >= 35:
		it.Verdict = "candidate"
	default:
		it.Verdict = "noise"
	}

	parts := []string{
		fmt.Sprintf("score=%d", score),
		fmt.Sprintf("daily=%s", fmtTokens(it.QuotaDaily)),
		fmt.Sprintf("total=%s", fmtTokens(it.QuotaTotal)),
		fmt.Sprintf("obtain=%s", it.Obtain),
		fmt.Sprintf("friction=%s", strings.Join(it.Friction, ",")),
		fmt.Sprintf("keys=%d", len(it.Keys)),
		fmt.Sprintf("codes=%d", len(it.Codes)),
	}
	if it.BaseURL != "" {
		parts = append(parts, "base="+it.BaseURL)
	}
	it.Reason = strings.Join(parts, " ")
	return true
}

// PushEligible decides whether an item belongs in the Telegram outbox.
func PushEligible(it *model.Item, minScore int) bool {
	if it == nil || it.Verdict == "noise" {
		return false
	}
	if it.Extreme || len(it.Keys) > 0 {
		return true
	}
	return it.Score >= minScore
}
