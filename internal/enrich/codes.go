package enrich

import (
	"regexp"
	"strings"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/textutil"
)

var (
	reExplicitCode = regexp.MustCompile(`(?i)(?:邀请码|兑换码|激活码|优惠码|注册码|礼品码|口令|邀请|code|invite\s*code|api[_\s-]?key|apikey|access[_\s-]?token|davet\s*kodu|erişim\s*kodu)[\s:：=是]{0,6}([A-Za-z0-9][A-Za-z0-9_\-]{3,63})`)
	reDashedCode   = regexp.MustCompile(`\b[A-Z0-9]{4}(?:-[A-Z0-9]{4}){2,5}\b`)
	reLongUpper    = regexp.MustCompile(`\b[A-Z0-9]{10,40}\b`)

	reKeyPrefix  = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_\-]{16,160}|gsk_[A-Za-z0-9_\-]{16,160}|rk_[A-Za-z0-9_\-]{16,160}|xai-[A-Za-z0-9_\-]{16,160}|AIza[A-Za-z0-9_\-]{16,160}|hf_[A-Za-z0-9_\-]{16,160})`)
	reKeyBearer  = regexp.MustCompile(`(?i)bearer\s+([A-Za-z0-9._\-]{20,160})`)
	reKeyGeneric = regexp.MustCompile(`(?i)(?:api[_\s-]?key|apikey|access[_\s-]?token|secret[_\s-]?key|auth[_\s-]?token)\s*[:=：]\s*["']?([A-Za-z0-9._\-]{20,160})`)
	reURLish     = regexp.MustCompile(`(?i)^(?:https?|www|linux|topic|app|store|game|image|video|json)`)
)

var codeStop = map[string]bool{
	"FREE": true, "WINNER": true, "HTTP": true, "HTTPS": true, "HTML": true, "NULL": true, "TRUE": true, "FALSE": true,
	"LOGIN": true, "REGISTER": true, "STEAM": true, "EPIC": true, "GAMES": true, "GIVEAWAY": true, "BONUS": true,
	"COUPON": true, "WELCOME": true, "SUPPORT": true, "ACCOUNT": true, "DOWNLOAD": true, "PASSWORD": true,
	"USERNAME": true, "VERIFY": true, "PLEASE": true, "THANKS": true, "UPDATE": true, "VERSION": true,
	"CANCEL": true, "FOLLOW": true, "SUBMIT": true, "TOKEN": true, "TOKENS": true, "APIKEY": true, "API_KEY": true,
}

func plausibleCode(c string) bool {
	c = strings.Trim(c, "-_.")
	if len(c) < 4 || len(c) > 64 {
		return false
	}
	if codeStop[strings.ToUpper(c)] || reURLish.MatchString(c) {
		return false
	}
	if !strings.ContainsAny(c, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return false
	}
	// "A1B2..." hex-only commit SHAs are usually not redeem codes; drop pure hex
	// long strings unless they carry non-hex letters.
	if len(c) >= 10 && isHexOnly(c) {
		return false
	}
	return true
}

func isHexOnly(s string) bool {
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

// ExtractCodes pulls invite/redeem/activation style codes from title + body.
func ExtractCodes(title, content string, limit int) []string {
	if limit <= 0 {
		limit = 8
	}
	text := title + " " + content
	var found []string
	add := func(c string) {
		c = strings.Trim(c, ".,;:!?)]}（），。；：")
		if plausibleCode(c) {
			found = append(found, c)
		}
	}
	for _, m := range reExplicitCode.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	for _, m := range reDashedCode.FindAllString(text, -1) {
		add(m)
	}
	// Long uppercase runs are scanned only when the text looks token/freebie-ish,
	// otherwise normal English headlines produce noise.
	lower := strings.ToLower(text)
	if strings.Contains(lower, "免费") || strings.Contains(lower, "token") || strings.Contains(lower, "code") || strings.Contains(lower, "福利") || strings.Contains(lower, "api") {
		for _, m := range reLongUpper.FindAllString(text, -1) {
			add(m)
		}
	}
	return textutil.Uniq(found)[:minInt(len(textutil.Uniq(found)), limit)]
}

// ExtractKeys pulls API-key shaped secrets (sk-..., Bearer, api_key=...).
func ExtractKeys(title, content string) []string {
	text := title + " " + content
	var keys []string
	for _, m := range reKeyPrefix.FindAllString(text, -1) {
		keys = append(keys, strings.Trim(m, "\"'.,;:)]}"))
	}
	for _, m := range reKeyBearer.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			keys = append(keys, strings.Trim(m[1], "\"'.,;:)]}"))
		}
	}
	for _, m := range reKeyGeneric.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			k := strings.Trim(m[1], "\"'.,;:)]}")
			if len(k) >= 24 && strings.ContainsAny(k, "0123456789") {
				keys = append(keys, k)
			}
		}
	}
	out := textutil.Uniq(keys)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
