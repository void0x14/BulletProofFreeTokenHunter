package enrich

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	// Latin magnitude units require a real word boundary so "8192\nmax_input"
	// never gets read as "8192 m" and model names like "A3B" do not match.
	reNumMagLatin  = regexp.MustCompile(`(?i)\b([0-9]+(?:[.,][0-9]+)?)[ \t]*(billion|million|thousand|bn|mn|b|m|k)\b`)
	reNumMagHan    = regexp.MustCompile(`([0-9]+(?:[.,][0-9]+)?)[ \t]*(十亿|亿|万|千)`)
	reNumToken     = regexp.MustCompile(`(?i)\b([0-9]+(?:[.,][0-9]+)?)[ \t]*(tokens?|tok|credits?|quota|chars?)\b`)
	reNumTokenHan  = regexp.MustCompile(`([0-9]+(?:[.,][0-9]+)?)[ \t]*(额度|积分|点数|字符)`)
	reDailyPre     = regexp.MustCompile(`(?i)(每天|每日|daily|per\s*day|/day|/gün|günlük|her\s*gün|a\s*day|each\s*day)`)
	reDailySuf     = regexp.MustCompile(`(?i)(/day|/gün|/天|/日|per\s*day|a\s*day|each\s*day|daily|每天|每日|一天)`)
	reTokenCtx     = regexp.MustCompile(`(?i)(tokens?|tok\b|额度|积分|点数|credits?|quota|字符|免费|free|赠送|领取|上限|bedava|ücretsiz|gratis)`)
	reQuotaUnitNeg = regexp.MustCompile(`(?i)^[ \t]*(次|个|人|台|张|条|并发|requests?\b|req\b|calls?\b)`)
	reModelNamePre = regexp.MustCompile(`(?i)(?:qwen|gpt|llama|gemma|glm|kimi|claude|deepseek|gemini|grok|mistral|mixtral|phi|muse|glimmer|liquid|lfm)[-_ ]?\d+(?:\.\d+)?[ \t]*$`)
	reModelMoEPost = regexp.MustCompile(`^[ \t]*(?:[-_][a-z]|[A-Za-z]\d+[A-Za-z]\b)`)
	reModelVerPre  = regexp.MustCompile(`(?i)[A-Za-z]+\d+[ \t]+$`)
	reQuotaExclude = regexp.MustCompile(`(?i)(context|上下文|window|parameter|params?\b|参数|max_input|max_output|input_tokens|output_tokens|token\s+context|model\s+size|模型大小|embedding|dimension|维度|instruct|preview|activate[ds]?\s+per\s+token|trajector)`)
	reRate         = regexp.MustCompile(`(?i)(\d+\s*(?:requests?|req|istek)?\s*(?:/|per\s*)\s*(?:hour|hr|saat|minute|min|day|gün)[^\s,，。；;]*)`)
)

type qcand struct {
	start, end int
	value      int64
	text       string
	latinUnit  bool
}

func multOf(unit string) float64 {
	switch strings.ToLower(unit) {
	case "十亿", "billion", "bn", "b":
		return 1e9
	case "亿":
		return 1e8
	case "万":
		return 1e4
	case "千", "thousand", "k":
		return 1e3
	case "million", "mn", "m":
		return 1e6
	}
	return 1
}

func parseNum(s string) (float64, bool) {
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		if len(parts) == 2 && len(parts[1]) == 3 && !strings.Contains(s, ".") {
			s = strings.ReplaceAll(s, ",", "")
		} else {
			s = strings.ReplaceAll(s, ",", ".")
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return 0, false
	}
	return f, true
}

func runeWindow(text string, byteStart, byteEnd, before, after int) (string, string) {
	if byteStart < 0 {
		byteStart = 0
	}
	if byteEnd > len(text) {
		byteEnd = len(text)
	}
	rs := utf8.RuneCountInString(text[:byteStart])
	re := utf8.RuneCountInString(text[:byteEnd])
	runes := []rune(text)
	ps := rs - before
	if ps < 0 {
		ps = 0
	}
	pe := re + after
	if pe > len(runes) {
		pe = len(runes)
	}
	return string(runes[ps:rs]), string(runes[re:pe])
}

func isMoneyContext(text string, start, end int) bool {
	pre, post := runeWindow(text, start, end, 6, 8)
	pl := strings.ToLower(pre)
	po := strings.ToLower(post)
	if strings.ContainsAny(pl, "$￥¥€₺") || strings.Contains(pl, "usd") || strings.Contains(pl, "rmb") || strings.Contains(pre, "人民币") || strings.Contains(pre, "美元") {
		return true
	}
	if strings.HasPrefix(po, "元") || strings.HasPrefix(po, "块") || strings.HasPrefix(po, "美元") || strings.HasPrefix(po, "usd") || strings.HasPrefix(po, "人民币") || strings.HasPrefix(po, "rmb") || strings.HasPrefix(po, "tl") || strings.HasPrefix(po, "₺") {
		return true
	}
	return false
}

func neighborRunes(text string, start, end int) (prev, next rune) {
	prev, next = 0, 0
	if start > 0 {
		r, _ := utf8.DecodeLastRuneInString(text[:start])
		prev = r
	}
	if end < len(text) {
		r, _ := utf8.DecodeRuneInString(text[end:])
		next = r
	}
	return prev, next
}

func isQuotaExcluded(text string, start, end int, latinUnit bool) bool {
	pre, post := runeWindow(text, start, end, 14, 22)
	window := strings.ToLower(pre + post)
	if reQuotaExclude.MatchString(window) {
		return true
	}
	if reQuotaUnitNeg.MatchString(post) {
		return true
	}
	prev, next := neighborRunes(text, start, end)
	// Model IDs or hyphenated descriptors ("qwen-35b", "8b-instruct", "256K-token").
	if prev == '-' || prev == '_' || prev == '/' || prev == ':' {
		return true
	}
	if next == '-' || next == '_' || next == '/' {
		return true
	}
	if latinUnit {
		raw := text[start:end]
		last := raw[len(raw)-1]
		singleLetter := (last == 'b' || last == 'B' || last == 'm' || last == 'M' || last == 'k' || last == 'K') && len(raw) >= 2 && raw[len(raw)-2] >= '0' && raw[len(raw)-2] <= '9'
		if singleLetter {
			// "Qwen4 35B A3B", "Glimmer 30B", "8B-instruct" are model sizes,
			// not free token quotas.
			if reModelNamePre.MatchString(pre) || reModelMoEPost.MatchString(post) || reModelVerPre.MatchString(pre) {
				return true
			}
		}
	}
	return false
}

func isDailyContext(text string, start, end int) bool {
	pre, post := runeWindow(text, start, end, 16, 18)
	return reDailyPre.MatchString(pre) || reDailySuf.MatchString(post) || reDailyPre.MatchString(post)
}

func addCand(cands []qcand, text string, m []int, unit string, latin bool) []qcand {
	if len(m) < 6 {
		return cands
	}
	raw := text[m[0]:m[1]]
	if isMoneyContext(text, m[0], m[1]) {
		return cands
	}
	if isQuotaExcluded(text, m[0], m[1], latin) {
		return cands
	}
	pre, post := runeWindow(text, m[0], m[1], 28, 28)
	if !reTokenCtx.MatchString(pre + " " + raw + " " + post) {
		return cands
	}
	f, ok := parseNum(text[m[2]:m[3]])
	if !ok {
		return cands
	}
	val := int64(f * multOf(unit))
	if val <= 0 || val > 1_000_000_000_000_000 {
		return cands
	}
	return append(cands, qcand{start: m[0], end: m[1], value: val, text: raw, latinUnit: latin})
}

// ParseQuota extracts biggest total quota and biggest daily quota from text.
func ParseQuota(text string) (total, daily int64, quotaText string) {
	var cands []qcand
	for _, m := range reNumMagLatin.FindAllStringSubmatchIndex(text, -1) {
		if len(m) < 6 {
			continue
		}
		cands = addCand(cands, text, m, text[m[4]:m[5]], true)
	}
	for _, m := range reNumMagHan.FindAllStringSubmatchIndex(text, -1) {
		if len(m) < 6 {
			continue
		}
		cands = addCand(cands, text, m, text[m[4]:m[5]], false)
	}
	for _, m := range reNumToken.FindAllStringSubmatchIndex(text, -1) {
		if len(m) < 6 {
			continue
		}
		overlap := false
		for _, c := range cands {
			if m[0] < c.end && m[1] > c.start {
				overlap = true
				break
			}
		}
		if overlap || isMoneyContext(text, m[0], m[1]) || isQuotaExcluded(text, m[0], m[1], false) {
			continue
		}
		f, ok := parseNum(text[m[2]:m[3]])
		if !ok {
			continue
		}
		val := int64(f)
		if val <= 0 || val > 1_000_000_000_000_000 {
			continue
		}
		cands = append(cands, qcand{start: m[0], end: m[1], value: val, text: text[m[0]:m[1]]})
	}
	for _, m := range reNumTokenHan.FindAllStringSubmatchIndex(text, -1) {
		if len(m) < 6 {
			continue
		}
		overlap := false
		for _, c := range cands {
			if m[0] < c.end && m[1] > c.start {
				overlap = true
				break
			}
		}
		if overlap || isMoneyContext(text, m[0], m[1]) || isQuotaExcluded(text, m[0], m[1], false) {
			continue
		}
		f, ok := parseNum(text[m[2]:m[3]])
		if !ok {
			continue
		}
		val := int64(f)
		if val <= 0 || val > 1_000_000_000_000_000 {
			continue
		}
		cands = append(cands, qcand{start: m[0], end: m[1], value: val, text: text[m[0]:m[1]]})
	}
	var texts []string
	for _, c := range cands {
		if t := strings.TrimSpace(c.text); t != "" {
			texts = append(texts, t)
		}
		if isDailyContext(text, c.start, c.end) {
			if c.value > daily {
				daily = c.value
			}
		} else if c.value > total {
			total = c.value
		}
	}
	if total == 0 && daily > 0 {
		total = daily
	}
	seen := map[string]bool{}
	var uniq []string
	for _, t := range texts {
		if !seen[t] {
			seen[t] = true
			uniq = append(uniq, t)
		}
		if len(uniq) >= 4 {
			break
		}
	}
	quotaText = strings.Join(uniq, " | ")
	return total, daily, quotaText
}

func ExtractRateLimit(text string) string {
	m := reRate.FindString(text)
	return strings.TrimSpace(m)
}
