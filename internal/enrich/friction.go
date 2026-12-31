package enrich

import (
	"regexp"
	"strings"
)

var (
	negCard     = regexp.MustCompile(`(?i)(免绑卡|无需绑卡|不需要绑卡|免信用卡|无需信用卡|不需要信用卡|不用绑卡|无信用卡|no\s+card(?:\s+required)?|without\s+(?:a\s+)?card|no\s+credit\s+card|kartsız|kart\s*gerekmez|kart\s*istemez)`)
	negInvite   = regexp.MustCompile(`(?i)(无需邀请码|不需要邀请码|免邀请码|no\s+invite(?:\s+code)?|without\s+invite)`)
	negPhone    = regexp.MustCompile(`(?i)(无需手机号?|不需要手机号?|免手机号?)`)
	negRealname = regexp.MustCompile(`(?i)(无需实名|不需要实名|免实名)`)

	reCard       = regexp.MustCompile(`(?i)(绑卡|信用卡|credit\s*card|card\s*required|kredi\s*kart|kart\s*gerek)`)
	reAutoRenew  = regexp.MustCompile(`(?i)(自动续费|自动订阅|auto[-\s]?renew|otomatik\s*yenile)`)
	reRealname   = regexp.MustCompile(`(?i)(实名认证|实名|身份证|real[-\s]?name|kimlik\s*doğrula)`)
	rePhone      = regexp.MustCompile(`(?i)(手机号验证|手机验证|手机号|phone\s*(?:number|verification)|telefon\s*doğrula)`)
	reEdu        = regexp.MustCompile(`(?i)(学生认证|教育邮箱|学生|edu\.|edu\s*email|\.edu\b|student)`)
	reShip       = regexp.MustCompile(`(?i)(实物|邮寄|快递|包邮|shipping|kargo)`)
	reInvite     = regexp.MustCompile(`(?i)(邀请码|仅限邀请|邀请注册|invite[-\s]?only|davetiye|davet\s*kodu)`)
	reDiscord    = regexp.MustCompile(`(?i)(discord\.gg|discord\.com|discord\s*(?:加入|required|join))`)
	reGitHubAuth = regexp.MustCompile(`(?i)(绑定\s*github|github\s*(?:账号|account|login|授权|oauth))`)
	reKYC        = regexp.MustCompile(`(?i)(\bkyc\b|身份验证|verify\s*identity|kimlik\s*doğrulama)`)
)

// DetectFriction returns the known hoops a user must jump through to get the
// token/quota. Negated phrases ("免绑卡", "no card") are stripped first.
func DetectFriction(text string) []string {
	t := text
	t = negCard.ReplaceAllString(t, " ")
	t = negInvite.ReplaceAllString(t, " ")
	t = negPhone.ReplaceAllString(t, " ")
	t = negRealname.ReplaceAllString(t, " ")
	var out []string
	seen := map[string]bool{}
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if reCard.MatchString(t) {
		add("card_required")
	}
	if reAutoRenew.MatchString(t) {
		add("auto_renew")
	}
	if reRealname.MatchString(t) {
		add("realname_cn")
	}
	if rePhone.MatchString(t) {
		add("phone_required")
	}
	if reEdu.MatchString(t) {
		add("edu_required")
	}
	if reShip.MatchString(t) {
		add("physical_ship")
	}
	if reInvite.MatchString(t) {
		add("invite_only")
	}
	if reDiscord.MatchString(t) {
		add("discord_required")
	}
	if reGitHubAuth.MatchString(t) {
		add("github_required")
	}
	if reKYC.MatchString(t) {
		add("kyc_required")
	}
	return out
}

func hasFriction(fr []string, name string) bool {
	for _, f := range fr {
		if strings.EqualFold(f, name) {
			return true
		}
	}
	return false
}
