package enrich

import "strings"

func containsAny(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// DetectObtain classifies how a freebie is acquired: direct free, conditional
// signup/check-in, lottery, trial, promo, or paid.
func DetectObtain(lower string, friction []string) string {
	if containsAny(lower, "抽奖", "开奖", "lottery", "çekiliş", "giveaway") {
		return "lottery"
	}
	if containsAny(lower, "试用", "体验", "trial", "demo", "试玩", "deneme") {
		return "trial"
	}
	if containsAny(lower, "返利", "推广", "aff", "referral", "davet et", "充值送") {
		return "promo"
	}
	free := containsAny(lower, "免费", "白嫖", "不要钱", "0元", "0 元", "零元", "free", "bedava", "ücretsiz", "gratis", "赠送", "送", "额度", "credit", "credits")
	conditional := hasFriction(friction, "invite_only") || hasFriction(friction, "discord_required") || hasFriction(friction, "github_required") ||
		containsAny(lower, "签到", "check-in", "checkin", "check in", "每日", "每天", "注册送", "注册后", "daily", "günlük", "kayıt ol", "sign up", "register", "任务", "转发", "关注")
	if free {
		if conditional {
			return "conditional"
		}
		return "free"
	}
	if containsAny(lower, "付费", "购买", "售价", "价格", "充值", "top up", "top-up", "paid", "price", "satın al") ||
		strings.ContainsAny(lower, "$￥¥€₺") {
		return "paid"
	}
	if conditional {
		return "conditional"
	}
	return "unknown"
}
