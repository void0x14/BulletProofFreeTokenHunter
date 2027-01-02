package config

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	DataDir      string
	HTTPTimeout  time.Duration
	ListenAddr   string
	AdminToken   string
	MinDaily     int64
	MinTotal     int64
	MaxProbes    int
	VerifyEvery  time.Duration
	VerifyTick   time.Duration
	SummaryLimit int

	MaxDetailPerNode        int
	CertStreamMaxCandidates int
	CertStreamMaxGateways   int
	NRDMaxPerFeed           int
	ScannerMaxItems         int

	CDPURL              string
	BrowserTimeout      time.Duration
	EmailDomain         string
	IMAPHost            string
	IMAPPort            int
	IMAPUser            string
	IMAPPass            string
	IMAPFolder          string
	IMAPSpamFolder      string
	AgentEnabled        bool
	AgentInterval       time.Duration
	AgentMaxTurns       int
	AgentRepairAttempts int
	AgentSeeds          []string
	PoolMinDailyTokens  int64
	PoolMaxDailyTokens  int64

	AutoAcquire     bool
	AcquireInterval time.Duration
	SystemDuoURL    string

	LinuxDoFeedURL     string
	LinuxDoFallbackURL string
	LinuxDoCookie      string
	LinuxDoAPIKey      string
	LinuxDoAPIUsername string
	LinuxDoInterval    time.Duration
	LinuxDoExtraFeeds  []string
	LinuxDoExtraInt    time.Duration

	NodeLocNodes    []string
	NodeLocInterval time.Duration

	TelegramChannels []string
	TelegramInterval time.Duration

	GitHubToken      string
	GitHubQueries    []string
	GitHubWatchRepos []string
	GitHubInterval   time.Duration
	LiteLLMURL       string
	LiteLLMInterval  time.Duration

	CatalogURLs     []string
	CatalogInterval time.Duration
	BypassedAPIKey  string

	RSSFeeds        []string
	RSSInterval     time.Duration
	RedditSubs      []string
	RedditURLFormat string
	RedditInterval  time.Duration

	URLScanQueries  []string
	URLScanAPIKey   string
	URLScanInterval time.Duration

	ShodanAPIKey    string
	ShodanQueries   []string
	CensysAPIID     string
	CensysAPISecret string
	CensysQueries   []string
	FOFAEmail       string
	FOFAKey         string
	FOFAQueries     []string
	ScannerInterval time.Duration

	EnableCertStream   bool
	CertStreamURL      string
	CertStreamSeconds  time.Duration
	CertStreamInterval time.Duration
	NRDFeeds           []string
	NRDInterval        time.Duration

	TelegramBotToken string
	TelegramChatIDs  []string
	TelegramChatID   string
	TelegramEnabled  bool
	TelegramMinScore int
	TelegramTimeout  time.Duration
	PushInterval     time.Duration

	AIBASEURL string
	AIAPIKey  string
	AIModel   string
}

func Load() Config {
	loadDotEnv(".env")
	c := Config{
		DataDir:      env("HUNTER_DATA_DIR", "./data"),
		HTTPTimeout:  envDuration("HUNTER_HTTP_TIMEOUT", 30*time.Second),
		ListenAddr:   env("HUNTER_LISTEN", "127.0.0.1:8788"),
		AdminToken:   env("HUNTER_ADMIN_TOKEN", ""),
		MinDaily:     envInt64("HUNTER_MIN_DAILY_TOKENS", 500_000_000),
		MinTotal:     envInt64("HUNTER_MIN_TOTAL_TOKENS", 1_000_000_000),
		MaxProbes:    int(envInt64("HUNTER_MAX_PROBES_PER_RUN", 15)),
		VerifyEvery:  envDuration("HUNTER_VERIFY_INTERVAL", 6*time.Hour),
		VerifyTick:   envDuration("HUNTER_VERIFY_TICK", 30*time.Second),
		SummaryLimit: int(envInt64("HUNTER_SUMMARY_LIMIT", 300)),

		MaxDetailPerNode:        int(envInt64("NODELOC_MAX_DETAILS", 8)),
		CertStreamMaxCandidates: int(envInt64("CERTSTREAM_MAX_CANDIDATES", 25)),
		CertStreamMaxGateways:   int(envInt64("CERTSTREAM_MAX_GATEWAYS", 8)),
		NRDMaxPerFeed:           int(envInt64("NRD_MAX_PER_FEED", 20)),
		ScannerMaxItems:         int(envInt64("SCANNER_MAX_ITEMS", 20)),

		CDPURL:              env("HUNTER_CDP_URL", "http://127.0.0.1:9333"),
		BrowserTimeout:      envDuration("HUNTER_BROWSER_TIMEOUT", 35*time.Second),
		EmailDomain:         env("HUNTER_EMAIL_DOMAIN", ""),
		IMAPHost:            env("HUNTER_IMAP_HOST", "imap.gmail.com"),
		IMAPPort:            int(envInt64("HUNTER_IMAP_PORT", 993)),
		IMAPUser:            env("HUNTER_IMAP_USER", ""),
		IMAPPass:            env("HUNTER_IMAP_PASS", ""),
		IMAPFolder:          env("HUNTER_IMAP_FOLDER", "INBOX"),
		IMAPSpamFolder:      env("HUNTER_IMAP_SPAM_FOLDER", "[Gmail]/Spam"),
		AgentEnabled:        envBool("HUNTER_AGENT_ENABLED", true),
		AgentInterval:       envDuration("HUNTER_AGENT_INTERVAL", 10*time.Minute),
		AgentMaxTurns:       int(envInt64("HUNTER_AGENT_MAX_TURNS", 40)),
		AgentRepairAttempts: int(envInt64("HUNTER_AGENT_REPAIR_ATTEMPTS", 3)),
		AgentSeeds:          envList("HUNTER_AGENT_SEEDS", "packet.ai"),
		PoolMinDailyTokens:  envInt64("HUNTER_POOL_MIN_DAILY_TOKENS", 500_000_000),
		PoolMaxDailyTokens:  envInt64("HUNTER_POOL_MAX_DAILY_TOKENS", 1_000_000_000),

		AutoAcquire:     envBool("HUNTER_AUTO_ACQUIRE", true),
		AcquireInterval: envDuration("HUNTER_ACQUIRE_INTERVAL", 30*time.Minute),
		SystemDuoURL:    env("HUNTER_SYSTEMDUO_URL", "https://app.vllm-sr.ai"),

		LinuxDoFeedURL:     env("LINUXDO_FEED_URL", "https://linux.do/c/welfare/36.rss"),
		LinuxDoFallbackURL: env("LINUXDO_FALLBACK_URL", "https://linux.do/latest.rss"),
		LinuxDoCookie:      env("LINUXDO_COOKIE", ""),
		LinuxDoAPIKey:      env("LINUXDO_API_KEY", ""),
		LinuxDoAPIUsername: env("LINUXDO_API_USERNAME", ""),
		LinuxDoInterval:    envDuration("LINUXDO_INTERVAL", 90*time.Second),
		LinuxDoExtraFeeds: envList("LINUXDO_EXTRA_FEEDS",
			"https://linux.do/c/14.rss,https://linux.do/c/4.rss,https://linux.do/c/34.rss,https://linux.do/c/98.rss"),
		LinuxDoExtraInt: envDuration("LINUXDO_EXTRA_INTERVAL", 10*time.Minute),

		NodeLocNodes:    envList("NODELOC_NODES", "baipiao,deal-hunter,lottery"),
		NodeLocInterval: envDuration("NODELOC_INTERVAL", 90*time.Second),

		TelegramChannels: envList("TELEGRAM_CHANNELS", "linux_do_channel,linuxdo_tg"),
		TelegramInterval: envDuration("TELEGRAM_INTERVAL", 60*time.Second),

		GitHubToken: env("GITHUB_TOKEN", ""),
		GitHubQueries: envList("GITHUB_QUERIES",
			"topic:free-tokens,topic:free-api-key,free llm api in:name,free api key in:name,free llm token in:description"),
		GitHubWatchRepos: envList("GITHUB_WATCH_REPOS",
			"kirito8/free-newapi,QHSsss/charity_site_bookmark,zll66801/free-ai-tokens,open-free-llm-api/awesome-freellm-apis,happyyboxx/free-llm-atlas,mnfst/awesome-free-llm-apis,BerriAI/litellm,models.dev"),
		GitHubInterval:  envDuration("GITHUB_INTERVAL", 30*time.Minute),
		LiteLLMURL:      env("LITELLM_PRICES_URL", "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"),
		LiteLLMInterval: envDuration("LITELLM_INTERVAL", time.Hour),

		CatalogURLs: envList("CATALOG_URLS",
			"https://openrouter.ai/api/v1/models,https://ai-gateway.vercel.sh/v1/models,https://api.kilo.ai/api/gateway/models,https://opencode.ai/zen/v1/models,https://api.llm7.io/v1/models,https://api.bypassed.sh/v1/models"),
		CatalogInterval: envDuration("CATALOG_INTERVAL", 15*time.Minute),
		BypassedAPIKey:  env("BYPASSED_API_KEY", ""),

		RSSFeeds:        envList("RSS_FEEDS", ""),
		RSSInterval:     envDuration("RSS_INTERVAL", 5*time.Minute),
		RedditSubs:      envList("REDDIT_SUBS", "DeepSeek,openclaw,better_claw,scrimba"),
		RedditURLFormat: env("REDDIT_URL_FORMAT", "https://api.pullpush.io/reddit/search/submission/?subreddit=%s&size=15"),
		RedditInterval:  envDuration("REDDIT_INTERVAL", 15*time.Minute),

		URLScanQueries: envList("URLSCAN_QUERIES",
			"OPENAI_BASE_URL,ANTHROPIC_BASE_URL,api/v1/models,OpenAI Compatible,One API"),
		URLScanAPIKey:   env("URLSCAN_API_KEY", ""),
		URLScanInterval: envDuration("URLSCAN_INTERVAL", 30*time.Minute),

		ShodanAPIKey:    env("SHODAN_API_KEY", ""),
		ShodanQueries:   envList("SHODAN_QUERIES", "http.title:\"One API\",\"new-api\",\"veloera\",http.title:\"Open WebUI\""),
		CensysAPIID:     env("CENSYS_API_ID", ""),
		CensysAPISecret: env("CENSYS_API_SECRET", ""),
		CensysQueries:   envList("CENSYS_QUERIES", "services.http.response.html:\"new-api\""),
		FOFAEmail:       env("FOFA_EMAIL", ""),
		FOFAKey:         env("FOFA_KEY", ""),
		FOFAQueries:     envList("FOFA_QUERIES", "body=\"new-api\""),
		ScannerInterval: envDuration("SCANNER_INTERVAL", 30*time.Minute),

		EnableCertStream:   envBool("ENABLE_CERTSTREAM", true),
		CertStreamURL:      env("CERTSTREAM_URL", "wss://certstream.calidog.io/"),
		CertStreamSeconds:  envDuration("CERTSTREAM_SECONDS", 8*time.Second),
		CertStreamInterval: envDuration("CERTSTREAM_INTERVAL", 30*time.Minute),
		NRDFeeds:           envList("NRD_FEEDS", ""),
		NRDInterval:        envDuration("NRD_INTERVAL", 6*time.Hour),

		TelegramBotToken: env("TELEGRAM_BOT_TOKEN", ""),
		TelegramChatID:   env("TELEGRAM_CHAT_ID", ""),
		TelegramMinScore: int(envInt64("TELEGRAM_MIN_SCORE", 65)),
		TelegramTimeout:  envDuration("TELEGRAM_TIMEOUT", 10*time.Second),
		PushInterval:     envDuration("PUSH_INTERVAL", 5*time.Second),

		AIBASEURL: env("HUNTER_AI_BASE_URL", ""),
		AIAPIKey:  env("HUNTER_AI_API_KEY", ""),
		AIModel:   env("HUNTER_AI_MODEL", ""),
	}
	c.TelegramChatIDs = splitComma(c.TelegramChatID)
	c.TelegramEnabled = c.TelegramBotToken != "" && len(c.TelegramChatIDs) > 0
	return c
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt64(k string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func envBool(k string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func envDuration(k string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d
	}
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second
	}
	return def
}

func envList(k, def string) []string {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		v = def
	}
	return splitComma(v)
}

func splitComma(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// loadDotEnv loads KEY=VALUE lines from .env without overriding the real
// environment. It intentionally uses no shell expansion.
func loadDotEnv(path string) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}
