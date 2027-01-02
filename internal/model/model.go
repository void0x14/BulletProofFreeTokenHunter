package model

import "time"

// Item is a single signal discovered from a source (forum post, Telegram
// message, catalog model, certificate, scanner hit, ...). Every Item is stored
// as its own plain-text .txt file; there is no shared database and no index.
type Item struct {
	ID          string     `json:"id"`
	Source      string     `json:"source"`
	ExternalID  string     `json:"external_id"`
	URL         string     `json:"url,omitempty"`
	Title       string     `json:"title"`
	Summary     string     `json:"summary,omitempty"`
	Content     string     `json:"content,omitempty"`
	Author      string     `json:"author,omitempty"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	FirstSeenAt time.Time  `json:"first_seen_at"`
	LastSeenAt  time.Time  `json:"last_seen_at"`

	Kind     string   `json:"kind"`     // freebie, deal, opensource, news, info, catalog, gateway
	Category string   `json:"category"` // ai, api, vps, cloud, domain, invite, ...
	Obtain   string   `json:"obtain"`   // free, conditional, lottery, trial, promo, paid, unknown
	Provider string   `json:"provider,omitempty"`
	Host     string   `json:"host,omitempty"`
	BaseURL  string   `json:"base_url,omitempty"`
	Codes    []string `json:"codes,omitempty"`
	Keys     []string `json:"keys,omitempty"`
	Friction []string `json:"friction,omitempty"`
	Tags     []string `json:"tags,omitempty"`

	QuotaTotal int64  `json:"quota_total"`
	QuotaDaily int64  `json:"quota_daily"`
	QuotaText  string `json:"quota_text,omitempty"`
	RateLimit  string `json:"rate_limit,omitempty"`

	Extreme  bool       `json:"extreme"`
	Score    int        `json:"score"`
	Verdict  string     `json:"verdict"` // extreme, freebie, candidate, noise
	Reason   string     `json:"reason,omitempty"`
	PushedAt *time.Time `json:"pushed_at,omitempty"`
}

// Gateway is an API base URL tracked and probed by the verifier. It is stored
// in its own .txt file keyed by host.
type Gateway struct {
	ID          string     `json:"id"`
	BaseURL     string     `json:"base_url"`
	Host        string     `json:"host"`
	Source      string     `json:"source,omitempty"`
	SourceURL   string     `json:"source_url,omitempty"`
	Provider    string     `json:"provider,omitempty"`
	Status      string     `json:"status"` // pending, open, key_valid, auth_required, blocked, dead, error
	HTTPStatus  int        `json:"http_status"`
	NoAuth      bool       `json:"no_auth"`
	KeyValid    bool       `json:"key_valid"`
	KeyStatus   string     `json:"key_status,omitempty"` // none, invalid, valid
	Keys        []string   `json:"keys,omitempty"`       // candidate keys to test (local only)
	Models      []string   `json:"models,omitempty"`
	FreeModels  []string   `json:"free_models,omitempty"`
	ModelsCount int        `json:"models_count"`
	FreeCount   int        `json:"free_count"`
	LatencyMS   int64      `json:"latency_ms"`
	LastError   string     `json:"last_error,omitempty"`
	FirstSeenAt time.Time  `json:"first_seen_at"`
	CheckedAt   *time.Time `json:"checked_at,omitempty"`
	NextCheckAt time.Time  `json:"next_check_at"`
}

// ProbeResult is what the verifier learns about a gateway.
type ProbeResult struct {
	BaseURL     string
	Host        string
	Status      string
	HTTPStatus  int
	NoAuth      bool
	KeyValid    bool
	KeyStatus   string
	Models      []string
	FreeModels  []string
	ModelsCount int
	FreeCount   int
	LatencyMS   int64
	LastError   string
	Endpoint    string
	ContentType string
}

// PushMessage is a queued Telegram notification.
type PushMessage struct {
	Key       string    `json:"key"`
	ItemID    string    `json:"item_id"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
	Attempts  int       `json:"attempts"`
	LastError string    `json:"last_error,omitempty"`
}

// Key is a real, obtained API key delivered to the user. It is stored as its
// own plain-text .txt file under data/keys; no database and no index.
type Key struct {
	ID               string     `json:"id"`
	Provider         string     `json:"provider"`
	Label            string     `json:"label,omitempty"`
	BaseURL          string     `json:"base_url"`
	Key              string     `json:"key"`
	Model            string     `json:"model,omitempty"`
	Models           []string   `json:"models,omitempty"`
	EnvKey           string     `json:"env_key,omitempty"`
	AnthropicBaseURL string     `json:"anthropic_base_url,omitempty"`
	Limits           string     `json:"limits,omitempty"`
	Source           string     `json:"source,omitempty"`
	SourceItemID     string     `json:"source_item_id,omitempty"`
	SourceURL        string     `json:"source_url,omitempty"`
	Status           string     `json:"status"` // active, invalid, error
	Verified         bool       `json:"verified"`
	VerifyStatus     int        `json:"verify_status,omitempty"`
	VerifyModel      string     `json:"verify_model,omitempty"`
	VerifyReply      string     `json:"verify_reply,omitempty"`
	VerifyMS         int64      `json:"verify_ms,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
	UsageNote        string     `json:"usage_note,omitempty"`
	ObtainedAt       time.Time  `json:"obtained_at"`
	VerifiedAt       *time.Time `json:"verified_at,omitempty"`
	LastCheckedAt    *time.Time `json:"last_checked_at,omitempty"`
}

// Provider is a free-token/API-key provider the agent can learn and maintain.
type Provider struct {
	ID                string    `json:"id"`
	Name              string    `json:"name,omitempty"`
	Domains           []string  `json:"domains,omitempty"`
	BaseURL           string    `json:"base_url,omitempty"`
	SourceURL         string    `json:"source_url,omitempty"`
	SourceItemID      string    `json:"source_item_id,omitempty"`
	OfferText         string    `json:"offer_text,omitempty"`
	FrictionTier      int       `json:"friction_tier,omitempty"`
	Aggressiveness    string    `json:"aggressiveness,omitempty"` // unknown, key_limit, ip, hwid, hostile
	Status            string    `json:"status"`                   // candidate, learning, active, broken, manual_required, hostile
	Models            []string  `json:"models,omitempty"`
	DailyTokensPerKey int64     `json:"daily_tokens_per_key,omitempty"`
	CapacityDaily     int64     `json:"capacity_daily,omitempty"`
	FlowID            string    `json:"flow_id,omitempty"`
	LastError         string    `json:"last_error,omitempty"`
	Notes             string    `json:"notes,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Flow is a deterministic, learned signup/key-acquisition recipe.
type Flow struct {
	ID        string     `json:"id"`
	Provider  string     `json:"provider"`
	Version   int        `json:"version"`
	Steps     []FlowStep `json:"steps"`
	Verify    FlowVerify `json:"verify"`
	LearnedBy string     `json:"learned_by,omitempty"`
	LastError string     `json:"last_error,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type FlowStep struct {
	Op             string            `json:"op"` // navigate, wait, click, type, press_key, email_wait, http, eval, solve_pow, assert_text
	URL            string            `json:"url,omitempty"`
	Selector       string            `json:"selector,omitempty"`
	Text           string            `json:"text,omitempty"`
	Role           string            `json:"role,omitempty"`
	BackendNodeID  int               `json:"backend_node_id,omitempty"`
	X              float64           `json:"x,omitempty"`
	Y              float64           `json:"y,omitempty"`
	Value          string            `json:"value,omitempty"`
	Clear          bool              `json:"clear,omitempty"`
	Key            string            `json:"key,omitempty"`
	Method         string            `json:"method,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	SaveAs         string            `json:"save_as,omitempty"`
	JSONPath       string            `json:"json_path,omitempty"`
	ExpectStatus   int               `json:"expect_status,omitempty"`
	ExpectContains string            `json:"expect_contains,omitempty"`
	Match          string            `json:"match,omitempty"`
	TimeoutSec     int               `json:"timeout_sec,omitempty"`
	WaitMS         int               `json:"wait_ms,omitempty"`
	Challenge      string            `json:"challenge,omitempty"`
	Difficulty     int               `json:"difficulty,omitempty"`
	PostPow        bool              `json:"post_pow,omitempty"`
	Expr           string            `json:"expr,omitempty"`
	InPage         bool              `json:"in_page,omitempty"`
	Optional       bool              `json:"optional,omitempty"`
}

type FlowVerify struct {
	BaseURL string   `json:"base_url,omitempty"`
	Model   string   `json:"model,omitempty"`
	Models  []string `json:"models,omitempty"`
	KeyVar  string   `json:"key_var,omitempty"`
	Prompt  string   `json:"prompt,omitempty"`
}

// Account is one generated email-only account belonging to a provider.
type Account struct {
	ID        string    `json:"id"`
	Provider  string    `json:"provider"`
	Username  string    `json:"username,omitempty"`
	Email     string    `json:"email"`
	Password  string    `json:"password,omitempty"`
	Status    string    `json:"status"` // active, error, manual
	KeyID     string    `json:"key_id,omitempty"`
	LastError string    `json:"last_error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
