[English](README.en.md) | [Türkçe](README.md)

# BulletProofFreeTokenHunter

An autonomous free-token / quota / API-key / gateway hunter written in Go.
It collects signals from forums, Telegram channels, GitHub, model catalogs, certificate
transparency logs, and scanner sources; probes candidate API gateways live; scores
"extreme" against a 500M tokens/day threshold; obtains real API keys from no-account
free offers and verifies them with a live chat completion before delivery; pushes to
Telegram; and serves a JSON API, HTML dashboard, and RSS feed.

**No database.** Every record is a plain-text `.txt` file. There is no shared index, lock,
append log, or coordination; each writer only touches its own record file (chaos /
last-writer-wins). Each file is written atomically via temp+rename so a reader never sees
a half-written file. A corrupt file only loses itself and cannot affect other records.

## Quick Start

```bash
cp .env.example .env
go build -o bin/hunter ./cmd/hunter
./bin/hunter              # daemon + dashboard
./bin/hunter -once        # run every source once, verify, print summary, exit
./bin/hunter -version
```

The dashboard opens at `http://127.0.0.1:8788/` by default.
For Telegram pushes fill in `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` in `.env`.
Nothing else to install; the HTTP layer uses the system `curl` binary (to get past
Linux.do's 403 for Go/Node clients) and falls back to `net/http` when curl is missing.
When a GET returns 403/503 or a 200 Cloudflare interstitial HTML
(`cf_chl_opt` / `challenge-platform`), it connects to the real VoidChrome/Chrome at
`HUNTER_CDP_URL` (default `http://127.0.0.1:9333`, the isolated `google-chrome --agent` profile): it uses only a target tab it
opens itself, injects no page JS, finds the provider widget via frame tree and DOM
iframe geometry (including OOPIF Turnstile), repeats a real mouse click every 700ms,
clears the challenge together with the native `TamOtonomCaptchaSolver`, and closes
that tab. FlareSolverr is not used. The dashboard's "Delivered API Keys" panel and
`GET /api/keys` return working keys with ready-to-use details.

The system requires `curl`. The Docker image ships it:

```bash
docker build -t bulletproof-free-token-hunter .
docker run -d --name hunter -p 8788:8788 -v hunter-data:/data --env-file .env bulletproof-free-token-hunter
```

## Plain-Text Storage Layout

```
data/
  items/<source>/<id>.txt      # one JSON .txt file per signal
  gateways/<host>.txt          # one JSON .txt file per gateway
  outbox/<item-id>.txt         # Telegram queue (deleted after send)
  state/job-<name>.txt         # key=value state file per job
  keys/<provider>-<hash>.txt   # delivered real API key record
  providers/<host>.txt         # provider status, friction tier, models/capacity
  flows/<provider>.txt         # deterministic learned account/key flow
  accounts/<id>.txt            # email-created accounts (when used)
  trajectories/<run>.txt       # agent LLM/tool trajectories
```

- `id = sha256(source + "\0" + externalID)[:12 hex]`
- Gateway file stem = sanitized lowercase host
- No shared file, DB, lock, or append log is written. If two writers race on the same
  record, the last rename wins; a corrupt record only affects itself.
- The `outbox` retries messages by incrementing `attempts`; on success the item gets
  `pushed_at` and the queue file is removed.

## Sources

| Source | Method | Default |
|---|---|---|
| Linux.do | curl-first RSS (welfare/36 + fallback + extra feeds); on Cloudflare challenge uses CDP browser (`HUNTER_CDP_URL`), optional `LINUXDO_COOKIE` / `LINUXDO_API_KEY+USERNAME` | 90s / extra 10m |
| NodeLoc | JSON API `topics?node=...` + detail fetch capped at 8 new topics | 90s |
| Telegram | `t.me/s/<channel>` HTML parse | 60s |
| Catalogs | OpenRouter, Vercel AI Gateway, Kilo, OpenCode Zen, LLM7, bypassed.sh | 15m |
| LiteLLM | `model_prices_and_context_window.json` zero-cost chat models | 1h |
| GitHub | repo search + commit/PR/release events in watched repos | 30m |
| Reddit | PullPush public archive (`api.pullpush.io`, last 365 days, overridable via `REDDIT_URL_FORMAT`); Reddit's own JSON endpoint returns 403 | 15m |
| RSS | custom feeds via `RSS_FEEDS` | 5m |
| URLScan | `urlscan.io` search (optional key) | 30m |
| Shodan/Censys/FOFA | host search when keys are present | 30m |
| CertStream | `wss://certstream.calidog.io/` window | 30m |
| NRD | newly registered domain feeds via `NRD_FEEDS` | 6h |

For structured sources such as catalogs, GitHub, and scanners, `externalID` is stable;
seeing the same record again does not create a new file, it updates the existing one
while preserving FirstSeen.

## Extraction and Scoring

- **Code/key extraction:** invite/redeem/activation codes, `sk-`, `gsk_`, `xai-`,
  `AIza`, `hf_`, `Bearer ...`, `api_key=...` patterns.
- **Quota parsing:** `M/B/K`, `million/billion`, `万/亿`, and `daily/per day/每天`
  context; daily and total quotas are tracked separately. Money context (`$`, `TL`,
  `元`, `USD`) is not counted as quota.
- **Friction:** card, auto-renew, phone, email/edu, KYC, invite, Discord, GitHub auth,
  physical shipping. Negations such as `免绑卡`, `no card`, `无需邀请码` are stripped first.
- **Obtain:** `free`, `conditional`, `lottery`, `trial`, `promo`, `paid`, `unknown`.
- **Category:** ai, api, invite, lottery, pan, course, software, vps, cloud, domain, other.
- **Score 0-100:** token signal, freeness, quota size, keys/codes present, candidate URL,
  catalog/coverage, freshness, and friction penalties.
- **Extreme:** `quota_daily >= HUNTER_MIN_DAILY_TOKENS` (500M) or
  `quota_total >= HUNTER_MIN_TOTAL_TOKENS` (1B) → score floor 85, verdict `extreme`.
- **Push eligibility:** extreme, or contains a key, or `score >= TELEGRAM_MIN_SCORE`
  (default 65) with a verdict other than `noise`.
- **AI (optional):** when `HUNTER_AI_*` is configured, mid-score (35-79) candidates
  without quota/keys are re-classified through an OpenAI-compatible endpoint. Without a
  key, rule-based scoring only.

## Key Delivery (`acquire`)

The `acquire` job (default `HUNTER_AUTO_ACQUIRE=true`, every 30m) does not stop at
listing offers; it delivers a real key:

1. **System Duo / vLLM Semantic Router (`app.vllm-sr.ai`)**: no account, card, or
   invite needed. It fetches a fresh PoW challenge from `POST /api/keys/challenge`,
   solves `sha256(challenge + ":" + nonce)` for at least `difficulty` leading zero
   bits in Go, and obtains the key with `POST /api/keys`. The key is written to disk
   first (`keys/vllm-sr-*.txt`) and then verified live with
   `POST /v1/chat/completions`; `vllm-sr/mobius-1-flash`, `vllm-sr/auto`, and
   `vllm-sr/mobius-1` are tried in order, the first HTTP 200 model is stored and
   delivered. If an active verified key already exists no new key is created
   (IP quota is not burned); keys are re-checked once a day.
2. **Keys posted in signals**: candidate values in the item's `keys` plus its
   `base_url` are checked with `GET /models` + a live `chat/completions` call; only a
   key returning HTTP 200 with a chat completion is delivered, failed ones are marked
   `invalid`.
3. Delivered keys are exposed via `GET /api/keys`, the dashboard, and (when enabled)
   Telegram push with base URL, model, env variable, and a `curl` example.

## Autonomous Agent Layer (`agent`, `llmpool`, `mailbox`)

The hunter does more than collect listings: it uses existing verified keys as an **LLM
pool** to research a new provider, learns the account/key path, stores it as
deterministic steps, and then reproduces keys without an LLM.

- **LLM pool (`internal/llmpool`)**: OpenAI-compatible `chat/completions` + tool calling
  over active verified keys in the store. DeepSeek-capable keys are preferred; on
  429/5xx/timeout it rotates model variants and keys, on 401/403 it cools a key down.
- **Browser (`internal/browser`)**: connects to the `--agent` profile at
  `HUNTER_CDP_URL` (default `http://127.0.0.1:9333`) and never touches the user's 9222
  session. The agent opens its own tab and uses AX-tree + DOM geometry for
  snapshot/click/type/press/wait/get_value. On normal app pages `browser_eval` and
  `browser_fetch` run JS/fetch inside the page with profile cookies; on Cloudflare
  challenge pages no JS is injected and Turnstile gets a real mouse click
  (`solve_turnstile`). Because the profile can carry GitHub/Google sessions, OAuth signup
  (e.g. GitHub) can be completed in one click. Start the isolated agent browser with
  `google-chrome --agent` (desktop shortcut `VoidChrome Agent (:14)` or
  `voidchrome-agent-show`).
- **Mailbox (`internal/mailbox`)**: catch-all `HUNTER_EMAIL_DOMAIN` aliases are read
  through IMAP (`HUNTER_IMAP_*`, INBOX + spam) and verification links/codes are parsed.
  `gmail_alias_create` is only for sites that accept `gmail.com`; `matamail_create`
  creates a temporary `@haomail.us` mailbox through `matamail.com`.
- **Chinese provider whitelists**: New API/One API sites in China commonly whitelist only
  Chinese mailbox domains (`qq.com`, `163.com`, `126.com`, `foxmail.com`, ...). When
  `operationsex.ninja` is rejected, switching to Gmail is wrong; the agent first tries an
  available OAuth signup (GitHub/Google/QQ) and otherwise uses an accepted Chinese
  mailbox domain.
- **Deterministic flow (`save_flow` / `ExecuteFlow`)**: the LLM writes the learned steps to
  `flows/<provider>.txt`. Supported ops: `navigate`, `wait`, `click` (`optional: true`
  ignores a missing element), `type`, `press_key`, `email_wait`, `gmail_alias_create`,
  `matamail_create`, `solve_turnstile`, `read_value`, `http` (`in_page: true` runs fetch
  in the page with profile cookies; `post_pow: true` adds fresh
  `X-Pow-Token`/`X-Pow-Nonce`; `{turnstile}` in the URL is replaced with the live token),
  `eval` (`expr`, `save_as`, `json_path`), `solve_pow`, `assert_text`, `get_value`.
  Variables: `{{email}}`, `{{password}}`, `{{run_id}}`, `{{username}}`.
- **Live verification and repair**: `report_done` never saves a key without verifying it
  with a real `chat/completions` request. `Runner.Run` validates the learned flow once by
  executing it deterministically; if it breaks, the error and flow JSON are fed back to
  the LLM in `repairFlow` (up to `HUNTER_AGENT_REPAIR_ATTEMPTS`). If the LLM pool gets
  401/403 for a key it marks that key `invalid`; the next agent turn re-runs the flow for
  a provider without an active key and repairs it if needed. If repair fails the provider
  is marked `broken` / `manual_required` / `hostile`.
- **Capacity pool**: while total daily capacity is below `HUNTER_POOL_MIN_DAILY_TOKENS`
  (500M) and a provider reports `daily_tokens_per_key`, the flow is executed to grow the
  pool, capped at `HUNTER_POOL_MAX_DAILY_TOKENS` (1B). If one key already covers the
  target no extra keys are opened. IP/HWID/device binding marks the provider
  `aggressiveness=ip|hwid|hostile`.

## Gateway Verification

API bases found in text (`/v1`, `/api/v1`, `/v1beta`, `chat/completions`, `models`) and
catalog bases are probed in order against `BaseURL + "/models" / "/v1/models" / "/api/v1/models"`:

1. Unauthenticated `GET .../models` → if 200 and model JSON, `open` (`no_auth=true`).
2. 401/403 → candidate keys from the item are tried with `Authorization: Bearer ...`;
   success gives `key_valid`, otherwise `auth_required`.
3. Cloudflare/HTML/429/5xx → `blocked`; unreachable → `error`; otherwise `dead`.
4. The model list is parsed; `pricing=0`, `isFree`, `:free`, `stealth` signals produce
   `free_models`. Open or key-valid gateways emit a `gateway` source signal; free model
   count contributes to the score.

Each gateway is re-checked after `verify_interval`; transient failures retry in 30 minutes.

## HTTP Interface

| Method | Path | Description |
|---|---|---|
| GET | `/` | Dashboard (20s auto-refresh, search/filter) |
| GET | `/healthz` | Health check |
| GET | `/api/items` | Filters: `source, verdict, kind, category, provider, extreme=1, min_score, pushed=0|1, q, limit, offset` |
| GET | `/api/items/{id}` | Single signal |
| GET | `/api/gateways` | Filters: `status, free=1`; working gateways first |
| GET | `/api/keys` | Delivered working keys (+ `ready`: env, openai, anthropic, curl); `status=`, `all=1`, `format=env` |
| GET | `/api/providers` | Provider statuses, friction tiers, capacity and learned flow summaries |
| GET | `/api/flows` | Deterministic account/key flows |
| GET | `/api/stats` | Counters + `state/job-*.txt` summary |
| GET | `/api/states` | Job state files |
| GET | `/rss.xml` | Latest 80 signals (API keys never leak into RSS) |
| POST | `/api/collect?job=<name\|all>&sync=1` | Manual collection with admin token |
| POST | `/api/acquire?sync=1` | Run key delivery immediately with admin token |
| POST | `/api/push/flush` | Flush the queue immediately with admin token |

Admin endpoints are disabled when `HUNTER_ADMIN_TOKEN` is empty; they accept
`X-Admin-Token` or `Authorization: Bearer <token>`. `GET /api/items` includes keys, so
put the dashboard behind admin token and/or a reverse proxy before exposing it publicly.

## Configuration

Every setting comes from environment variables or `.env`; the full list is in
`.env.example`. Highlights:

- `HUNTER_DATA_DIR` (default `./data`), `HUNTER_LISTEN` (`127.0.0.1:8788`)
- `HUNTER_MIN_DAILY_TOKENS` (500000000), `HUNTER_MIN_TOTAL_TOKENS` (1000000000)
- `HUNTER_MAX_PROBES_PER_RUN` (15), `HUNTER_VERIFY_INTERVAL` (6h), `HUNTER_VERIFY_TICK` (30s)
- `HUNTER_CDP_URL` (`http://127.0.0.1:9333`), `HUNTER_BROWSER_TIMEOUT` (35s), `HUNTER_HTTP_TIMEOUT` (30s)
- `HUNTER_AGENT_ENABLED` (true), `HUNTER_AGENT_SEEDS` (`packet.ai`), `HUNTER_AGENT_INTERVAL` (10m), `HUNTER_AGENT_MAX_TURNS` (50), `HUNTER_AGENT_REPAIR_ATTEMPTS` (3)
- `HUNTER_EMAIL_DOMAIN`, `HUNTER_IMAP_HOST/PORT/USER/PASS/FOLDER/SPAM_FOLDER`
- `HUNTER_POOL_MIN_DAILY_TOKENS` (500000000), `HUNTER_POOL_MAX_DAILY_TOKENS` (1000000000)
- `HUNTER_AUTO_ACQUIRE` (true), `HUNTER_ACQUIRE_INTERVAL` (30m), `HUNTER_SYSTEMDUO_URL` (`https://app.vllm-sr.ai`)
- `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_MIN_SCORE` (65)
- `GITHUB_TOKEN` (recommended for rate limits), `BYPASSED_API_KEY`
- `LINUXDO_COOKIE` or `LINUXDO_API_KEY` + `LINUXDO_API_USERNAME` (optional; the main Cloudflare bypass is the CDP browser)
- `SHODAN_API_KEY`, `CENSYS_API_ID/SECRET`, `FOFA_EMAIL/KEY`, `URLSCAN_API_KEY`
- `HUNTER_AI_BASE_URL`, `HUNTER_AI_API_KEY`, `HUNTER_AI_MODEL`

## License

This project is licensed under the adapted **uac license 1.0 (0x14 Ecosystem)**; see
`LICENSE`. Origin: `0x14-echo/echo` uac license, adapted for this Go hunter.
