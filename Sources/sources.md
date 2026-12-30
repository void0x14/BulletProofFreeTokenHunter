### Chinese "AI Freebie / Deal Hunter" Forums and Telegram Bots

* **NodeLoc (Free Resources & Monitor):** [nodeloc.com/n/baipiao](https://nodeloc.com/n/baipiao) (Turkish UI: [nodeloc.com/tr/n/baipiao](https://nodeloc.com/tr/n/baipiao)) and automated deal feed [nodeloc.com/feeds/17](https://nodeloc.com/feeds/17).
* **LINUX DO Forum:** Direct thread link `linux.do/t/topic/3188340`.
* **Instant Telegram Alert Channels:** **`@linux_do_channel`** (`t.me/s/linux_do_channel`) and **`@linuxdo_tg`** (`t.me/s/linuxdo_tg`), which push new free API threads from the forum straight to Telegram within seconds. People just watch these channels instead of scrolling the forum.

### Sites' Own Announcements and Model Endpoints

* **Discord**
* **X (Twitter)**
* **Free Catalog Check (`GET /v1/models`):** Calling `api.bypassed.sh/v1/models` costs zero credits. Hunters poll this endpoint periodically with their API key to immediately catch new models tagged with `-free` or `:free`.

### YouTube Channels and Any Other Video Platforms

* **Fast video/recap hunters:** Channels compiling fresh free-tier APIs (for example `@BuildWithAI14`, which popped up in search posting daily free token videos) — these usually lag about 1 day behind Discord/X announcements.

## GitHub Side

* **Live Relay / Free Token Tags on GitHub:**
* [github.com/topics/free-tokens](https://github.com/topics/free-tokens) and [github.com/topics/free-api-key](https://github.com/topics/free-api-key) — up-to-date lists of relays (like AgentRouter, AnyRouter, CUN.AI, VSLLM) handing out free credits via signup bonuses and daily check-ins.
* [github.com/kirito8/free-newapi](https://github.com/kirito8/free-newapi) — directory of free `new-api` relay stations (Claude/GPT/GLM/DeepSeek/Gemini/Qwen access via daily check-in).
* [github.com/QHSsss/charity_site_bookmark](https://github.com/QHSsss/charity_site_bookmark) — bookmark pool of free *公益站* (charity relay) sites.
* [github.com/zll66801/free-ai-tokens](https://github.com/zll66801/free-ai-tokens) — daily free API quotas + speed test tool.

### Live Trackers Running Daily Auto-Probes

Static lists die in days; these automatically probe the APIs with scripts and keep only the ones that actually work:

* **`freellm.net` & [github.com/open-free-llm-api/awesome-freellm-apis](https://github.com/open-free-llm-api/awesome-freellm-apis)** — syncs 250+ free LLM APIs across 21 providers daily and auto-tests every 3 days (updated `2026-12-28`). Also has sibling repos `open-free-llm-api/free-llm-models` and `free-llm-models-python` for querying from the terminal/Python.
* **[github.com/happyyboxx/free-llm-atlas](https://github.com/happyyboxx/free-llm-atlas)** — daily auto-probing atlas covering 46+ platforms, exporting straight into **Hermes, LiteLLM, Portkey, and Open WebUI** YAML configs (`providers.json`).
* **[github.com/mnfst/awesome-free-llm-apis](https://github.com/mnfst/awesome-free-llm-apis)** (16k+ stars) — lists only OpenAI-compatible providers with a *permanent free tier*, filtering out trial credits to keep the list clean.
* **[freetokenbox.com/en/](https://freetokenbox.com/en/)** — independent directory tracking no-card free AI tokens and quota changes as a dated changelog.
* **[github.com/raullenchai/free-llm-api-resources](https://github.com/raullenchai/free-llm-api-resources)** and **[github.com/tiennm99/cheahjs-free-llm-api-resources](https://github.com/tiennm99/cheahjs-free-llm-api-resources)** — aggregated lists of platforms offering signup/trial credits ($1–$30) alongside permanent free tiers (Baseten, Modal, Scaleway, Alibaba Model Studio, etc.).

### Reddit (More subreddits will be added)

* **Reddit:** `r/DeepSeek`, `r/openclaw`, `r/better_claw`, `r/scrimba`.
* **Direct CLI / Gateway Catalogs:** **OpenCode Zen**, **Kilo Gateway** (`kilo` 200 req/hr/IP free), **LLM7.io**, and **OVHcloud AI Endpoints** — their own model lists (`GET /v1/models`) rotate promotional free models constantly.

### Certificate Transparency (Certstream / `crt.sh`) — *One of the Earliest Signals*

Anyone launching a new `api.<domain>/v1` has to get a TLS certificate for HTTPS.
That turns certificate issuance directly into a discovery feed.

* Listen to `wss://certstream.calidog.io/` (or the `crt.sh` API).
* **Target patterns:** `api.*` + hot TLDs (`.ai`, `.sh`, `.dev`, `.lol`, `.run`, `.cloud`, `.gg`, `.chat`) and/or subdomains/CNs containing `router`, `gateway`, `inference`, `llm`, `proxy`, `token`, `chat`, `model`, `abliterated`, `unlocked`, `deepseek`, `glm`, `kimi`.
* **Target patterns are strictly for pre-filtering and speed — when they aren't enough and demand is even higher, go straight into every single certificate domain and check what the hell it actually is.**

### Internet Scanner Fingerprints (Shodan / Censys / FOFA / `urlscan.io` and Your Own Custom Engine)

Almost every new gateway reuses the same off-the-shelf stacks and auth/payment providers.

* **Off-the-shelf backend fingerprints:** default response header/body/title signatures for `new-api`, `one-api`, `veloera`, `litellm`, `vLLM`, `SGLang` + any other fingerprints spotted out in the wild.
* **`urlscan.io` live stream:** newly scanned pages containing `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `api.*/v1`, `OpenAI Compatible`, `Cline` + `OpenCode` setup guides, or recurring SaaS auth/payment footprints like **Clerk / Polar / Cryptomus / NOWPayments**.
* **Output:** Domain → auto `/v1/models` check → if the response carries `free`, `-free`, `:free`, `unlocked`, `abliterated`, or `uncensored`, push it straight into a separate queue.

### Newly Registered Domains (NRD / Zonefiles)

* **Filter daily NRD feeds (`.ai`, `.sh`, `.dev`, `.lol`, `.cloud` zone diffs) by keyword, and the instant an A/AAAA record drops, run `api.` subdomain brute-force / `/v1/models` probes. Catches closed betas and early launches before they ever hit social media.**

### Client / Aggregator Registry PRs (*Before Launch*)

Most new providers open PRs to open-source clients and catalogs **right before** announcing on X so users can plug in with one click:

* Watch **new PRs and commits** straight off the GitHub Events API / webhooks: `models.dev` (OpenCode ecosystem), `BerriAI/litellm` (`model_prices_and_context_window.json`), `anomalyco/opencode`, `cline/cline`, `LibreChat`, `LobeChat`, `CherryHQ/cherry-studio`, `SillyTavern`.
* Likewise, running **GitHub Code Search** on recent commits for `api.*/v1` + `BYPASSED` / `OPENCODE` / `BASE_URL` catches fresh endpoints developers just dropped into docs or configs.

### Gateway Catalog Diffs (Price = `0` & Stealth Model Hunting)

Pull `/v1/models` and `/api/v1/models` JSON every 10–30 minutes across every domain your crawler finds (plus major networks like **OpenRouter**, **Vercel AI Gateway**, **OpenCode Zen**, **Kilo**) and **diff** it:

* `pricing.prompt == "0"` or `completion == "0"`, newly added `:free` / `-free` / `stealth` / `alpha` / `preview` / `trial` IDs,
* Endpoints returning HTTP `200` with no auth required, or unlocking behind just email/Discord verification.
