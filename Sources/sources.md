### Çinli "AI Freebie / Fırsat Avcısı" Forumları ve Telegram Botları

* **NodeLoc (Ücretsiz Kaynaklar & Monitör):** [nodeloc.com/n/baipiao](https://nodeloc.com/n/baipiao) (Türkçe arayüzü: [nodeloc.com/tr/n/baipiao](https://nodeloc.com/tr/n/baipiao)) ve otomatik fırsat akışı [nodeloc.com/feeds/17](https://nodeloc.com/feeds/17). 
* **LINUX DO Forumu:** Doğrudan konu bağlantısı `linux.do/t/topic/3188340`.
* **Telegram Anlık Bildirim Kanalları:** Forumdaki yeni ücretsiz API konularını saniyesinde Telegram'a düşüren **`@linux_do_channel`** (`t.me/s/linux_do_channel`) ve **`@linuxdo_tg`** (`t.me/s/linuxdo_tg`) kanalları. İnsanlar forumda gezmek yerine bu kanalları takip ediyor.

### Sitelerin Kendi Duyuru ve Model Uç Noktası

* **Discord**
* **X (Twitter)**
* **Ücretsiz Katalog Kontrolü (`GET /v1/models`):** `api.bypassed.sh/v1/models` çağrısı kredi harcamaz. Avcılar ellerindeki API anahtarıyla bu uç noktayı periyodik sorgulayıp sonuna `-free` veya `:free` eklenmiş yeni modelleri anında tespit edebiliyor.

### Youtube Kanalları ve Video atan herhangi bi platformlar
* **Hızlı video/özet avcıları: Yeni free-tier API'leri derleyen kanallar (örneğin aramada çıkan @BuildWithAI14 gibi günlük free token videoları atan YouTube kanalları) — bunlar genelde Discord/X duyurusundan 1 gün sonra gelir.**

## Github Tarafı
* **GitHub'daki Canlı Relay / Ücretsiz Token Etiketleri:**
* [github.com/topics/free-tokens](https://github.com/topics/free-tokens) ve [github.com/topics/free-api-key](https://github.com/topics/free-api-key) — kayıt bonusu ve günlük check-in ile ücretsiz kredi veren (AgentRouter, AnyRouter, CUN.AI, VSLLM gibi) relay'lerin güncel listeleri.
* [github.com/kirito8/free-newapi](https://github.com/kirito8/free-newapi) — ücretsiz `new-api` aktarma istasyonları dizini (günlük check-in ile Claude/GPT/GLM/DeepSeek/Gemini/Qwen erişimi).
* [github.com/QHSsss/charity_site_bookmark](https://github.com/QHSsss/charity_site_bookmark) — ücretsiz *公益站* yer imi havuzu.
* [github.com/zll66801/free-ai-tokens](https://github.com/zll66801/free-ai-tokens) — günlük ücretsiz API kotaları + hız testi aracı.

### Günlük Otomatik Test (Auto-Probe) Yapan Canlı Takipçiler

Statik listeler günler içinde ölür; bunlar API'leri script ile otomatik yoklayıp çalışanları tutar:

* **`freellm.net` & [github.com/open-free-llm-api/awesome-freellm-apis](https://github.com/open-free-llm-api/awesome-freellm-apis)** — 21 sağlayıcıdan 250+ ücretsiz LLM API'sini günlük senkronize edip her 3 günde bir otomatik test ediyor (`2026-12-28` güncel). Terminalden/Python'dan sorgulamak için kardeş repoları `open-free-llm-api/free-llm-models` ve `free-llm-models-python` da var.
* **[github.com/happyyboxx/free-llm-atlas](https://github.com/happyyboxx/free-llm-atlas)** — 46+ platformu günlük otomatik yoklayan (probe eden) ve çıktıyı doğrudan **Hermes, LiteLLM, Portkey, Open WebUI** YAML config'ine çeviren atlas (`providers.json`).
* **[github.com/mnfst/awesome-free-llm-apis](https://github.com/mnfst/awesome-free-llm-apis)** (16k+ yıldız) — sadece kalıcı ücretsiz katmanı (*permanent free tier*) olan OpenAI-uyumlu sağlayıcıları listeler, deneme kredisini eleyerek temiz liste tutar.
* **[freetokenbox.com/en/](https://freetokenbox.com/en/)** — kart gerektirmeyen ücretsiz AI token ve kota değişikliklerini tarihli changelog olarak izleyen bağımsız dizin.
* **[github.com/raullenchai/free-llm-api-resources](https://github.com/raullenchai/free-llm-api-resources)** ve **[github.com/tiennm99/cheahjs-free-llm-api-resources](https://github.com/tiennm99/cheahjs-free-llm-api-resources)** — kalıcı free tier yanında başlangıç/deneme kredisi ($1–$30) veren platformların (Baseten, Modal, Scaleway, Alibaba Model Studio vb.) toplu listesi.

### Reddit (Subredditlerin sayısı arttırılcaktır)
* **Reddit:** `r/DeepSeek`, `r/openclaw`, `r/better_claw`, `r/scrimba`.
* **Doğrudan CLI / Gateway Katalogları:** **OpenCode Zen**, **Kilo Gateway** (`kilo` 200 req/hr/IP ücretsiz), **LLM7.io** ve **OVHcloud AI Endpoints** — bunların kendi model listeleri (`GET /v1/models`) dönemsel ücretsiz modelleri sık sık değiştirir.

### Certificate Transparency (Certstream / `crt.sh`) — *En Erken Sinyallerden biri*
Yeni bir `api.<domain>/v1` açan herkes HTTPS için TLS sertifikası almak zorunda.
Buda TLS sertifikası alanları kaynağa çevirir

* `wss://certstream.calidog.io/` akışını (veya `crt.sh` API'sini) dinle.
* **Hedef kalıplar:** `api.*` + sıcak TLD'ler (`.ai`, `.sh`, `.dev`, `.lol`, `.run`, `.cloud`, `.gg`, `.chat`) ve/veya subdomain/CN içinde `router`, `gateway`, `inference`, `llm`, `proxy`, `token`, `chat`, `model`, `abliterated`, `unlocked`, `deepseek`, `glm`, `kimi`.
* **Hedef kalıplar yalnızca ön eleme ve hız içindir, gerçekte bunlar yetmez ve ihtiyaç dahada çoksa, direkt her sertifika alanın içine girilir doğrudan ne halt olduğu kontrol edilir.**

### İnternet Tarayıcı Parmak İzleri (Shodan / Censys / FOFA / `urlscan.io` ve Custom Kendi Motorunuz)
Yeni gateway'lerin neredeyse tamamı aynı hazır iskeletleri ve ödeme/auth servislerini kullanıyor.

* **Hazır backend parmak izleri:** `new-api`, `one-api`, `veloera`, `litellm`, `vLLM`, `SGLang` default response header/body/title imzaları + sahada karşılışılan tespit edilen diğer parmak izleri de dahil edilir
* **`urlscan.io` canlı akışı:** Yeni taranan sayfalarda `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `api.*/v1`, `OpenAI Compatible`, `Cline` + `OpenCode` kurulum rehberi, ya da **Clerk / Polar / Cryptomus / NOWPayments** gibi aynı SaaS auth/ödeme izleri.
* **Çıktı:** Domain → otomatik `/v1/models` check → response'ta `free`, `-free`, `:free`, `unlocked`, `abliterated`, `uncensored` bayrağı varsa anında ayrı kuyruğa.

### Yeni Kayıt Edilen Domainler (NRD / Zonefiles)
* **Günlük NRD akışlarından (`.ai`, `.sh`, `.dev`, `.lol`, `.cloud` zone diff'leri) anahtar kelime filtresi geçirip A/AAAA kaydı düştüğü an `api.` subdomain brute-force / `/v1/models` probe çalıştırmak. Sosyal medyaya hiç düşmemiş kapalı beta/erken lansmanları bile yakalar.**

### Client / Aggregator Kayıt PR'ları (*Lansmandan Önce*)
Yeni sağlayıcıların çoğu X'te reklam yapmadan **hemen önce** kullanıcılar tek tıkla kullansın diye açık kaynak istemcilerin ve katalogların repo'larına PR açar:

* GitHub Events API / webhook ile doğrudan **yeni PR ve commit'leri** dinle: `models.dev` (OpenCode ekosistemi), `BerriAI/litellm` (`model_prices_and_context_window.json`), `anomalyco/opencode`, `cline/cline`, `LibreChat`, `LobeChat`, `CherryHQ/cherry-studio`, `SillyTavern`.
* Aynı şekilde **GitHub Code Search** üzerinde son saatlerde commit'lenen `api.*/v1` + `BYPASSED` / `OPENCODE` / `BASE_URL` gibi yeni URL kalıplarını taramak, geliştiricilerin dokümanlara veya config'lere koyduğu taze endpoint'leri yakalar.

### Gateway Katalog Diff'i (Fiyat = `0` & Stealth Model Yakalama)
Sadece kendi örümceğinle keşfettiğin tüm domainlerin (plus **OpenRouter**, **Vercel AI Gateway**, **OpenCode Zen**, **Kilo** gibi büyük ağların) `/v1/models` ve `/api/v1/models` JSON çıktısını 10–30 dakikada bir çekip **diff** alırsın:

* JSON içinde `pricing.prompt == "0"` veya `completion == "0"`, yeni eklenen `:free` / `-free` / `stealth` / `alpha` / `preview` / `trial` ID'leri,
* HTTP `200` dönüp auth istemeyen veya sadece email/Discord doğrulamayla açılan uç noktalar.
