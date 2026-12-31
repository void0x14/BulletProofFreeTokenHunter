[Türkçe](README.md) | [English](README.en.md)

# BulletProofFreeTokenHunter

Go ile yazılmış otonom ücretsiz token / kota / API anahtarı / ağ geçidi avcısı.
Forumlar, Telegram kanalları, GitHub, model katalogları, sertifika şeffaflık logları
ve tarayıcı sinyallerini toplar; aday API ağ geçitlerini canlı problar; 500M token/gün
eşiğine göre "extreme" skorlar; hesapsız ücretsiz tekliflerden gerçek API anahtarı
alıp canlı sohbet isteğiyle doğrular ve teslim eder; Telegram'a push eder; JSON API +
HTML dashboard + RSS sunar.

**Veritabanı yok.** Tüm kayıtlar düz metin `.txt` dosyalarıdır. Paylaşılan index, kilit,
append-log veya koordinasyon yoktur; her yazıcı yalnız kendi kayıt dosyasına yazar
(kaos / last-writer-wins). Her dosya atomik temp+rename ile yazılır, böylece okuyucu
yarım dosya görmez. Bozuk bir dosya yalnız kendisini kaybettirir, diğer kayıtları etkilemez.

## Hızlı Başlangıç

```bash
cp .env.example .env
go build -o bin/hunter ./cmd/hunter
./bin/hunter              # daemon + dashboard
./bin/hunter -once        # tüm kaynakları bir kez tara, doğrula, özet bas, çık
./bin/hunter -version
```

Dashboard varsayılan olarak `http://127.0.0.1:8788/` adresinde açılır.
Telegram push için `.env` içinde `TELEGRAM_BOT_TOKEN` ve `TELEGRAM_CHAT_ID` doldurulur.
Kurulum gerekmez; HTTP katmanı sistemdeki `curl` ikilisini kullanır, `curl` yoksa
`net/http`'ye düşer. GET isteği 403/503 veya 200 dönen Cloudflare interstitial
HTML'i (`cf_chl_opt` / `challenge-platform`) ile karşılaşırsa `HUNTER_CDP_URL`
(varsayılan `http://127.0.0.1:9222`) üzerindeki gerçek VoidChrome/Chrome'a bağlanır:
yalnız kendi açtığı hedef sekmeyi kullanır, sayfaya JS enjekte etmez, çerçeve ağacı
ve DOM iframe geometrisiyle (OOPIF Turnstile dahil) widget'ı bulup gerçek fare
tıklamasını 700ms'de bir tekrarlar, yerel `TamOtonomCaptchaSolver` ile birlikte
challenge'ı çözer ve sekmeyi kapatır. FlareSolverr kullanılmaz. Dashboard'daki
"Delivered API Keys" bölümü ve `GET /api/keys` çalışan anahtarları hazır kullanım
bilgisiyle verir.

Sistem `curl` gerektirir. Docker imajında hazır gelir:

```bash
docker build -t bulletproof-free-token-hunter .
docker run -d --name hunter -p 8788:8788 -v hunter-data:/data --env-file .env bulletproof-free-token-hunter
```

## Düz Metin Depo Düzeni

```
data/
  items/<source>/<id>.txt      # her sinyal ayrı JSON .txt dosyası
  gateways/<host>.txt          # her ağ geçidi ayrı JSON .txt dosyası
  outbox/<item-id>.txt         # Telegram kuyruğu (gönderilince silinir)
  state/job-<name>.txt         # iş başına key=value durum dosyası
  keys/<provider>-<hash>.txt   # teslim edilen gerçek API anahtarı kaydı
```

- `id = sha256(source + "\0" + externalID)[:12 hex]`
- Ağ geçidi dosya adı = sanitize edilmiş küçük harfli host
- Hiçbir ortak dosya, DB, kilit veya append-log yazılmaz. Aynı kayda iki yazar denk
  gelirse son rename kazanır; bozulan kayıt sadece o kaydı etkiler.
- `outbox` mesajı `attempts` artırılarak yeniden denenir; başarıda item `pushed_at`
  alır ve kuyruk dosyası silinir.

## Kaynaklar

| Kaynak | Yöntem | Varsayılan |
|---|---|---|
| Linux.do | curl-first RSS (welfare/36 + fallback + ek feedler); Cloudflare challenge varsa CDP tarayıcı (`HUNTER_CDP_URL`), opsiyonel `LINUXDO_COOKIE` / `LINUXDO_API_KEY+USERNAME` | 90s / ek 10m |
| NodeLoc | JSON API `topics?node=...` + yeni konularda detay cap 8 | 90s |
| Telegram | `t.me/s/<kanal>` HTML parse | 60s |
| Kataloglar | OpenRouter, Vercel AI Gateway, Kilo, OpenCode Zen, LLM7, bypassed.sh | 15m |
| LiteLLM | `model_prices_and_context_window.json` sıfır maliyetli chat modelleri | 1h |
| GitHub | repo arama + watch repolarda commit/PR/release eventleri | 30m |
| Reddit | PullPush kamu arşivi (`api.pullpush.io`, son 365 gün, `REDDIT_URL_FORMAT` ile değiştirilebilir); Reddit'in kendi JSON ucu 403 verir | 15m |
| RSS | `RSS_FEEDS` ile özel akışlar | 5m |
| URLScan | `urlscan.io` search (opsiyonel anahtar) | 30m |
| Shodan/Censys/FOFA | anahtar varsa host search | 30m |
| CertStream | `wss://certstream.calidog.io/` penceresi | 30m |
| NRD | `NRD_FEEDS` yeni domain akışları | 6h |

Katalog / GitHub / tarayıcı gibi yapısal kaynaklarda `externalID` sabittir; aynı kayıt
tekrar görüldüğünde yeni dosya açılmaz, mevcut dosya güncellenir (FirstSeen korunur).

## Sinyal Çıkarımı ve Skor

- **Kod/anahtar çıkarımı:** davet/hediye/aktivasyon kodları, `sk-`, `gsk_`, `xai-`,
  `AIza`, `hf_`, `Bearer ...`, `api_key=...` biçimleri.
- **Kota ayrıştırma:** `M/B/K`, `million/billion`, `万/亿` ve `daily/per day/每天`
  bağlamı; günlük ve toplam kota ayrı tutulur. Para bağlamı (`$`, `TL`, `元`, `USD`)
  kota sayılmaz.
- **Sürtünme:** kart, otomatik yenileme, telefon, e-posta/edu, KYC, davet, Discord,
  GitHub bağlama, fiziksel kargo. `免绑卡`, `no card`, `无需邀请码` gibi olumsuzlamalar
  önce temizlenir.
- **Edinim:** `free`, `conditional`, `lottery`, `trial`, `promo`, `paid`, `unknown`.
- **Kategori:** ai, api, invite, lottery, pan, course, software, vps, cloud, domain, other.
- **Skor 0-100:** token sinyali, ücretsizlik, kota büyüklüğü, anahtar/kod varlığı,
  aday URL, katalog/kapsam, tazelik ve sürtünme cezaları.
- **Extreme:** `quota_daily >= HUNTER_MIN_DAILY_TOKENS` (500M) veya
  `quota_total >= HUNTER_MIN_TOTAL_TOKENS` (1B) → skor tabanı 85, verdict `extreme`.
- **Push uygunluğu:** extreme veya anahtar içeren veya `score >= TELEGRAM_MIN_SCORE`
  (varsayılan 65) ve verdict `noise` değil.
- **AI (opsiyonel):** `HUNTER_AI_*` doluysa orta skorlu (35-79), kota/anahtarı olmayan
  adaylar OpenAI-uyumlu bir uçla ikinci kez sınıflandırılır. Anahtar yoksa sadece kural.

## Anahtar Teslimi (`acquire`)

`acquire` işi (varsayılan `HUNTER_AUTO_ACQUIRE=true`, 30m) yalnız ilan toplamakla
kalmaz, gerçek anahtarı teslim eder:

1. **System Duo / vLLM Semantic Router (`app.vllm-sr.ai`)**: hesap, kart veya davet
   gerekmez. `POST /api/keys/challenge` ile taze PoW challenge alınır,
   `sha256(challenge + ":" + nonce)` en az `difficulty` baş sıfır bit üretecek nonce
   Go içinde çözülür, `POST /api/keys` ile anahtar alınır. Anahtar önce diske yazılır
   (`keys/vllm-sr-*.txt`), sonra `POST /v1/chat/completions` ile canlı doğrulanır;
   `vllm-sr/mobius-1-flash`, `vllm-sr/auto`, `vllm-sr/mobius-1` sırayla denenir,
   HTTP 200 veren model kaydedilir ve teslim edilir. Çalışan doğrulanmış anahtar varsa yeni anahtar yaratılmaz
   (IP kotası yakılmaz); anahtar günde bir kez tazelenir.
2. **İlanlarda paylaşılan anahtarlar**: sinyalin `base_url`i ve `keys` alanındaki
   adaylar `GET /models` + canlı `chat/completions` ile sınanır; yalnız HTTP 200
   sohbet yanıtı veren anahtar teslim edilir, başarısızlar `invalid` olarak işaretlenir.
3. Teslim edilen anahtar `GET /api/keys`, dashboard ve (etkinse) Telegram push ile
   base URL, model, ortam değişkeni ve `curl` örneğiyle birlikte verilir.

## Ağ Geçidi Doğrulama

Metinde bulunan `/v1`, `/api/v1`, `/v1beta`, `chat/completions`, `models` gibi API
tabanları ve katalog tabanları `BaseURL + "/models" / "/v1/models" / "/api/v1/models"`
ile sırayla problanır:

1. Yetkisiz `GET .../models` → 200 ve model JSON'u ise `open` (`no_auth=true`).
2. 401/403 → ağaçtaki aday anahtarlar `Authorization: Bearer ...` ile denenir;
   başarılıysa `key_valid`, değilse `auth_required`.
3. Cloudflare/HTML/429/5xx → `blocked`; ulaşılamıyor → `error`; diğer → `dead`.
4. Model listesi ayrıştırılır; `pricing=0`, `isFree`, `:free`, `stealth` gibi
   işaretlerle `free_models` çıkarılır. Açık veya key-valid ağ geçitleri `gateway`
   kaynağıyla sinyal üretir; free model sayısı skora eklenir.

Her ağ geçidi `verify_interval` sonrası yeniden denenir; geçici hatalar 30 dakikada
tekrar denenir.

## HTTP Arayüzü

| Metot | Yol | Açıklama |
|---|---|---|
| GET | `/` | Dashboard (20s otomatik yenileme, arama/filtre) |
| GET | `/healthz` | Sağlık |
| GET | `/api/items` | Filtre: `source, verdict, kind, category, provider, extreme=1, min_score, pushed=0|1, q, limit, offset` |
| GET | `/api/items/{id}` | Tek sinyal |
| GET | `/api/gateways` | Filtre: `status, free=1`; açık ağ geçitleri önce |
| GET | `/api/keys` | Teslim edilen çalışan anahtarlar (+ `ready`: env, openai, anthropic, curl); `status=`, `all=1`, `format=env` |
| GET | `/api/stats` | Sayımlar + `state/job-*.txt` özeti |
| GET | `/api/states` | İş durum dosyaları |
| GET | `/rss.xml` | Son 80 sinyal (API anahtarları RSS'e sızmaz) |
| POST | `/api/collect?job=<ad\|all>&sync=1` | Admin token ile manuel toplama |
| POST | `/api/acquire?sync=1` | Admin token ile anahtar teslimini hemen çalıştır |
| POST | `/api/push/flush` | Admin token ile kuyruğu hemen gönder |

Admin uçları `HUNTER_ADMIN_TOKEN` boşsa kapalıdır; `X-Admin-Token` veya
`Authorization: Bearer <token>` kabul edilir. `GET /api/items` anahtarları içerir,
bu yüzden dashboard'u internete açarken admin token ve/veya ters proxy arkasına alın.

## Yapılandırma

Tüm ayarlar ortam değişkeni veya `.env` ile verilir; tam liste `.env.example` içinde.
Öne çıkanlar:

- `HUNTER_DATA_DIR` (varsayılan `./data`), `HUNTER_LISTEN` (`127.0.0.1:8788`)
- `HUNTER_MIN_DAILY_TOKENS` (500000000), `HUNTER_MIN_TOTAL_TOKENS` (1000000000)
- `HUNTER_MAX_PROBES_PER_RUN` (15), `HUNTER_VERIFY_INTERVAL` (6h), `HUNTER_VERIFY_TICK` (30s)
- `HUNTER_CDP_URL` (`http://127.0.0.1:9222`), `HUNTER_BROWSER_TIMEOUT` (35s), `HUNTER_HTTP_TIMEOUT` (30s)
- `HUNTER_AUTO_ACQUIRE` (true), `HUNTER_ACQUIRE_INTERVAL` (30m), `HUNTER_SYSTEMDUO_URL` (`https://app.vllm-sr.ai`)
- `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_MIN_SCORE` (65)
- `GITHUB_TOKEN` (rate limit için önerilir), `BYPASSED_API_KEY`
- `LINUXDO_COOKIE` veya `LINUXDO_API_KEY` + `LINUXDO_API_USERNAME` (opsiyonel; asıl Cloudflare aşımı CDP tarayıcıdır)
- `SHODAN_API_KEY`, `CENSYS_API_ID/SECRET`, `FOFA_EMAIL/KEY`, `URLSCAN_API_KEY`
- `HUNTER_AI_BASE_URL`, `HUNTER_AI_API_KEY`, `HUNTER_AI_MODEL`

## Lisans

Bu proje uyarlanmış **uac lisansı 1.0 (0x14 Ekosistemi)** ile lisanslanmıştır; `LICENSE`
dosyasına bakın. Köken: `0x14-echo/echo` uac lisansı, bu Go avcısı için uyarlanmıştır.
