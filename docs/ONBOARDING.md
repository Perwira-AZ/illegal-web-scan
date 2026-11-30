# Radar — Engineer & Operator Onboarding

> **What this is:** A current, practical guide to **Radar** — our passive discovery, verification, and submission-prep tool for the **IMPHNEN Hackathon Berantas Web Ilegal di Indo** (submission window: **Sat 5 Dec 00:00 – Sun 6 Dec 00:00 WIB**; judging: **6–14 Dec**).
>
> For original design rationale, rule weights, and all 14 manual check definitions, see [DESIGN.md](DESIGN.md) (note: `DESIGN.md` is the pre-implementation spec; this doc reflects what is actually built and running).

---

## 1. What Radar Does (30-Second Summary)

Radar continuously discovers candidate Indonesian illegal websites (**judol / online gambling**, **pinjol ilegal**, **phishing / investment fraud / scams**, **compromised `.ac.id`/`.go.id`/legitimate sites hosting injected judol**, plus **adult & piracy**), verifies them passively from an Indonesian IP, and organizes confirmed URLs into copy-paste submission waves.

- **Auto-decided:** Clear Indonesian gambling pages, compromised sites visibly showing gambling, and clear credential-harvesting phishing pages.
- **Human-decided:** License checks (pinjol / investment), scam judgement calls, cloaked pages, bot-challenged/geo-blocked pages, and LLM/rule conflicts.
- **Never automated:** Submitting to the hackathon website (we export verified batches of 20 + single entries with ≤140-char notes and submit by hand).

---

## 2. Architecture & Data Flow

Everything runs via Docker Compose on a single GCP `e2-medium` VM in Jakarta (`asia-southeast2-a`, 2 vCPU / 4 GB RAM + 2 GB swap). PostgreSQL is both the database and the job queue (`jobs` table with `SELECT ... FOR UPDATE SKIP LOCKED` — no Redis).

```mermaid
flowchart TD
    C["Collectors: Brave, urlscan, crt.sh, Feeds, ctstream (Go), Manual Intake"] --> I["Intake & Normalizer (event_key + Stage 0 Safety Gate)"]
    I --> E["Enricher (DNS/DoH, RDAP, ASN, Platform, Reference Lists)"]
    E --> V["Verifier (Playwright Chromium: mobile_direct, desktop_direct, mobile_google)"]
    V --> R["Rules Engine (G/L/F/H/N + HTML Visibility Check)"]
    R -->|"Strong visible judol"| D["Decision Table & Wave Planner"]
    R -->|"Uncertain / non-judol / compromised"| L1["Classifier 1st Pass (DeepSeek free -> Gemini 3.8 Flash fallback)"]
    L1 -->|"Low conf / conflict / fraud"| P["Second-Look Pool (/pool — awaits human approval)"]
    P -->|"Approved"| L2["Gemini 4 Hydrogen (thinking=medium)"]
    P -->|"Declined"| D
    L1 --> D
    L2 --> D
    D -->|"auto_valid"| PV["Pivot Engine (redirects, hidden HTML links, favicons, analytics)"]
    PV --> I
    D -->|"needs_manual"| M["Manual Review Queue (/review)"]
    M -->|"manual_valid"| PV
    D --> EX["Export Waves (/export: W1/W2/W4 batches of 20, W3 singles w/ notes)"]
```

### Container Roles (`docker-compose.yml`)

| Service | Role & Security Boundary |
|---|---|
| `postgres` | PostgreSQL 16 (`targets`, `sightings`, `fetches`, `signals`, `classifications`, `reviews`, `jobs`, `pivots`, `clusters`, `budget`, etc.). |
| `migrate` | One-shot init (`radar init-db && radar apply-roles`): creates tables, loads `seeds/*.yaml`, and sets up the restricted `radar_verifier` DB role. |
| `web` | FastAPI + Jinja2 UI on `127.0.0.1:8080` (reachable only via GCP IAP SSH tunnel). Also exposes `/api/internal/sighting` (token-protected) for `ctstream`. |
| `scheduler` | APScheduler daemon that enqueues collector runs, liveness rechecks, and reference-list refreshes. |
| `collector` | Worker running `brave`, `serpapi`, `urlscan`, `crtsh`, `feeds`, `fofa`, `censys`, and `hub_expand` jobs. |
| `enricher` | Worker running passive DNS, RDAP/WHOIS, ASN, hosting-platform, and reference-list enrichment. |
| `verifier` | **Isolated browser container** (Playwright Chromium): non-root, read-only rootfs, `/tmp` tmpfs, **no `.env` / no API keys**, restricted `radar_verifier` DB role. Saves gzipped HTML + viewport JPEG screenshots to `data/evidence/`. |
| `classifier` | Holds LLM API keys. Runs DeepSeek first pass (`deepseek/deepseek-v4.1-flash:free` on SandBase, auto-fallback to `gemini-3.8-flash`) and human-approved `gemini-4-hydrogen` second looks. |
| `ctstream` | Go service streaming static-CT ("tiled") Certificate Transparency logs (Let's Encrypt) and posting keyword/brand matches to `web`. |

---

## 3. Codebase Map

| Path | Responsibility |
|---|---|
| `radar/core/` | `normalize.py` (exact hackathon `event_key` dedup + slang/Unicode normalization), `safety.py` (Stage 0 safety gate + host rate limiter), `intake.py` (sighting ingestion + job enqueue), `budget.py` (hard Rp 500k cap enforcement). |
| `radar/collectors/` | `brave.py`, `serpapi.py` (Google dorks, free monthly cap), `urlscan.py` (read-only search), `crtsh.py`, `feeds.py` (OpenPhish + URLhaus), `fofa.py` (title/favicon pivots, free cap), `censys.py` (Platform v3 PAT, free cap), `hubs.py` (heylink/linktr.ee/s.id expansion), `pivots.py` (favicon/simhash/analytics/redirect/hidden-HTML link pivots + `harvest_hidden_links_from_existing`), `dork_translator.py`. |
| `radar/verify/` | `enrich.py`, `browser.py` (httpx probe + 3 Playwright profiles), `rules.py` (explainable G/L/F/H/N scoring), `visibility.py` (visible vs. hidden-only HTML analysis + hidden link/redirect extraction), `classifier.py` (DeepSeek + Gemini), `decision.py` (decision table, second-look pool, wave assignment, `reclassify_existing_waves`), `pipeline.py`. |
| `radar/web/` | `app.py` (FastAPI routes), `export_service.py` (wave planning, 20-URL batching, write-up CSV), `templates/` (Jinja2 UI). |
| `radar/db/` | `models.py` (SQLAlchemy 2.0 ORM), `session.py`, `jobs.py` (Postgres/SQLite job queue), `roles.py` (restricted `radar_verifier` grants), `seed.py`. |
| `radar/workers/` | `runner.py` (worker loop + APScheduler cadence). |
| `radar/cli.py` | `radar` CLI entrypoint (`init-db`, `web`, `worker`, `scheduler`, `collect`, `verify-url`, `reclassify-waves`, `harvest-hidden-links`, `export-csv`). |
| `ctstream/` | Standalone Go static-CT log watcher + tests (`go test ./...`). |
| `seeds/` | YAML seeds: `dorks.yaml`, `keywords.yaml`, `reference_lists.yaml` (OJK lenders, official brands, `never_submit`, platform suffixes), `manual_check_types.yaml`. |
| `tests/` | Pytest suite covering normalization, safety gate, budget, rules, classifier, visibility/waves, hidden-link harvesting, web UI, and export. |

---

## 4. Non-Negotiable Guardrails

If you change code or operate the UI, never weaken these:

1. **Hard Rp 500,000 budget cap** (`radar/core/budget.py`): Enforced per provider (`gcp_vm`, `brave`, `gemini_first`, `gemini_second`, `reserve`). Warns at 50%/80%, auto-pauses at 100%.
2. **Stage 0 safety gate** (`radar/core/safety.py`): Webshells, admin panels, `.apk`/`.exe`/`.sql`/`.zip`/`.env` dumps, and institutional login pages are marked `do_not_fetch=True`, `do_not_submit=True`, `SENSITIVE_DO_NOT_OPEN`. **Never open them**; report privately to organizers/CSIRT.
3. **100% passive**: No scanning/exploitation, no clicking/form-filling/downloads in Playwright, no CAPTCHA solving, and **never** submit public `urlscan.io` scans (read-only search only, so other teams don't see our URLs).
4. **Content safety**: Adult-classified screenshots are deleted automatically; any `PROHIBITED_CONTENT` response purges all saved HTML/screenshots and puts the target on hold.
5. **Approval-gated paid LLM**: `gemini-4-hydrogen` never runs automatically — only after explicit approval on `/pool`.
6. **Exact dedup (`event_key`)**: Strips scheme, query, fragment, and one leading `www.`; lowercases host; **preserves path case**. Never submit bare roots of compromised `.ac.id`/`.go.id` sites (only the injected path).

---

## 5. How to Use Radar (Operator Guide)

### 5.1 Connecting to the Live Web UI (GCP VM)

The web UI is bound to `127.0.0.1:8080` on `radar-vm` (no public port). Open an IAP tunnel from your machine:

```bash
gcloud compute ssh radar-vm --zone=asia-southeast2-a --tunnel-through-iap -- -L 8080:localhost:8080
```

Then open **http://127.0.0.1:8080** in your browser.

### 5.2 Daily Operator Workflow

#### 1. Dashboard (`/`)
- Check **Total Targets**, **Auto-valid / Manual-valid**, **Ready to Export**, **Budget** bar, **Jobs queued/running**, and **Recent Collector Runs**.
- Note: *"Jobs queued"* under the Manual Review card is the background worker queue (`enrich` / `verify` / `classify`) — it is **not** waiting on you. The big number above it (`needs_manual`) is what needs human review.

#### 2. Manual Review Queue (`/review` → `/targets/{id}`)
*(Detailed Indonesian walkthrough for `/targets/{id}`, including hidden HTML / SEO poisoning / cloaking examples: [PANDUAN-REVIEW-TARGET.md](PANDUAN-REVIEW-TARGET.md).)*

Every target in `/review` has one or more **check codes** (`CLOAKING`, `BOT_CHALLENGE`, `GEO_OR_ISP_BLOCK`, `LICENSE_OJK_LENDING`, `LICENSE_INVESTMENT`, `BRAND_IMPERSONATION`, `SCAM_PATTERN`, `AMBIGUOUS_CONTENT`, `CONFLICT`, `LOW_CONFIDENCE`, `SENSITIVE_DO_NOT_OPEN`, etc.) and pre-generated **step-by-step instructions**.

How to verify a target:
1. Click a target to open `/targets/{id}`.
2. Inspect the captured **screenshots** (mobile/desktop/Google-ref), **rule signals**, **LLM verdict**, **HTML/outbound domains**, and the **Manual Instructions** box.
3. Only open the live URL yourself if the instructions call for it (e.g. `BOT_CHALLENGE`, `CLOAKING`, or `GEO_OR_ISP_BLOCK` from an Indonesian phone/home connection). **Never open** targets tagged `SENSITIVE_DO_NOT_OPEN`.
4. For `LICENSE_OJK_LENDING` / `LICENSE_INVESTMENT`, check the brand/PT name on OJK / Bappebti / Satgas PASTI portals.
5. Submit your decision:
   - **Valid (`manual_valid`)** — confirmed illegal & in scope. Set **Category**, **Judge Visible** (uncheck if the judge can't see illegal content on a direct visit), and an optional **Submission Note (≤140 chars, Indonesian)** if it needs a note for Wave 3.
   - **Reject (`manual_rejected`)** — benign, parked, dead, or false positive.
   - **Hold (`on_hold`)** — sensitive, unclear, or needs organizer clarification.
6. **Cluster shortcut:** If a target belongs to a cluster of identical white-label mirrors (same favicon/DOM simhash/analytics ID), you can approve the cluster from the target/cluster view once you've verified the template.

#### 3. Second-Look Pool (`/pool`)
Targets where the first-pass LLM had low confidence, conflicted with strong rules, or flagged uncertain fraud wait here **without spending `gemini-4-hydrogen` budget**.
- **Approve (Standard or Batch):** Sends the target to `gemini-4-hydrogen` (within the $3 / Rp 54,000 second-look cap).
- **Decline:** Skips paid LLM and routes straight to `/review` for a human decision.
- **Decide directly:** If you can already tell from the screenshot/evidence, mark it Valid/Reject/Hold right from `/pool` and save the API call.

#### 4. Manual Intake (`/intake`) & Dork Sheet (`/dorks`)
Some high-yield sources (Google dorks, Meta Ad Library, TikTok/Instagram bios, WhatsApp/Telegram spam) can't be legally/reliably scraped:
- Open `/dorks` to click pre-built Google/Bing/Yandex/DDG/Brave dork links (with date filters).
- Copy interesting URLs and paste them (one per line) into `/intake`, pick the source tag, and submit. They automatically flow through normalization, safety gate, enrichment, and verification.

#### 5. Exporting & Submitting Waves (`/export`)
Confirmed (`auto_valid` / `manual_valid`), unsubmitted targets are automatically sorted into waves:

| Wave | What's in it | How to submit |
|---|---|---|
| **Wave 1** | High duplicate-risk bulk (urlscan / public feeds / 3+ sources). Submit **first** at 00:00 WIB so other teams don't claim them first. | Bulk batches of **20 URLs** (3 s apart). |
| **Wave 2** | Medium/low duplicate-risk bulk (CT logs, Brave, hidden-link pivots, compromised paths visibly showing gambling). | Bulk batches of **20 URLs**. |
| **Wave 3** | **Single entries with ≤140-char Indonesian notes** — cloaked pages, bio-link hubs, redirectors, and pages whose illegal content is **only in hidden HTML / `<title>`/`<meta>`** (so the judge knows to check View Source / Google). | Submit **one by one** with the drafted note. |
| **Wave 4** | Adult & piracy targets (kept separate from Waves 1–3). | Bulk batches of **20 URLs**. |
| **Wave 5** | Hold (already on TrustPositif, rejected, or `do_not_submit`). | Do not submit. |

On `/export`:
1. Filter by wave, click **Create Batch** (up to 20 URLs; use the collapsible **Inspect URLs & Notes** table to spot-check).
2. Copy the URLs and paste into the hackathon portal by hand.
3. Click **Mark Submitted** so Radar never exports them again and tracks them for daily judging-window snapshots.
4. Use **Write-up CSV** (`/export/writeup.csv`) and **Import Event Statuses** after judging.

#### 6. Settings & Manual Collector Triggers (`/settings`)
View/adjust provider caps, free-tier monthly API quotas (`serpapi`, `fofa`, `censys`), IDR exchange rate, or trigger a one-off `brave`, `serpapi`, `urlscan`, `crtsh`, `feeds`, `fofa`, or `censys` run.

---

## 6. Local Development & Testing

### Setup (Windows PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\playwright.exe install chromium   # optional if running browser verification
Copy-Item .env.example .env                       # never commit .env!
.\.venv\Scripts\radar.exe init-db
.\.venv\Scripts\radar.exe web                     # http://127.0.0.1:8080 (uses local SQLite by default)
```

*(On macOS/Linux, use `.venv/bin/python`, `.venv/bin/radar`, `.venv/bin/pytest`, `.venv/bin/ruff`.)*

### Running Checks (run before every commit)
```powershell
.\.venv\Scripts\ruff.exe check radar tests
.\.venv\Scripts\pytest.exe -q
Push-Location ctstream; go test ./...; Pop-Location
```

### Useful CLI Commands (local or via `sudo docker compose exec web ...` on VM)
```bash
# Test a single URL end-to-end
radar verify-url https://example.com --no-llm

# Preview / apply Wave 3 hidden-HTML reclassification for existing targets
radar reclassify-waves --dry-run --csv - > waves-preview.csv
radar reclassify-waves

# Preview / backfill hidden HTML links & client-side redirects from saved HTML
radar harvest-hidden-links --dry-run
radar harvest-hidden-links

# Run one collector immediately
radar collect urlscan
```

### Deploying Changes to the VM
```bash
# On radar-vm:
cd ~/illegal-web-scan
git pull
sudo docker compose up -d --build
sudo docker compose ps
```
