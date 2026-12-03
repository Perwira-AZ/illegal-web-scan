<img src="assets/icon.svg" width="64" height="64" alt="">

# Radar (`illegal-web`)

Passive discovery, verification, and submission preparation tool for the **IMPHNEN Hackathon Berantas Web Ilegal di Indo** (5 Dec 2026). New contributors and operators should start with [docs/ONBOARDING.md](docs/ONBOARDING.md); original architecture and rule-weight background live in [docs/DESIGN.md](docs/DESIGN.md).

## Key Guarantees
- **Hard Rp 500,000 budget cap** enforced in code per provider (`gcp_vm`, `brave`, `gemini_first`, `gemini_second`, `reserve`) with 50%/80% warnings and automatic pause at 100%.
- **Approval-gated second look**: `gemini-4-hydrogen` (`thinking_level="medium"`) never runs automatically — candidates wait in the **Second-Look Pool** (`/pool`) until explicitly approved.
- **100% passive guardrails**: Stage 0 safety gate blocks webshells, admin panels, binary/dump downloads, and official roots; `urlscan.io` is strictly read-only search (never submits public scans); headless browser never clicks, submits forms, downloads files, or solves CAPTCHAs.
- **Exact hackathon deduplication**: `event_key` strips scheme/query/fragment, strips one leading `www.`, lowercases host, and preserves path case; bulk export enforces max 20 URLs per batch.

## Local Quick Start (Windows / macOS / Linux)

```powershell
# 1. Create virtualenv and install
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Optional: install Chromium for browser verification
.\.venv\Scripts\playwright.exe install chromium

# 2. Configure API keys (optional for local UI / manual intake)
Copy-Item .env.example .env

# 3. Initialize DB and load seeds (dorks, keywords, reference lists, 14 manual check types, budget caps)
.\.venv\Scripts\radar.exe init-db

# 4. Run the web UI (bound to 127.0.0.1:8080)
.\.venv\Scripts\radar.exe web

# 5. In separate terminals, run workers or one-off collectors
.\.venv\Scripts\radar.exe worker --role all
.\.venv\Scripts\radar.exe collect urlscan
.\.venv\Scripts\radar.exe collect crtsh
```

## Running Tests

```powershell
.\.venv\Scripts\pytest.exe -v
cd ctstream; go test ./...
```

## Deploying on GCP (`e2-medium`, Jakarta)
1. On your laptop, run `PROJECT_ID=<id> bash scripts/gcp-setup.sh` ([gcp-setup.sh](scripts/gcp-setup.sh)). It creates:
   - a least-privilege service account and an IAP-only firewall rule;
   - the VM, with an **automatic stop at 6 Dec 06:00 WIB**;
   - the daily snapshot schedule, which you swap in after the event.
2. On the VM, run `bash scripts/vm-bootstrap.sh` from the repo root ([vm-bootstrap.sh](scripts/vm-bootstrap.sh)). It:
   - installs Docker and Compose v2 and adds persistent swap;
   - creates the evidence folders with the right permissions;
   - generates `POSTGRES_PASSWORD`, `RADAR_VERIFIER_DB_PASSWORD` and `RADAR_INTERNAL_TOKEN` in `.env`.
3. Add your API keys to `.env`, then start with `sudo docker compose up -d --build`. The one-shot `migrate` service creates the tables and the restricted `radar_verifier` role before anything else starts. Check it with `sudo docker compose logs migrate`.
4. Access the web UI over an IAP tunnel: `gcloud compute ssh radar-vm --zone=asia-southeast2-a --tunnel-through-iap -- -L 8080:localhost:8080`.
5. Run nightly backups and download them over IAP (there's no GCS bucket): [scripts/backup.sh](scripts/backup.sh).

**Rechecking waves for existing entries.** New entries get their wave automatically. To recheck entries saved earlier (for example after the hidden-content rule changes), preview first, then apply:
```bash
sudo docker compose exec -T web radar reclassify-waves --dry-run --csv - > waves-preview.csv
sudo docker compose exec web radar reclassify-waves
```
Only pages whose illegal content is hidden in the HTML (hidden elements, or only in `<title>`/meta) go to Wave 3. A page that redirects visitors to another site is judged by where they land, so a doorway that forwards to a gambling site stays in its bulk wave. Pages the check can't decide stay where they are and are marked in the CSV.

**Rechecking auto-rejected pages.** The keyword rules may approve a page on their own but never reject one that a collector labelled or a keyword pointed at: the free DeepSeek first pass looks first, and cloaked pages go to a person. Pages rejected before this rule existed can get that look now (free first pass only; it never spends the Gemini budget):
```bash
sudo docker compose exec web radar recheck-rejected --dry-run
sudo docker compose exec web radar recheck-rejected
```
It rechecks pages rejected on their keyword score alone and cloaked pages. Pages the AI already called benign, licensed lenders and anything a reviewer rejected stay as they are.

**Harvesting hidden HTML links & visible gambling CTA buttons as new entries.** Confirmed targets (`auto_valid` and `manual_valid`) automatically extract redirect destinations (`redirect_chain` / `final_url`), hidden gambling/piracy `<a href>`/`<iframe>` links, client-side redirects (`meta refresh`, JS `location`, `atob()`), and — on confirmed gambling pages — visible Login/Daftar/Link-Alternatif CTA button links passively from saved HTML. To backfill from targets already in the DB:
```bash
sudo docker compose exec web radar harvest-hidden-links --dry-run
sudo docker compose exec web radar harvest-hidden-links
sudo docker compose exec web radar harvest-cta-links --dry-run
sudo docker compose exec web radar harvest-cta-links
```

**Wave 6 (`*.pages.dev`) & pre-submission liveness/redirect check.** Valid `*.pages.dev` targets are isolated in **Wave 6** on `/export?wave=6` (separate from Core Waves 1–3) so volatile Cloudflare Pages deployments can be rechecked and submitted separately. Liveness rechecks detect dead pages (`404`/`410`/`5xx`/Cloudflare takedowns), redirects to legal/clean sites (`redirected_clean`), and same-site pages whose illegal content disappeared (`cleaned`), without overwriting manual verdicts, and `/export` holds non-live targets back by default (with an inspect toggle). The `scheduler` automatically enqueues a priority (`priority=95`) `*.pages.dev` preflight recheck at **Fri 4 Dec 2026 15:00 WIB** (9 hours before submission opens). To preview or trigger it manually at any time:
```bash
sudo docker compose exec web radar preflight-check --dry-run
sudo docker compose exec web radar preflight-check --enqueue       # queue priority-95 *.pages.dev jobs
sudo docker compose exec web radar preflight-check --all --enqueue # all valid unsubmitted targets
```

**Container roles:**
- `verifier` loads the hostile pages. It has no API keys and uses a database role that can't change budgets, settings or reviews.
- `classifier` holds the LLM keys and runs the DeepSeek first pass and the approved Gemini second looks.
- Liveness rechecks only update whether a site is up; they never change a verdict.
