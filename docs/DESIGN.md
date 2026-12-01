# Radar: design for automated discovery and verification of illegal websites

> **Status:** original pre-implementation design spec (28 Nov 2026). For the **current implemented architecture, codebase map, and operator guide**, start with [ONBOARDING.md](ONBOARDING.md).
> **Purpose:** find, verify and prepare submissions for the IMPHNEN *Hackathon Berantas Web Ilegal di Indo*. Submissions run **Sat 5 Dec 00:00 to Sun 6 Dec 00:00 WIB**, and judging runs until 14 Dec.
> "Radar" is a working name.

---

## 0. Decisions at a glance

| Question | Decision |
|---|---|
| Budget | **Hard cap of Rp 500,000 for everything** (about US$27.8 at Rp 18,000 per US$). The app enforces a cap for each provider, and a GCP budget alert backs it up (§13). |
| Where it runs | One GCP `e2-medium` VM in Jakarta (`asia-southeast2`) running Docker Compose. It's always on from 1 Dec 00:00 to 6 Dec 06:00 WIB, then starts for 1 h a day until 14 Dec. Development (28–30 Nov) uses the same Compose file on a laptop. |
| Storage | PostgreSQL 16 on the VM. Screenshots and HTML stay on the VM disk, and a daily `pg_dump` plus evidence archive is downloaded to the laptop. There's no GCS bucket. |
| Discovery | One collector per method in the research playbook (§4.1). A manual intake form covers sources whose terms don't allow automation. |
| Verification | Safety gate, then passive enrichment, then a headless browser with 3 visitor profiles, then an explainable rule score. Uncertain and non-gambling cases go to a Gemini first pass (`gemini-3.8-flash`, thinking `low`). Cases that need a second look wait in a **pool until a person approves them**; only then does `gemini-4-hydrogen` (thinking `medium`) run on them. A decision table sets the result. |
| Manual verification | Each record gets `verification_status = 'needs_manual'`, `manual_checks` (check codes) and `manual_instructions` (steps specific to that record). §7.2 defines 14 check types. |
| Submission | Not automated. The app exports re-verified batches of 20 ready to paste, plus a list of single entries with notes. |
| Language | Python 3.12 (assumed), with the CT log reader in Go. |

**What gets confirmed automatically and what needs a person:**

- **Automatic:**
  - Gambling pages aimed at Indonesia. Online gambling is illegal in Indonesia regardless of any offshore license.
  - Compromised sites where the gambling page appears on a direct visit.
  - Phishing pages that impersonate a brand and ask for credentials.
- **Human:**
  - Anything that needs a license lookup (pinjol, investment).
  - Judgement calls on scams.
  - Cloaked pages, and pages the VM can't load.
  - Cases where the rules and the classifier disagree.
  - Approving which pooled cases get the paid second look (§6.5.1).

### 0.1 What the tool automates and what needs a person

**Legend:**
- **Auto:** the tool does it end to end.
- **Partial:** the tool does part of it, and a person finishes or approves.
- **Manual:** a person does it, and the tool only supports them.

**Discovery**

The cost column shows the official list price, checked 28 Nov 2026, plus an estimate for the event (about 1–14 Dec) where it costs anything. "Free" means free at the volume this tool uses.

| Method | Done by | What the tool does | What a person does, and why | Cost |
|---|---|---|---|---|
| Search dorks on Brave | Auto | Runs the dork library through the Brave API within a daily query budget, then post-filters (`inurl:`, dates) | Nothing | **Paid:** US$5 per 1,000 requests, with US$5 of credit a month (about 1,000 requests); a credit card is required. **Capped at about 1,800 requests in December** (the free 1,000 plus 800 paid), so **US$4, about Rp 72,000** (§13). |
| Google dorks | Manual | Generates a dork sheet of clickable Google links, ranked by past yield | Runs them in a browser and pastes results into intake. Google's search API is closed to new customers, and scraping breaks its terms. | Free |
| Bing, Yandex, DuckDuckGo dorks | Partial | Runs them through an optional paid SERP vendor, if one is configured | Otherwise works through the dork-sheet links by hand | Manual: free. **Optional SerpApi:** free 250 searches a month; Starter US$25/month for 1,000 searches; Developer US$75/month for 5,000. **About US$25** for one month of Starter. |
| crt.sh wildcard queries | Auto | Polls every 2 h per keyword group | Nothing (crt.sh is often down, so the CT reader is the backup) | Free |
| Real-time Certificate Transparency | Auto | Self-hosted CT reader that also handles static-CT logs, matched against the keyword and brand watchlist | Approves new brand tokens learned for the watchlist | Free, as it runs on the VM |
| urlscan.io searches | Auto | Searches existing public scans hourly. **It never submits public scans.** | Nothing | Free: 1,000 searches and 10,000 result fetches a day. Paid plans start at US$5,000 a year and aren't needed. |
| urlscan pivots (favicon, hashes, analytics and chat IDs, JS paths) | Auto | Expands every new valid target | Nothing | Free, within the same quota |
| FOFA | Partial | Runs automatically if an API key is set, with a credit cap | Without a key, searches the web UI by hand and pastes results into intake | **Optional.** Free: 300 query credits a month, non-commercial use only. Personal US$25/month for 10,000 credits. Pay-as-you-go US$6 per 10,000 F Points. **About US$25.** |
| Shodan | Partial | Same as FOFA | Same as FOFA | **Optional.** Membership US$49 one-time for 100 query credits a month. Freelancer API US$69/month for 10,000 credits. **About US$49.** |
| Censys | Partial | Same as FOFA | Same as FOFA | Free account with basic visibility. Paid plans are "contact sales", so skip them. |
| PublicWWW (source-code search for template strings and analytics IDs) | Partial | Same as FOFA | Same as FOFA | **Optional.** Free: 20 searches a day in the web UI. Pro with API: US$49/day, US$79/week or US$109/month. **About US$79** for a week around the event. |
| Bio-link hubs (heylink.me, linktr.ee, lynk.id, s.id, bio.link) | Auto | Fetches the public hub page and turns each outbound link into a target | Nothing | Free |
| Meta Ad Library | Manual | Intake form, plus a list of search terms to try | Searches and pastes ad links. Automating it isn't allowed by Meta's terms. | Free |
| TikTok, Instagram and other social bios or posts | Manual | Intake form; extracts URLs and brand tokens from pasted text | Browses and pastes. These sites need a login, and their terms forbid scraping. | Free |
| YouTube spam comments | Auto | Official YouTube Data API, twice a day, within quota | Nothing | Free: 10,000 units a day, with `search.list` limited to 100 calls a day at 1 unit each |
| Public Telegram "link alternatif" channels | Partial | Reads the public channels on the list every 3 h | One-time setup of a Telegram account and API ID, and choosing which channels to follow | Free |
| Threat feeds (OpenPhish, PhishTank, URLhaus, PhishStats) | Auto | Hourly import, filtered to Indonesia-related entries | Nothing | Free. The OpenPhish community feed updates every 12 h; its premium 5-minute feed is "contact us" and isn't needed. |
| TrustPositif blocklist as pivot seeds | Partial | Imports the list and pivots from it, if a current list can be obtained | Finds a current source. There's no official bulk download. | Free |
| White-label gambling engine fingerprints | Auto | Matches the template library on every fetch | Adds a fingerprint when a new engine shows up | Free |
| Keyword and slang lexicon | Partial | Every collector and the rules use it; it learns brand tokens from valid clusters | Approves learned terms and adds new slang | Free |
| Archive indexes (Wayback CDX, Common Crawl) | Auto | Finds more injected paths on hosts already known to be compromised | Nothing | Free |
| Brand-rotation permutations (`brand88` → `brand89`, TLD swaps) | Auto | Rate-limited DNS-over-HTTPS lookups | Nothing | Free (public DNS-over-HTTPS) |

**Verification**

| Step or check | Done by | What the tool does | What a person does, and why |
|---|---|---|---|
| Safety gate (webshells, dumps, CSAM indicators) | Auto | Blocks fetching and marks `SENSITIVE_DO_NOT_OPEN` | Reports privately. The tool never opens these. |
| Enrichment (DNS, RDAP/WHOIS, ASN, hosting, reference lists) | Auto | Passive lookups | Nothing |
| Browser fetch with 3 profiles, screenshots and evidence | Auto | Playwright from the Jakarta VM | Nothing. Runs on the `e2-medium` VM, at about US$0.045 an hour while it runs. With the disk and IP, **about US$9 (Rp 162,000)** for 1–14 Dec (§13). |
| Rule score | Auto | Explainable signals G/L/F/H/N | Tunes thresholds against the labels |
| Gemini first pass (`gemini-3.8-flash`, low) | Auto | Classifies uncertain and non-gambling targets | Nothing. **Paid:** about US$0.006 a page. **Capped at US$8 (Rp 144,000)**, which is about 1,300 pages in real time, or more for backlog pages sent through Batch (§13). |
| Gemini second look (`gemini-4-hydrogen`, medium) | Partial | Pools the candidates with reasons and estimated cost, then runs the ones a person approved | **Approves or declines** each case or a group of cases. **Paid:** about US$0.019 a page, or US$0.010 through Batch, and only for approved pages. **Capped at US$3 (Rp 54,000)**, which is about 150 pages in real time or 300 through Batch. |
| Judol shown on a direct visit | Auto | `auto_valid` | Nothing |
| Phishing with clear brand impersonation and a credential form | Auto | `auto_valid` | Nothing |
| Lender on the Satgas PASTI illegal list | Auto | `auto_valid` | Nothing |
| `CLOAKING` (shows only to visitors coming from Google) | Partial | Detects it with the Google-referer profile and compares profiles | Confirms on a phone from a real Google result |
| `BOT_CHALLENGE` (Cloudflare, captcha) | Manual | Detects the challenge | Opens it on a phone. The tool never solves CAPTCHAs or evades bot checks. |
| `GEO_OR_ISP_BLOCK` | Manual | Detects that it resolves but won't load, or that it's on TrustPositif | Checks from an Indonesian home or mobile connection |
| `LICENSE_OJK_LENDING` | Partial | Fuzzy-matches the brand and company name against the OJK and Satgas lists and pre-fills evidence | Confirms on the OJK portal. Brand names are too ambiguous to auto-decide. |
| `LICENSE_INVESTMENT` | Partial | Same matching against OJK and Bappebti lists; flags fixed-return promises | Confirms the license, or that there isn't one |
| `BRAND_IMPERSONATION` (not clear-cut) | Partial | Compares against the brand's known official domains and lists what the page asks for | Confirms the official domains and rules out a real campaign site |
| `SCAM_PATTERN` (fake shops, task scams) | Manual | Collects indicators: domain age, WhatsApp-only contact, bank accounts | Decides, and looks up accounts on cekrekening.id by hand |
| `AMBIGUOUS_CONTENT` (RTP or prediction blogs, reviews) | Manual | Lists affiliate links and "daftar" buttons | Judges whether the page promotes gambling |
| `REDIRECTOR_OR_HUB` | Partial | Resolves destinations and makes each one its own target | Confirms the hub itself promotes the site |
| `QUERY_DEPENDENT` | Partial | Tries path-only variants of the URL | Decides whether to submit the host |
| `OUT_OF_SCOPE` (adult, piracy, drugs) | Manual | Holds the record | Waits for the organizers' answer on scope |
| `CONFLICT` and `LOW_CONFIDENCE` | Manual | Shows screenshots, signals and both model verdicts side by side | Decides |
| Liveness rechecks | Auto | Every 12 h, and at T−6 h and T−1 h before each wave | Nothing |

**Submission and after**

| Step | Done by | What the tool does | What a person does, and why |
|---|---|---|---|
| Wave planning and export in batches of 20 | Auto | Re-verifies, dedups and builds copy-ready batches | Nothing |
| Pasting into the event site | Manual | Records the time once a person marks a batch submitted | Pastes each batch. Scripted submission isn't confirmed as allowed. |
| 140-character notes for single submissions | Partial | Drafts the note in Indonesian | Edits it and submits singles by hand |
| Daily evidence snapshots, 6–14 Dec | Auto | Screenshots submitted URLs | Nothing |
| Importing judging results | Partial | Imports the statuses | Exports or copies them from the event dashboard |
| Private reports of sensitive finds | Manual | Lists the URLs | Reports them to the organizers and the site owner or CSIRT |

---

## 1. Goals, non-goals and constraints

**Goals**
1. Discover candidate URLs continuously. Targets are judol (online gambling), illegal online lending (pinjol ilegal), digital fraud (phishing, scams, investment fraud), and legitimate sites carrying injected judol pages.
2. Verify each candidate automatically where the evidence is decisive. Hand the rest to a person with a specific checklist.
3. Keep exactly one record per event entry, using the event's duplicate rule, so no submission is wasted on a duplicate or a malformed URL.
4. Keep evidence (screenshots, timestamps, signals) for the judging window and the top-3 write-up.
5. Produce prioritized submission waves for the 24-hour window.

**Non-goals**
- Anything that counts as hacking (§10).
- Automated submission to the event site. As far as we know it isn't permitted (§15).
- Identifying operators or tracing money.
- Adult content, piracy and drugs, until the organizers confirm they count.

**Constraints from the event rules**

| Rule | Design consequence |
|---|---|
| One entry is one link: http/https, no port, no `user:pass@`, no IP or localhost, at most 300 chars | An export gate validates every URL (§5) |
| Duplicates are compared after normalization, and the first submitter keeps the link. Subdomains count separately, and path case is kept. | `event_key` mirrors the rule exactly and is unique in the database (§5) |
| Bulk submissions take at most 20 links per batch, 3 s apart. The 140-char note is only allowed on single submissions. | The export builds batches of 20, plus a separate list of single entries with notes (§9) |
| Judges open links by hand between 6 and 14 Dec | Re-verify before submitting and snapshot daily afterwards. Prefer pages that show the content on a direct visit (§6.7). |
| The submission window is 24 hours | Harvest and verify before 5 Dec, and keep collecting fresh finds during the window (§9) |

---

## 2. Deployment: should it run on a GCP VM?

**Yes. One small VM is the right size for a two-week sprint.**

Why a VM:
- The CT log reader and the schedulers need to run around the clock, and a laptop sleeps.
- The Jakarta region gives the tool an Indonesian IP. Many judol and phishing pages only show their real content to visitors from Indonesia.
- Hostile sites are loaded from a disposable machine, away from your laptop and home IP.
- It stays simple: one `docker compose up`.

| Alternative | Verdict |
|---|---|
| Laptop only | Fine for development and the review UI. Not suitable for 24/7 collection. |
| Cloud Run jobs + Cloud Scheduler + Cloud SQL | Works, but has more moving parts and a standing Cloud SQL bill. A long-lived CT stream also fits poorly. Only worth it if the tool outlives the hackathon. |
| GKE | Overkill. |
| Residential proxies | Avoid them: their sourcing is ethically murky and they cost money. The few sites that block datacenter IPs go to the manual queue and get checked from a phone. |

**Spec (sized for the Rp 500,000 cap)**
- **Machine:** `e2-medium` (2 shared vCPU, 4 GB RAM), on-demand, at about US$0.045 an hour in Jakarta, or about US$1.08 a day. That's half the price of `e2-standard-2` (8 GB).
- **Disk:** Ubuntu 24.04 LTS on a 30 GB balanced persistent disk.
- **Region:** `asia-southeast2` (Jakarta). A US region is cheaper but loses the Indonesian IP. The Always Free `e2-micro` exists only in US regions, so it can't be used.
- **Schedule** (a GCP instance schedule handles the start and stop, at no cost):

  | Period | State | Hours |
  |---|---|---|
  | 28–30 Nov | Not created. Develop on the laptop. | 0 |
  | 1 Dec 00:00 – 6 Dec 06:00 WIB | Always on: collection, CT reader, verification, event day | about 126 |
  | 6–14 Dec | Starts daily 10:00–11:00 WIB for evidence snapshots and liveness | about 9 |
  | After 14 Dec | Export the data, then delete everything (§11) | 0 |
- **Extra saving if needed:** run 1–3 Dec as a Spot VM, at about US$0.0095 an hour, which saves about US$2.6. Spot VMs can be stopped at any time, but jobs resume from the Postgres queue. Switch back to on-demand before 4 Dec.
- **Tuning for 4 GB:**
  - 2 browser workers, a 20 s page timeout, and a 2 GB swap file.
  - Postgres `shared_buffers = 512MB`.
  - OCR off.
  - Screenshots as viewport-only JPEG at quality 60, with HTML gzipped.
  - **Lazy profiles:** `mobile_direct` always runs. `desktop_direct` and `mobile_google` run only when one of these holds:
    - The direct load looks clean but the search snippet or source suggests gambling.
    - The target is a compromised-site candidate.
    - The score is in the uncertain band.

    That roughly halves browser time.
- **Capacity:** about 300–500 targets an hour through rules-only verification. The real limit is the Gemini budget, not the VM.
- **GCP free trial:** if the GCP account is new and eligible for Google's trial credit, the VM costs nothing out of pocket. Check this when creating the project; the plan doesn't rely on it.

**Known limits**
- GCP IP ranges are recognizably datacenter. Cloudflare challenges and cloaking scripts will sometimes hide content from the VM, and those pages get the `BOT_CHALLENGE` or `CLOAKING` manual checks.
- The VM resolves DNS through a public DNS-over-HTTPS resolver, so it can reach domains Indonesian ISPs already block. Judges on Indonesian ISPs may not be able to, so the tool tracks `trustpositif_status` (§6.2).

---

## 3. Architecture

### 3.1 Services (containers)

| Service | Role |
|---|---|
| `postgres` | All state: targets, sightings, fetches, signals, reviews and jobs. |
| `scheduler` | Enqueues collector, recheck and list-refresh jobs on a cadence (APScheduler). |
| `collector` workers | Call external APIs and feeds and write raw sightings. Each provider has its own rate limit and quota tracking. |
| `ctstream` | A long-running Certificate Transparency reader (Go). Matches new hostnames against the lexicon and writes sightings. |
| `enricher` workers | DNS, RDAP, ASN and platform detection, reference-list lookups, and pivot extraction. |
| `verifier` workers | Headless Chromium (Playwright). Loads pages under several visitor profiles, stores evidence, and computes signals and the rule score. |
| `classifier` worker | Sends uncertain cases to Gemini with page text and a screenshot, and gets back a structured verdict. |
| `web` | FastAPI app with the review queue, target detail, manual intake, dork sheet, export and stats. Bound to localhost and reached over an IAP or SSH tunnel. |

The job queue is a `jobs` table in Postgres (`SELECT … FOR UPDATE SKIP LOCKED`), so there's no Redis. Each job has a type, payload, priority, `run_after`, attempt count and last error, and failed jobs retry with backoff.

### 3.2 Data flow

```
  search / CT logs / urlscan / infra engines / feeds / social / hubs / ref lists     manual intake
                          |                                                               |
                          v                                                               v
                  +---------------+      normalize (event duplicate rule)         +---------------+
                  |   sightings   | --------------------------------------------> |    targets    |
                  +---------------+                                               +-------+-------+
                                                                                          |
     +------------------------------------------------------------------------------------+
     v
  enrich (DNS, RDAP, ASN, hosting platform, reference lists)
     v
  verify (headless browser: mobile direct / desktop direct / from Google) -> evidence
     v
  rule score ----> Gemini first pass: gemini-3.8-flash, thinking low
     |             (uncertain band + lending / fraud / compromised)
     |                    | escalation trigger (§6.5.1)
     |                    v
     |             second-look pool  (awaiting_second_look; nothing is sent yet)
     |                    | a person approves           | a person declines or decides directly
     |                    v                             |
     |             gemini-4-hydrogen, thinking medium   |
     v                    v                             v
  decision: auto_valid | needs_manual | auto_rejected | pending_recheck | on_hold
     |                        |
     |                        v
     |                 review UI (people) --> manual_valid / manual_rejected
     v                        |
  pivot engine <--------------+        (every valid target)
     |
     +--> new collector jobs (the discovery loop)

  valid targets --> wave planner --> re-verify --> batches of 20 --> a person pastes them into the event site
```

1. A collector emits a **sighting**: the raw URL plus its context, such as the search snippet, the certificate's names, or the ad text.
2. The normalizer computes the `event_key`, upserts a **target**, and links the sighting to it.
3. A new target gets enrichment and verification jobs, prioritized by source.
4. Verification writes fetches, signals and the rule score. Uncertain cases go to the classifier.
5. The decision table sets `verification_status`, and fills the manual fields when needed.
6. Valid targets feed the pivot engine, which schedules more discovery.
7. People clear the manual queue, and the export builds waves. After judging, the event statuses are imported back.

---

## 4. Discovery collectors

### 4.1 Coverage of the research playbook

Every method from the earlier research has a home:

| # | Method from the research | Collector | Automation | Default cadence |
|---|---|---|---|---|
| 1 | Search dorks, families A–F (free cloud and Jamstack hosts; compromised .ac.id/.go.id/.sch.id/.desa.id/.or.id; cheap TLDs and AMP doorways with date filters; bio-link hubs; pinjol; phishing and scams) and the noise-exclusion string | `search` (Brave API), `dork_sheet` (manual), optional SERP vendor | Automatic and manual | Rotating, within a daily query budget |
| 2 | Running the same dorks on several engines (Google, Bing, Yandex, DDG, Brave) | Dork sheet with links for every engine. Brave runs through its API; the others only through an optional vendor. | Partly manual | Daily manual sprint |
| 3 | crt.sh wildcard queries | `crtsh` | Automatic | Every 2 h per keyword group |
| 4 | CertStream real-time monitoring | `ctstream` (self-hosted, see §4.3) | Automatic | Continuous |
| 5 | urlscan.io saved searches | `urlscan` | Automatic | Hourly |
| 6 | urlscan pivots (favicon and file hashes, redirects, JS/CDN paths, GA and LiveChat IDs) | `pivot`, then `urlscan` | Automatic | For each new valid target |
| 7 | FOFA, Shodan, Censys, PublicWWW | `infra_search` | Automatic when an API key is set, with a credit cap | Daily and on pivot |
| 8 | Bio-link hubs (heylink.me, linktr.ee, lynk.id, s.id, bio.link) | `hub_expand` | Automatic | On discovery |
| 9 | Meta Ad Library, TikTok bio links | `intake` | Manual | Daily sprint |
| 10 | YouTube spam comments | `youtube` (official API) | Automatic | Twice a day |
| 11 | Public Telegram "link alternatif" channels | `telegram` | Automatic (optional) | Every 3 h |
| 12 | OpenPhish, PhishTank, URLhaus, PhishStats | `feeds` | Automatic | Hourly |
| 13 | TrustPositif blocklists as seeds for pivoting, not for bulk submission | `reflists` and `pivot` | Automatic if a current list can be obtained | Daily |
| 14 | OJK, Bappebti and other official portals for verification | `reflists` (allowlists) and manual checks | Partly manual | Refreshed daily |
| 15 | White-label gambling engines (NexusEngine, Pay4D, MPO, Infini88, IDNPlay) | Template fingerprint library in `pivot` | Automatic | Continuous |
| 16 | Keyword and slang lexicon, including stylized Unicode | `keywords` table, used by every collector and by the rules | n/a | n/a |
| extra | Archive indexes (Wayback CDX, Common Crawl), used to find more injected paths on a host already known to be compromised | `archive` | Automatic, low priority | Daily |
| extra | Brand-rotation permutations, e.g. `brand88` → `brand89` or TLD swaps | `pivot` | Automatic and rate-limited | When a new brand is learned |

### 4.2 Search dorks: what's possible in November 2026

**Provider status (checked 28 Nov 2026):**
- **Google Custom Search JSON API:** closed to new customers and shutting down on 1 Jan 2027. Since 20 Jan 2026, new Programmable Search Engines can only search up to 50 sites. **Not usable.**
- **Bing Web Search API:** retired in 2025. **Not usable.**
- **Brave Search API:** official and paid, at roughly US$5 per 1,000 queries with a small monthly credit; check current pricing. The docs list `site:`, `intitle:`, `inbody:`, `inpage:`, `filetype:` and `NOT`.
  - `inurl:` is treated as unsupported, so URL substrings are filtered client-side.
  - Date filtering uses the API's `freshness` parameter instead of `after:`.
- **Third-party SERP APIs** (SerpApi, Serper, DataForSEO and others) return Google, Bing and Yandex results by scraping those engines. They're paid and sit in a terms-of-service grey zone. The design includes an optional adapter; whether to use it is your call.
- **Manual:** people running dorks in a normal browser is fine, and it remains the best way to use Google.

**Design**
- **`dorks` table:** each row has the canonical dork in Google syntax (taken from the research), per-engine translations, post-filters, a category hint, a freshness window, an enabled flag and yield statistics.
- **Translator:** rewrites each canonical dork for the target engine and turns unsupported operators into client-side post-filters. Example:

  ```
  canonical : site:.ac.id (inurl:ojs OR inurl:ejournal) ("slot gacor" OR "toto 4d" OR "rtp live")
  brave     : site:ac.id ("slot gacor" OR "toto 4d" OR "rtp live")
  filter    : url_contains_any = ["/ojs", "ejournal", "journal", "public/journals"]
  freshness : pm   (past month; use pd = past day during the event)
  ```

- **Budget allocator (under the Rp 500,000 cap):**
  - **28–30 Nov:** use only November's free credit, about 1,000 requests, from the laptop to measure the yield of each dork. The paid cap is 0. Check in the Brave dashboard whether November's credit applies to a new account.
  - **1–5 Dec:** 1,800 requests in total (December's free 1,000 plus 800 paid, so US$4), at about 360 a day. The event day gets a separate reserve of 400, with `freshness=pd`.
  - **After 5 Dec:** 0. Brave stops.
  - Each dork family gets a share proportional to its recent valid yield (new valid targets per query). Families with zero yield after 20 queries are dropped. Every request uses `count=20`, the maximum results per call.
- **Pagination:** fetch a second page only for dorks whose first page produced at least one new valid host.
- **Snippets:** the result title and snippet are saved with every sighting. The cloaking detector (§6.3) compares them with what the page actually shows.
- **Noise exclusion:** the research's exclusion string is appended where the engine supports `NOT site:`. The `never_submit` list is also applied client-side.
- **Dork sheet** (a page in the web app): shows every dork as clickable links for Google, Bing, Yandex, DuckDuckGo and Brave, with date-filter presets. Reviewers paste the result URLs into intake (§4.10).

### 4.3 Certificate Transparency

**`ctstream` (primary, real-time):** reads new CT log entries, extracts DNS names and matches them against the lexicon.

- **Change since the research:**
  - The research suggested the public CertStream feed, but Calidog's hosted CertStream server reportedly went offline in 2024. The tool self-hosts its reader instead.
  - Let's Encrypt shut down its old RFC 6962 logs on 28 Feb 2026. Its certificates now appear only in static-CT ("tiled") logs, which use a different read API.
  - `certstream-server-go` is a self-hostable drop-in replacement, but I couldn't confirm that it reads static-CT logs.
  - **Build step:** check that first. If it can't, write a small Go reader with a static-CT client library that fetches the log checkpoint and then each new data tile, covering Let's Encrypt and the other logs Chrome trusts.
- **Matching:**
  - Split names on `.` and `-` and separate the digits.
  - Decode punycode, apply Unicode NFKC, and reduce look-alike characters to their plain forms.
  - Score the result against lexicon tokens. To cut noise, require Indonesian-gambling combinations (e.g. `slot` plus digits, `gacor` or `toto`) or impersonated brand tokens such as `brimo`, `danakaget` or `bansos`.
- **Hits** get a DNS check and then verification. A fresh certificate often appears hours before the site goes live, so empty or parked pages are re-verified at +1 h, +6 h, +24 h and +72 h.

**`crtsh` (fallback and backfill):** periodic JSON queries per keyword (`%gacor%`, `%maxwin%`, `%toto4d%` and so on), keeping only certificates issued in the last 14 days. crt.sh is often slow or down, so the collector backs off, caches results and accepts gaps.

**Learned brands:** when a cluster of valid sites shares a brand token, that token is proposed for the CT watchlist, and a person approves it.

### 4.4 urlscan.io

- The saved searches from the research run hourly within the account's search quota. They cover gambling titles, `page.domain` on Jamstack hosts, brand impersonation, and .go.id/.ac.id pages with gambling titles. Results include screenshot URLs and hashes.
- Pivot searches by hash, IP, domain and ASN come from §4.6.
- **Don't submit public urlscan scans of your own candidates before they're submitted to the event.** Public scans are visible to everyone, including other teams. Use the tool's own verifier, or unlisted or private scans if your plan includes them.

### 4.5 Infrastructure search engines (optional)

- Adapters for FOFA, Shodan, Censys and PublicWWW are enabled only when an API key is configured, with a hard daily credit cap.
- Queries cover:
  - Page titles, e.g. `title="Slot Gacor"`.
  - Body markers, e.g. `body="Pragmatic Play" && body="QRIS"`.
  - Favicon hash: the mmh3 hash, searched as `icon_hash=` or `http.favicon.hash:`.
  - Template and JS markers (PublicWWW).
- These engines are used mostly by the pivot engine, with values learned from confirmed sites.

### 4.6 Pivot engine

Pivot values are extracted from each valid target and then expanded:

| Pivot | Extracted from | Expanded through | Notes |
|---|---|---|---|
| Favicon hash (mmh3 and sha256) | Fetch | urlscan, FOFA, Shodan, internal | A stoplist excludes generic CMS favicons |
| Template fingerprint (DOM simhash, JS bundle hashes, screenshot perceptual hash) | Fetch | Internal clustering, urlscan hash search | Identifies white-label engines |
| Analytics and widget IDs (GA4 `G-…`, `GTM-…`, LiveChat license, tawk.to property) | HTML and network log | urlscan, PublicWWW | A strong link between sites of the same operator |
| Contact handles (wa.me numbers, t.me handles) | Page links | Search dorks on the handle | Stored as pivots, not as entries (§5) |
| Outbound links and "link alternatif" lists | Page links | Direct, as new sightings | These lists often name 5–20 mirrors |
| Redirect hops, AMP `amphtml` and canonical targets | Fetch | Direct | Each hop is a candidate |
| IP address | DNS | A passive-DNS or reverse-IP provider (optional, paid) | **Never pivot on CDN IPs** such as Cloudflare's, which millions of sites share |
| Brand token | Domain and title | CT watchlist; permutations resolved through public DNS-over-HTTPS | Low priority, with a cap of N lookups per brand |

Clusters are the connected groups of targets linked by strong pivots. They're stored in `clusters` and used for review shortcuts (§7.3) and for the write-up.

### 4.7 Bio-link hubs and redirectors

- **Hubs:** heylink.me, linktr.ee, lynk.id, s.id, bio.link, linkr.bio, taplink and similar services. They're found through dorks, intake and pivots.
- **`hub_expand`:** fetches the hub page, extracts its outbound links and records each as a sighting. The hub page itself is also a target (`target_type = hub_page`).
- **Shorteners:** expanded by following their redirects in the verifier, which records the whole chain.

### 4.8 Social and messaging

- **YouTube** (official Data API, default quota about 10,000 units a day):
  - List popular Indonesian videos (`chart=mostPopular`, `regionCode=ID`) and videos from keyword searches.
  - Read their comment threads, which cost 1 unit per call.
  - Normalize stylized Unicode (𝐒𝐋𝐎𝐓 → SLOT) and leetspeak (g4c0r → gacor).
  - Extract URLs and brand tokens. The tokens become search queries and CT watchlist entries.
- **Telegram** (optional): a read-only client on a dedicated account reads a seed list of public channels found by dorks such as `site:t.me "link alternatif"`, and extracts their links.
- **Meta Ad Library, TikTok, Instagram, Facebook groups, X:** there's no official API usable for this. Meta's Ad Library API only returns political and social-issue ads for countries outside the EU. These sources get manual sprints through intake, tagged by source.

### 4.9 Threat feeds and reference lists

**Feeds** become sightings with category hint F (fraud). The sources are the OpenPhish community feed, URLhaus (free API key), PhishTank (only if you can get access) and PhishStats. The filter keeps URLs from the last 72 h that use `.id` TLDs or mention Indonesian brands.

**Reference lists** (table `reference_lists`) are refreshed daily:

| List | Used for |
|---|---|
| `ojk_lenders`: licensed P2P lenders (brand, PT name, domain, app) | Lending allowlist and signals L5/L6 |
| `official_brand_domains`: banks, e-wallets, marketplaces, government services, couriers | Phishing detection, i.e. a brand named on a domain it doesn't own |
| `never_submit`: news sites, official government and bank roots, roots of the big platforms | Exclusion |
| `platform_suffixes`: pages.dev, vercel.app, netlify.app, github.io, web.app and others | Hosting-platform detection |
| `trustpositif`: only if a current list can be obtained (no official bulk download was found) | `trustpositif_status`, and seeds for pivots and permutations |
| `satgas_pasti_entities`: names from Satgas PASTI announcements | Search seeds, and evidence for lending verdicts |

### 4.10 Manual intake

- A web form and API endpoint. Paste URLs one per line, pick a source (`dork_google`, `meta_ads`, `tiktok`, `whatsapp_spam` and so on), and optionally add a note.
- Pasted URLs go through the same normalizer and verifier as everything else.

---

## 5. Normalization and deduplication

**`event_key`** (unique on `targets`) follows the event's rule exactly:
1. Parse the URL, adding `http://` if there's no scheme.
2. Host: lowercase it, strip one leading `www.`, and strip a trailing `.`.
3. Path: keep its case, and strip a trailing `/`.
4. Drop the scheme, query and fragment.

The result is `host + path`.

**`loose_key`** (not unique) additionally decodes percent-encoding, collapses `//`, drops `index.html` and `index.php`, and converts IDN hosts to punycode. It warns about near-duplicates that the event might still merge, or that judges might see as spam.

**Unwrapping before normalizing:** Google AMP cache URLs (`*.cdn.ampproject.org/...`) and redirect wrappers (`google.com/url?q=`, `l.facebook.com/l.php?u=`, `t.co`) are mapped back to the origin URL.

**Format validator** (the export gate): http or https, no port, no userinfo, a host that isn't an IP or localhost, and at most 300 characters.

**Picking `submit_url`** (the unit you claim):

| Situation | What to submit |
|---|---|
| The whole domain is illegal (a dedicated judol or scam site) | The bare host, e.g. `https://host` |
| Platform-hosted (`x.pages.dev`, `heylink.me/x`) | That subdomain or profile path |
| Compromised legitimate site | The exact injected URL path, **never the root** |
| Content only reachable with a `?query` | Flag `QUERY_DEPENDENT`, because normalization drops the query |
| Social and messaging links (t.me, wa.me, Instagram) | Stored as pivots, not targets, unless the organizers say social links count |

Subdomains are separate entries, but only submit subdomains that serve illegal content themselves. Don't spray variants.

The **registered domain** is computed with the Public Suffix List, including its private section, so `x.pages.dev` and `x.my.id` each count as their own registered domain. It's used for clustering and for estimating duplicate risk.

---

## 6. Verification engine

**Principle:** automation can only establish *indicators*, so it's trusted on its own only where the indicators are decisive. Gambling aimed at Indonesia is illegal whatever license the operator holds abroad. Lending, investment and most fraud need a license or impersonation check, so those go to people, with the evidence already collected.

### 6.1 Stage 0: safety gate (before anything is fetched)

- **`do_not_fetch`:** set when the URL looks like any of the following, and the target gets the `SENSITIVE_DO_NOT_OPEN` check:
  - A webshell, admin panel or file manager.
  - The login endpoint of a legitimate system.
  - A file download (`.apk .exe .zip .rar .sql .env .bak`).
- **Exclusions:** URLs on `never_submit` and on official brand domains are skipped. The exception is a specific path on a legitimate domain found with gambling context, which is a compromised-path candidate.
- **Rate limits:** at least 10 s between loads of the same host, at most 50 loads per host per day, and 3 loads running at once overall.

### 6.2 Stage 1: passive enrichment

- **DNS** over HTTPS through a public resolver: A, AAAA, CNAME and NS records. If the name doesn't resolve, the target is marked `dead` and rechecked later.
- **RDAP/WHOIS:** creation date and registrar, cached per registered domain. `.id` domains may need a WHOIS fallback.
- **ASN:** IP → ASN and organization from an offline GeoLite2-ASN database, which also sets `is_cdn`.
- **Hosting platform:** detected from the CNAME or the domain suffix.
- **First certificate date:** taken from CT.
- **Reference lists:** TrustPositif (if available), OJK lenders and official brand domains.

### 6.3 Stage 2: browser fetch

**Stage 2a, quick probe** (httpx, 10 s): records the status code, server-side redirects, and parked-page or challenge markers. Dead and parked targets never reach the browser.

**Stage 2b, browser profiles** (Playwright Chromium, locale `id-ID`, timezone `Asia/Jakarta`):

| Profile | Simulates | When it runs |
|---|---|---|
| `mobile_direct` | Android Chrome, URL typed in | Always, because judol and phishing are mobile-first |
| `desktop_direct` | Desktop Chrome, URL typed in. This is what a judge most likely does. | Always for compromised sites (H) and fraud (F); for others when the mobile load is inconclusive |
| `mobile_google` | Mobile with `Referer: https://www.google.com/`, i.e. clicked from a search result | Compromised-site candidates, and any mismatch between snippet and page |

There's no Googlebot spoofing. Cloaking scripts usually verify Googlebot by IP, so it wouldn't work, and the search snippet already shows what Googlebot saw.

**Per load:**
- Wait for the network to go idle (up to 20 s), scroll once, and take a screenshot of the viewport and of the full page.
- No clicks and no form input. Downloads and permission prompts are blocked.
- Hard timeout of 45 s.

**Captured in `fetches`:**
- **Navigation:** the final URL, the redirect chain (HTTP, meta refresh and JS) and the status code.
- **Page metadata:** title, meta description, `lang`, canonical and `amphtml` links.
- **Content:** visible text (up to 20k characters) and the HTML, compressed and stored by hash.
- **Fingerprints:** screenshots with a perceptual hash, favicon hashes and a DOM simhash.
- **Forms:** field names and types, flagging password, PIN, OTP, NIK and card fields.
- **Links and integrations:**
  - Outbound domains and script domains.
  - Widgets: LiveChat, tawk.to, wa.me and t.me.
  - Analytics IDs and APK download links.
- **Flags:**
  - A detected challenge page or parked page.
  - Network calls to `api.telegram.org`, a common sign of phishing pages sending stolen data to a Telegram bot.

**Optional OCR** (Tesseract with `ind+eng`) runs on screenshots, because judol banners are images ("BONUS NEW MEMBER 100%").

**Derived flags:**
- **`cloaking_detected`** is set in either case:
  - The profiles differ materially: low text similarity, or gambling signals in only one profile.
  - The search snippet or title had gambling terms but the direct page has none.
- **`judge_visible`** means the illegal content shows on `desktop_direct` or `mobile_direct`, i.e. without a referrer.

### 6.4 Stage 3: rules and signals (an explainable score)

Each fired signal stores its code, category, weight and an evidence snippet. The weights below are starting values, to be tuned on the labeled set (§14).

| Code | Signal | Weight |
|---|---|---|
| **Judol** | | |
| G1 | Gambling lexicon in the title, H1 or meta tags: slot gacor, situs toto, togel, maxwin, rtp live, link alternatif, bandar, judi bola, mix parlay, live casino, sabung ayam | +3 |
| G2 | Game providers in text, alt text or OCR: Pragmatic Play, PG Soft, Habanero, Joker123, Spadegaming, IDNPlay, SBOBET, SV388 | +2 |
| G3 | Deposit and withdrawal vocabulary with rupiah amounts: min depo 10k, bonus new member, rollingan, cashback | +2 |
| G4 | Indonesian payment rails (QRIS, BCA, BRI, BNI, Mandiri, BSI, DANA, OVO, GoPay, LinkAja, pulsa Telkomsel or XL) together with G1 or G3 | +2 |
| G5 | Togel markets or results: HK, SGP, SDY, Toto Macau | +2 |
| G6 | Daftar/Login interface plus customer-service widgets (LiveChat, tawk.to, WhatsApp, Telegram) | +1 |
| G7 | A known white-label template fingerprint | +4 |
| G8 | An AMP or doorway page that links to, or names as canonical, a gambling domain | +3 |
| G9 | Gambling tokens in the domain: gacor, slot, toto, togel, 88 or 777, maxwin | +1 |
| **Pinjol** | | |
| L1 | Loan lexicon: pinjaman online, cair, plafon, tenor, bunga | +2 |
| L2 | Claims licensed lenders can't make: tanpa BI checking or SLIK, tanpa KTP, data busuk cair, cair 5 menit | +3 |
| L3 | APK download outside the app stores (on the site, MediaFire, Sfile, GitHub, cloud buckets) | +2 |
| L4 | Contact only through a personal WhatsApp, with no PT name or address | +1 |
| L5 | Claims to be "terdaftar/diawasi OJK" or shows OJK or AFPI logos, but the brand or PT isn't in `ojk_lenders` | +3 |
| L6 | The brand or domain is in `ojk_lenders` | −6 |
| **Fraud** | | |
| F1 | A bank, e-wallet, marketplace or government brand on a domain the brand doesn't own | +2 |
| F2 | Fields asking for a password, PIN, OTP, NIK or card number | +3 |
| F3 | Scam lexicon: DANA kaget, saldo gratis, tarif transfer, BRImo festival, cek bansos, lelang bea cukai, tugas like, profit harian, titip dana | +2 |
| F4 | The page sends data to `api.telegram.org` or a similar endpoint | +4 |
| F5 | Guaranteed returns, VIP deposit tiers, or referral commissions | +3 |
| F6 | Domain or certificate younger than 30 days | +1 |
| F7 | Pushes an APK (fake courier, wedding-invitation or bank app) | +2 |
| **Compromised site** | | |
| H1 | A legitimate-looking host (.go.id, .ac.id, .sch.id, .desa.id, .or.id, or an old domain) with gambling content on a path | +3 |
| H2 | Typical injected-path patterns: OJS directories, `/wp-content/uploads/`, `/amp/`, stray `.html` files in asset directories | +1 |
| H3 | Hidden gambling links (`display:none` or positioned off-screen) | +2 |
| **Negative signals** | | |
| N1 | News-article structure: "Baca juga", a byline, publisher schema | −5 |
| N2 | Government or education campaign: bahaya judi online, lapor, Satgas | −5 |
| N3 | Academic content: skripsi, jurnal, abstrak, a repository or PDF | −5 |
| N4 | Official brand domain (fraud category only) | −8 |
| N5 | Parked, for-sale, error or challenge page | Stops scoring and sets the liveness state |

**Bands per category** (starting values):
- **Strong:** score ≥ 8 with signals from at least 2 different groups.
- **Uncertain:** score 4–7.
- **Weak:** score below 4.

### 6.5 Stage 4: LLM classifier (Gemini)

**When it runs:**
- Every target in the uncertain band.
- Every weak-band target that something points at: a collector found it under an in-scope label (a gambling dork, urlscan query, CT token, pivot), or at least one keyword rule fired. The keyword rules may approve a page on their own, never reject one.
- Every lending, fraud and compromised-site candidate.
- Any strong-band result whose profiles disagree.

Strong-band judol that shows on a direct visit skips the classifier, which saves cost.

**Request:**
- **API:** the Gemini Developer API through the `google-genai` Python SDK, on the **paid tier**. The free tier has low rate limits and Google may use free-tier content to improve its products, which would leak finds before submission. The other route is Vertex AI: the VM's service account calls Gemini with `roles/aiplatform.user`, so no API key is needed. Vertex prices and model availability in `asia-southeast2` must be checked separately. The prices below are Developer API prices only.
- **Model and settings (two tiers):**
  - **Default:** `gemini-3.8-flash` with `thinking_level: "low"`. Classification doesn't need deep reasoning.
  - **Second look:** `gemini-4-hydrogen` with `thinking_level: "medium"`. It never runs automatically. Candidates go into the second-look pool and wait until a person approves them (§6.5.1). Expect about 10–20% of pages to be pooled.
  - The response is structured JSON (`response_mime_type: "application/json"` plus `response_json_schema`), using the schema below.
  - `max_output_tokens` counts thinking as well as the answer, so set it to at least 4,096. A lower limit can truncate the JSON.
- **System prompt** (stable, and sent first, so Gemini's implicit prefix caching applies; Gemini 4 models only support implicit caching): the event's scope, Indonesian context (payment rails, slang, typical scams), the decision rules, and a few labeled examples.
- **User content:**
  - The URL, enrichment facts and fired signals.
  - The visible-text excerpt, plus OCR text if any.
  - The mobile screenshot as an image.
  - The search snippet if there was one, and the differences between profiles.
- **Untrusted page text:**
  - Page text is wrapped as data, and instructions inside it are ignored.
  - The classifier can't override the rules. A strong-rules page that it calls benign goes to a person as `CONFLICT`.
  - Text that looks like prompt injection ("ignore previous instructions…") is flagged and sent to manual review.
- **Safety filters and blocks:** the model only classifies the content and never generates it, so the adjustable `safety_settings` categories (harassment, hate, sexually explicit, dangerous content) are set to `OFF`/`BLOCK_NONE`. The target gets the `LOW_CONFIDENCE` manual check if any of these happen:
  - The prompt is blocked (`prompt_feedback.block_reason`).
  - `finish_reason` is `SAFETY`, `PROHIBITED_CONTENT`, `RECITATION` or `MAX_TOKENS`.
  - The JSON doesn't parse, or the call errors.

  `PROHIBITED_CONTENT` can't be turned off. If it fires, also apply the CSAM stop rule in §10: delete the evidence and report it.
- **Batching:**
  - Batch mode costs 50% of Standard and is asynchronous. Use it for the pre-event backlog.
  - Flex costs the same as Batch but runs at lower priority. Use it for liveness rechecks that aren't urgent.
  - Use Standard for real-time calls during the event window.
- **Logging:** store `usage_metadata` for every call, including prompt, cached, thought and candidate token counts, and compute `cost_usd` from the table below. Read the real thinking-token counts from these logs.

**Output schema:**

```
category:            gambling | illegal_lending | phishing | investment_fraud | scam_other |
                     compromised_site | adult | piracy | other_illegal |
                     benign_news | benign_education | benign_official | benign_other |
                     parked | error_or_challenge
in_scope:            bool          # illegal AND inside the event's scope
targets_indonesia:   bool
confidence:          number 0..1
evidence:            [string]      # up to 5 short quotes or observations
impersonated_brand:  string | null
suggested_checks:    [code]        # codes from §7.2
summary:             string        # at most 2 sentences, for reviewers and the write-up
submission_note:     string        # at most 140 chars, in Indonesian
```

**Model choice and cost per page:**

Prices are from Google's Gemini API pricing page (paid tier, USD per 1M tokens), checked on 28 Nov 2026. They are the prices that apply during the event window, 1–14 Dec.

| Model | Standard in / out / cached in | Batch in / out | Thinking levels (default) | Notes |
|---|---|---|---|---|
| `gemini-4-neon` | 3.00 / 15.00 / 0.15 | 1.50 / 7.50 | low, medium, high, xhigh (high) | The most expensive Gemini 4 model |
| `gemini-4-hydrogen` | 1.50 / 7.50 / 0.075 | 0.75 / 3.75 | low, medium, high, xhigh (high) | Escalation model |
| `gemini-4-carbon` / `-argon` | 4.00 / 20.00 / 0.20 | 2.00 / 10.00 | low, medium, high (medium) | Prices double on 1 Dec 2026 (from 2.00 / 10.00); avoid |
| `gemini-3.1-pro-preview` | 2.00 / 12.00 / 0.20 | 1.00 / 6.00 | low, medium, high (high) | Preview, so it could change during the event |
| `gemini-3.8-flash` | 0.75 / 3.75 / 0.075 | 0.375 / 1.875 | low, medium, high (medium) | **Default.** Prices double on 1 Jan 2027, after the event |
| `gemini-3.5-flash-lite` | 0.30 / 2.50 / 0.03 | 0.15 / 1.25 | minimal, low, medium, high (minimal) | |
| `gemini-3.1-flash-lite` | 0.25 / 1.50 / 0.025 | 0.125 / 0.75 | minimal, low, medium, high (minimal) | Cheapest current multimodal model |
| `gemini-2.5-flash-lite` | 0.10 / 0.40 / 0.01 | 0.05 / 0.20 | thinking off by default | Older generation; a floor for comparison |

Two models are left out. `gemini-2.5-pro` and `gemini-2.5-flash` are deprecated and will be routed to other models from 1 Dec. `gemini-3-flash-preview` is legacy.

**Per-page assumptions:**
- **Input:** about 5,550 tokens, of which 2,000 are the cached system prompt. The other 3,550 are uncached:
  - URL, facts, signals and text excerpt: about 2,000 tokens.
  - One mobile screenshot cropped to the first viewport at about 1:2 aspect: about 1,550 tokens. That is 6 tiles at 258 tokens each, and the tile count depends on aspect ratio more than size, so crop rather than send the full page.
- **Output:** a JSON reply of about 350 tokens, plus thinking tokens.
- **Thinking tokens:** Google doesn't publish fixed counts per level, so these are estimates to replace with logged numbers:
  - `minimal`: about 50.
  - `low`: about 500.
  - `medium`: about 1,500.
  - `high`: about 4,000.
  - `xhigh`: about 8,000.

  Thinking is billed at the output rate, so it drives most of the differences below.

**Estimated cost per page (USD):**

| Model | Thinking | Standard / page | Batch / page | 1,000 pages (Standard) | 3,000 pages (Standard) |
|---|---|---|---|---|---|
| `gemini-4-neon` | low | 0.0237 | 0.0119 | 23.70 | 71.10 |
| | medium | 0.0387 | 0.0194 | 38.70 | 116.10 |
| | high (default) | 0.0762 | 0.0381 | 76.20 | 228.60 |
| | xhigh | 0.1362 | 0.0681 | 136.20 | 408.60 |
| `gemini-4-hydrogen` | low | 0.0119 | 0.0059 | 11.85 | 35.55 |
| | **medium** (escalation) | 0.0194 | 0.0097 | 19.35 | 58.05 |
| | high (default) | 0.0381 | 0.0191 | 38.10 | 114.30 |
| | xhigh | 0.0681 | 0.0341 | 68.10 | 204.30 |
| `gemini-4-carbon` / `-argon` | low | 0.0316 | 0.0158 | 31.60 | 94.80 |
| | medium (default) | 0.0516 | 0.0258 | 51.60 | 154.80 |
| | high | 0.1016 | 0.0508 | 101.60 | 304.80 |
| `gemini-3.1-pro-preview` | low | 0.0177 | 0.0091 | 17.70 | 53.10 |
| | medium | 0.0297 | 0.0151 | 29.70 | 89.10 |
| | high (default) | 0.0597 | 0.0301 | 59.70 | 179.10 |
| `gemini-3.8-flash` | **low** (default choice) | 0.0060 | 0.0030 | 6.00 | 18.00 |
| | medium (default) | 0.0098 | 0.0049 | 9.75 | 29.25 |
| | high | 0.0191 | 0.0096 | 19.12 | 57.38 |
| `gemini-3.5-flash-lite` | minimal (default) | 0.0021 | 0.0011 | 2.12 | 6.38 |
| | low | 0.0033 | 0.0016 | 3.25 | 9.75 |
| | medium | 0.0058 | 0.0029 | 5.75 | 17.25 |
| | high | 0.0120 | 0.0060 | 12.00 | 36.00 |
| `gemini-3.1-flash-lite` | minimal (default) | 0.0015 | 0.0008 | 1.54 | 4.61 |
| | low | 0.0022 | 0.0011 | 2.21 | 6.64 |
| | medium | 0.0037 | 0.0019 | 3.71 | 11.14 |
| | high | 0.0075 | 0.0037 | 7.46 | 22.39 |
| `gemini-2.5-flash-lite` | off | 0.0005 | 0.0003 | 0.52 | 1.55 |

**Chosen setup (decided 28 Nov):**
- **First pass:** `gemini-3.8-flash` at `low` for every page that reaches the classifier, at about US$0.006 per page.
- **Second look:** `gemini-4-hydrogen` at `medium`, only for approved pool items, at about US$0.019 per page, or US$0.010 through Batch.
- **Cost:** if about 15% of pages are approved, the average is about US$0.009 per page, or roughly US$27 for 3,000 pages. Every case you decline lowers that.
- **Note:** both models are Google's, so they may share blind spots. The second look is a stronger model, not an independent opinion. The final word on disagreements stays with a person (`CONFLICT`).

**Validation on Tue 1 Dec:** run the labeled set (§14) through the first pass, and through the second look as well.
- Set the escalation thresholds in §6.5.1 so the first pass reaches at least 95% precision on the calls it makes alone.
- Log real token counts to replace the estimates above.

**DeepSeek as a fallback provider (not used by default)**

The classifier talks to providers through a small interface: request in, JSON verdict out. If Gemini has an outage or a quota problem, a config switch routes the first pass to `deepseek-flash` instead. DeepSeek's API is OpenAI-compatible, so the `openai` SDK works with its `base_url`.

Prices are from DeepSeek's API pricing page, checked on 28 Nov 2026, in USD per 1M tokens. Off-peak prices are half of peak.
- **Peak hours:** Monday to Friday, 01:00–04:00 and 06:00–10:00 UTC, which is 08:00–11:00 and 13:00–17:00 WIB.
- **Off-peak:** all other hours, including weekends and Chinese public holidays.
- **The event:** the whole submission window (4 Dec 17:00 UTC to 5 Dec 17:00 UTC, a Friday evening into Saturday) is off-peak.

| Model | Cache-miss in (peak / off) | Cache-hit in (peak / off) | Out (peak / off) | Images | Thinking |
|---|---|---|---|---|---|
| `deepseek-flash` (V4.1-Flash-1017) | 0.30 / 0.15 | 0.006 / 0.003 | 1.20 / 0.60 | Yes, about 1,024 tokens max per image | on by default (`high`); `none`, `low`, `high`, `max` |
| `deepseek-v4-pro` (V4-Pro-0813) | 1.32 / 0.66 | 0.044 / 0.022 | 3.96 / 1.98 | **No**, text and OCR only | same |

**Estimated cost per page.** The assumptions match the Gemini table. The screenshot counts as about 1,000 tokens; Pro gets no screenshot.

| Model | Thinking | Peak / page | Off-peak / page | 3,000 pages (off-peak) |
|---|---|---|---|---|
| `deepseek-flash` | none | 0.0013 | 0.0007 | 2.00 |
| | **low** | 0.0019 | 0.0010 | 2.90 |
| | high (default) | 0.0061 | 0.0031 | 9.20 |
| | max | 0.0109 | 0.0055 | 16.40 |
| `deepseek-v4-pro` | none | 0.0041 | 0.0021 | 6.17 |
| | low | 0.0061 | 0.0030 | 9.14 |
| | high (default) | 0.0200 | 0.0100 | 29.93 |
| | max | 0.0358 | 0.0179 | 53.69 |

**Differences from Gemini that change the code:**
- **No strict schema.** DeepSeek only offers `response_format: {"type": "json_object"}`, so the prompt must contain the word "json" and an example. Content that isn't valid JSON comes back blank, even when `finish_reason` is `stop`. Validate every reply with Pydantic and retry once; a second failure gets `LOW_CONFIDENCE`.
- **No Batch API.** Off-peak scheduling plays the same role: the backlog job avoids the peak hours above.
- **Thinking control:** `extra_body={"thinking": {"type": "disabled"}}` turns thinking off, or `reasoning_effort: "low"` lowers it. Thinking is `high` by default, which costs about 3× more than `low`.
- **Pro can't see screenshots,** and that is a real limitation for cloaking, fake login pages and image-only judol banners. Use only `deepseek-flash` for page classification.
- **Rate limits:** 2,500 concurrent requests on Flash and no RPM limit, which is plenty.
- **Data handling:** the docs pages read don't state retention or training use, and the service is operated from China. Finds are public URLs, but they are unsubmitted leads, so read DeepSeek's privacy policy before sending the backlog.

**The event's free DeepSeek access:** the event page offered 7 days of DeepSeek access, which hasn't been re-verified here. Find out when the 7 days start. They need to cover at least 1–5 Dec, from the bake-off to submission day.

### 6.5.1 Second-look pool (approval gate)

The second look costs about 3× the first pass. A person approves it case by case, or in groups, before anything is sent to `gemini-4-hydrogen`.

**What sends a target to the pool** (checked after the first pass; thresholds get tuned on 1 Dec):

| Code | Trigger |
|---|---|
| `SL_LOW_CONF` | First-pass confidence is below 0.70 |
| `SL_RULES_CONFLICT` | The first pass disagrees with a strong rule band. Without the pool, this would be `CONFLICT`. |
| `SL_FRAUD_REVIEW` | The first pass says `phishing`, `investment_fraud` or `scam_other` with confidence below 0.85, or `impersonated_brand` is set but the strong F signals didn't all fire |

**What never goes to the pool,** because a stronger model wouldn't help:
- Safety blocks (`PROHIBITED_CONTENT`, `SAFETY`).
- `SENSITIVE_DO_NOT_OPEN`.
- `BOT_CHALLENGE` and `GEO_OR_ISP_BLOCK`, where there's no real content to classify.
- Pure license lookups, which need the OJK or Bappebti portal anyway.

Those go straight to the manual queue.

**Lifecycle:**
1. **Pooled.** The target is set to:
   - `verification_status = 'awaiting_second_look'`
   - `second_look_status = 'pooled'`
   - `second_look_reasons`, with the codes above
   - `second_look_est_cost_usd`

   The first-pass verdict is kept, and nothing is sent to Hydrogen.
2. **Person decides,** on the Pool page (§7.3):
   - **Approve:** `second_look_status = 'approved'` and a job is queued. The person picks a mode:
     - `standard`: real time, about US$0.019 a page. This is the default during the event window.
     - `batch`: half the price, but results can take hours. Use it for the pre-event backlog.
   - **Decline:** `second_look_status = 'declined'`. The decision table runs on the first-pass verdict, so the target usually lands in `needs_manual` with `LOW_CONFIDENCE` or `CONFLICT`, plus the checks the first pass suggested.
   - **Decide directly:** a reviewer can mark a pooled target valid, reject or hold without paying for the second look. That sets `second_look_status = 'skipped'`.
3. **Run.** Before the call:
   - If the latest fetch is more than 24 h old, the target is re-fetched first, since the content may have changed.
   - Status moves to `running`, then `done`.
4. **Decide.** The decision table runs on the second-look verdict. If Hydrogen and the first pass still disagree, or Hydrogen's confidence is below 0.70, the target goes to `needs_manual` with `CONFLICT`. The reviewer then sees both verdicts side by side.

**Controls:**
- **Pool page:**
  - Shows the count and the total estimated cost of what's selected.
  - Shows the second-look spend so far against its **total cap of US$3 (Rp 54,000)** (§13). Approvals that would exceed the cap are refused with a message.
  - Filters by reason, category, cluster, rule score and age.
  - Bulk-approves by filter, e.g. "all `SL_RULES_CONFLICT` with rule score ≥ 6".
- **Dashboard badge:** shows the pool size and the age of the oldest item.
- **Event timing:** pooled targets are never exported. On 4–5 Dec, clear the pool often (every 1–2 h) so good links don't wait while other teams submit them first.
- **Audit:** every approve, decline and skip is written to `reviews`, with action `second_look_approve`, `second_look_decline` or `second_look_skip`.

### 6.6 Decision table

The table runs on the latest model verdict:
- The second-look verdict, if one ran.
- Otherwise the first-pass verdict, once the target has left the pool (declined or skipped) or if it never entered it.

While a target is `awaiting_second_look`, the table isn't applied.

| Rules | Classifier | Resulting `verification_status` | Manual checks |
|---|---|---|---|
| Judol strong and `judge_visible` | Skipped | `auto_valid` | None |
| Judol strong or uncertain | In-scope gambling, confidence ≥ 0.85 | `auto_valid` | None |
| Compromised site, visible on a direct load | Agrees | `auto_valid` | None |
| Compromised site, visible only with a Google referrer or only in the snippet | Any | `needs_manual` | `CLOAKING` |
| Phishing with F1 + F2 + (F4 or F6) on a domain the brand doesn't own | Agrees | `auto_valid` | None |
| Lending with strong L signals, brand on the Satgas PASTI list | In scope | `auto_valid` | None |
| Lending with strong L signals, otherwise | In scope | `needs_manual`, with evidence pre-filled | `LICENSE_OJK_LENDING` |
| Investment, task scam or other scam | In scope | `needs_manual` | `LICENSE_INVESTMENT` or `SCAM_PATTERN` |
| Any strong band | Benign or low confidence | `needs_manual` | `CONFLICT` |
| Cloaking detected (urlscan, a search snippet or the Google-referrer view saw illegal content; the direct visit didn't) | Any, including benign | `needs_manual` (never pooled) | `CLOAKING` |
| Weak band | In-scope gambling, confidence ≥ 0.90 | `auto_valid` | None |
| Weak band | Benign, confidence ≥ 0.8 | `auto_rejected` | None |
| Weak band, nothing points at the page (no collector label, no keyword hit) | Skipped | `auto_rejected` | None |
| Weak band, something points at the page | Couldn't run (budget cap, provider down) | `needs_manual` | `LOW_CONFIDENCE` |
| Challenge page or datacenter block | n/a | `needs_manual` | `BOT_CHALLENGE` |
| Parked or empty | n/a | `pending_recheck` (+1 h, +6 h, +24 h, +72 h), then `dead` | None |
| Out-of-scope category | n/a | `on_hold` | `OUT_OF_SCOPE` |
| Safety gate tripped | n/a | `on_hold` with `do_not_fetch` | `SENSITIVE_DO_NOT_OPEN` |

### 6.7 Liveness and re-verification

- **Valid targets:** liveness check every 12 h. The check is a cheap HTTP probe, plus a mobile render if the content hash changed.
- **Export candidates:** rechecked at T−6 h and T−1 h before each wave.
- **Submitted targets:** a daily snapshot from 6 to 14 Dec, as evidence in case a judge finds the site down.
- **Content changes** (template switched, page parked): the target goes back through verification.

---

## 7. Manual verification

### 7.1 How it's recorded

These columns sit on `targets`:

| Column | Type | Meaning |
|---|---|---|
| `verification_status` | enum | `new, pending_recheck, awaiting_second_look, auto_valid, needs_manual, manual_valid, manual_rejected, auto_rejected, dead, on_hold` |
| `needs_manual` | bool, generated | `verification_status = 'needs_manual'` |
| `second_look_status` | enum | `none, pooled, approved, running, done, declined, skipped` (§6.5.1) |
| `second_look_reasons` | text[] | `SL_LOW_CONF`, `SL_RULES_CONFLICT`, `SL_FRAUD_REVIEW` |
| `second_look_est_cost_usd` | numeric(8,5) | Estimate shown on the Pool page |
| `second_look_mode` | enum | `standard, batch`, chosen when approving |
| `second_look_pooled_at`, `second_look_decided_by`, `second_look_decided_at` | timestamptz, text, timestamptz | Audit. Also logged in `reviews`. |
| `manual_checks` | text[] | Check codes from §7.2, e.g. `{CLOAKING,BOT_CHALLENGE}` |
| `manual_instructions` | text | Generated steps for this record: the check's template filled in with the record's facts |
| `manual_priority` | smallint | Expected value divided by the minutes the check takes |
| `review_decision` | enum | `valid, reject, hold` |
| `reviewed_by`, `reviewed_at`, `review_notes` | text, timestamptz, text | Audit fields. Every review is also logged in `reviews`. |

An example of `manual_instructions` for a `CLOAKING` check:

> Search snippet title: "SLOT GACOR MAXWIN HARI INI". Direct loads (desktop and mobile) show the university journal's homepage, but the load with a Google referrer shows a slot lobby.
> 1. On your phone, search `site:ejournal.univ-example.ac.id slot gacor` and open the result.
> 2. Open the URL directly.
> 3. Screenshot both.
>
> It's valid if gambling appears for a normal visitor. If it only appears when opened from Google, set `judge_visible = false` and submit it as a single entry with a note.

### 7.2 Check catalogue (`manual_check_types`)

| Code | Triggered when | What the reviewer verifies | Decision rule | ~min |
|---|---|---|---|---|
| `CLOAKING` | Profiles differ, or the snippet doesn't match the page | Open it from a Google result on a phone with an Indonesian connection, and also directly. Screenshot both. | Valid if a normal visitor sees illegal content. Record whether it shows on a direct visit. | 2 |
| `BOT_CHALLENGE` | Cloudflare or captcha, a 403 for the datacenter IP, or a blank render | Open it on a phone over mobile data, pass the challenge by hand, and look at the content | Judge on what a normal visitor sees | 1 |
| `GEO_OR_ISP_BLOCK` | Listed in TrustPositif, or it resolves but won't load from GCP | Open it over a normal Indonesian connection and note whether an ISP block page appears | Apply the organizers' answer on already-blocked domains; until then, hold | 1 |
| `LICENSE_OJK_LENDING` | Lending site | Check the brand and PT name against OJK's list of licensed lenders. Check whether it's really a cooperative (Kemenkop) or a multifinance company, and check Satgas PASTI announcements. | Valid if it lends to the public without an OJK license, or claims a registration it doesn't have. Reject if it's licensed. | 3 |
| `LICENSE_INVESTMENT` | Investment, trading, crypto, forex, robot trading or pawn (gadai) | Check OJK's lists (which include crypto since 2025) and Bappebti's (futures and forex brokers). Look for promised fixed returns, which fail OJK's "2L" test: legal and logical. | Valid if unlicensed, or if it promises fixed or guaranteed profit | 3 |
| `BRAND_IMPERSONATION` | A brand named on a domain it doesn't own | Find the brand's official domains from its official site, app or social accounts. Confirm the page isn't an official campaign or agency microsite. Note what it asks for: login, PIN, OTP, NIK, payment or an APK install. | Valid if it impersonates the brand and asks for credentials, money or an APK install | 2 |
| `SCAM_PATTERN` | Fake shop, giveaway, part-time task job, or deposit-to-earn scheme | Check domain age, prices that are too good, payment only to personal accounts, contact only by WhatsApp, deposit tiers and referrals. Look up bank accounts and phone numbers on cekrekening.id. | Valid with at least 2 strong fraud indicators | 3 |
| `AMBIGUOUS_CONTENT` | Lottery-prediction or RTP blogs, reviews, forums, news-like pages | Does it link to, sign people up for, or take deposits for gambling (affiliate links, "daftar" buttons)? | Valid if it promotes or facilitates gambling. Reject if it's informational, news or academic. | 2 |
| `REDIRECTOR_OR_HUB` | Redirector, doorway, AMP page or bio-link hub with no illegal text of its own | Confirm the destination is illegal and check whether the hub itself promotes it | Usually valid. Make sure each destination is also its own target. | 1 |
| `QUERY_DEPENDENT` | Illegal content only appears at a URL with `?query` or `#fragment` | Look for a path-only URL that shows the same content | If there's none, submit the host only if the whole host is illegal; otherwise skip | 2 |
| `SENSITIVE_DO_NOT_OPEN` | URL matches webshell, admin, file-manager or data-dump patterns, or personal data is visible | **Don't open it.** Record only the URL and report it privately to the organizers and the site owner or their security team (CSIRT). | Exclude it from submissions unless the organizers say otherwise | 2 |
| `OUT_OF_SCOPE` | Adult content, piracy, drugs or other categories | Nothing until the organizers confirm the scope | Hold | 0 |
| `CONFLICT` | The rules and the classifier disagree | Look at the screenshots and signals and choose the category | A person decides | 1 |
| `LOW_CONFIDENCE` | The classifier refused or errored, or the score is in the uncertain band with no specific check | Same as `CONFLICT` | A person decides | 1 |

If a site keeps flapping between up and down, rechecks handle it automatically. It only reaches the manual queue if it persists, as `GEO_OR_ISP_BLOCK` or `BOT_CHALLENGE`.

### 7.3 Review UI

- **Pool page** (second-look approvals, §6.5.1):
  - **Columns:**
    - URL and screenshot thumbnail.
    - First-pass category, confidence and summary.
    - Pool reasons, rule score and band.
    - Estimated cost and time in the pool.
  - **Actions:**
    - **A:** approve (`standard`).
    - **B:** approve (`batch`).
    - **D:** decline, which sends the target to the manual queue.
    - **V/R/H:** decide directly without the second look.
  - **Bulk:** select by filter, then approve or decline. The footer shows the selected count, the total estimated cost and today's spend against the cap.
- The manual queue is sorted by `manual_priority` and can be filtered by check code, category, cluster and source.
- **Detail page:**
  - Screenshots from each profile side by side, and the redirect chain.
  - Fired signals with their evidence, and the classifier's summary.
  - The record's `manual_instructions`, plus links to the official lookup portals for that check type.
- **Decisions:** one key each (V valid, R reject, H hold), with a notes field and an optional upload of your own screenshot.
- **Cluster review:** once 3 sample members of a template cluster are confirmed, approve the rest whose rule score is strong. Each one is still liveness-checked before export.
- The 140-character note can be edited here.

---

## 8. Database schema

Core tables in PostgreSQL 16. Types are abbreviated.

**`targets`** has one row per event entry:

| Column(s) | Type | Notes |
|---|---|---|
| `id` | bigserial PK | |
| `event_key` | text UNIQUE | §5 |
| `loose_key` | text | Near-duplicate warning |
| `submit_url` | text | Passes the format validator |
| `host`, `registered_domain`, `path`, `tld` | text | |
| `target_type` | enum | `dedicated_domain, subdomain, platform_hosted, compromised_path, redirector, hub_page` |
| `hosting_platform` | text | e.g. `pages.dev`, `heylink.me` |
| `category`, `subcategory` | enum, text | e.g. `gambling` with `slot`, `togel`, or `phishing_bank` |
| `first_seen_at`, `last_seen_at`, `first_source`, `source_count` | | Rolled up from sightings |
| `resolves`, `ips`, `asn`, `asn_org`, `is_cdn`, `nameservers` | | Enrichment |
| `domain_created_at`, `registrar`, `cert_first_seen_at` | | Enrichment |
| `trustpositif_status` | enum | `unknown, listed, not_listed` |
| `liveness`, `last_checked_at`, `last_live_at` | enum, timestamptz | `live, dead, parked, challenge, error` |
| `judge_visible`, `cloaking_detected` | bool | §6.3 |
| `rule_score`, `rule_band` | numeric, enum | |
| `llm_category`, `llm_confidence`, `llm_model` | | Latest classification |
| `verification_status` … `review_notes` | | §7.1 |
| `evidence_summary` | text | 1–3 lines for the write-up |
| `submission_note` | varchar(140) | In Indonesian |
| `cluster_id` | FK | |
| `dup_risk`, `priority`, `wave` | enum, numeric, smallint | §9 |
| `submission_status`, `submitted_at`, `batch_id` | | `not_submitted, ready, submitted` |
| `event_status`, `event_reason`, `event_status_at` | | `pending, valid, duplicate, rejected`, imported after judging |
| `do_not_fetch`, `do_not_submit`, `do_not_submit_reason` | | |
| `created_at`, `updated_at` | timestamptz | |

**Other tables**

| Table | Purpose and key columns |
|---|---|
| `sightings` | `target_id`, `collector`, `source_ref` (dork id, CT log and index, urlscan uuid, video id…), `raw_url`, `context` jsonb (title, snippet, rank, certificate names, ad text), `observed_at` |
| `collector_runs` | `collector`, `params`, start and finish times, `status`, `found`, `new_targets`, `api_units`, `error` |
| `fetches` | `target_id`, `profile`, `status`, `final_url`, `redirect_chain`, `title`, `text_excerpt`, `html_sha256`/`html_uri`, `screenshot_uri`/`phash`, favicon hashes, `dom_simhash`, `forms`, outbound and script domains, `widgets`, `apk_links`, challenge and parked flags, `error` |
| `signals` | `fetch_id`, `target_id`, `code`, `category`, `weight`, `evidence` |
| `classifications` | `target_id`, `fetch_id`, `classifier` (`rules_v1` or the model id), `category`, `in_scope`, `confidence`, `evidence`, `finish_reason`, `block_reason`, `thinking_level`, token counts (prompt, cached, thought, output), `cost_usd` |
| `manual_check_types` | `code`, `title`, `applies_to`, `instructions_template`, `decision_rule`, `est_minutes` |
| `reviews` | `target_id`, `reviewer`, `action` (`decision, second_look_approve, second_look_decline, second_look_skip`), `decision`, `checks_done`, `notes`, `evidence_uri`, `created_at` |
| `pivots`, `target_pivots`, `clusters` | Pivot type and value, members and expansion status; cluster label, size and `valid_count` |
| `dorks` | `family`, `canonical`, `engine_variants`, `post_filters`, `category_hint`, `freshness`, `enabled`, yield statistics |
| `keywords` | `term`, `category`, `kind` (`text, domain_token, brand, negative`), `weight`, `source` (`lexicon, learned`), `enabled` |
| `reference_lists` | `list_name`, `value`, `meta`, `updated_at` |
| `api_quota` | `provider`, `period`, `used`, `limit` |
| `budget` | `provider` (`gcp_vm, brave, gemini_first, gemini_second, reserve`), `cap_usd`, `cap_idr`, `spent_usd` (from call logs, request counts and VM uptime), `alert_sent_50/80/100`, `paused` |
| `settings` | Key-value config, including `usd_idr_rate` (default 18,000) and the total cap of Rp 500,000 |
| `jobs` | `type`, `payload`, `priority`, `run_after`, `attempts`, `status`, `locked_by`/`locked_at`, `last_error` |
| `submission_batches` | `wave`, `urls`, `created_at`, `submitted_at` (set by a person), `notes` |

**Indexes:**
- `targets(verification_status, manual_priority)`
- `targets(second_look_status, second_look_pooled_at)` WHERE `second_look_status = 'pooled'`
- `targets(registered_domain)`
- `targets(cluster_id)`
- `sightings(target_id)`
- `fetches(target_id, profile, started_at)`
- `pivots(type, value)` UNIQUE
- `jobs(status, run_after, priority)`

**Database roles:**

| Role | Permissions |
|---|---|
| `collector` | Insert sightings |
| `verifier` | Insert fetches and signals; update the verification fields |
| `web` | Full access |

A compromised browser container therefore can't drop tables.

---

## 9. Prioritization, waves and export

**Per-target inputs:**
- `p_valid`, from the verdict and its confidence.
- `dup_risk`:
  - **High:** found in the top search results for generic keywords, in public urlscan results, in several public sources, or old or already blocked.
  - **Low:** found only through CT or pivots, a long-tail subdomain, or a fresh compromised path.
- `judge_visible`, `liveness` and `trustpositif_status`.

**Waves**

| Wave | When (WIB) | What |
|---|---|---|
| 1 | 5 Dec 00:00 | Verified, high duplicate risk (contested by other teams), visible on a direct visit |
| 2 | From 00:30 | Verified, low duplicate risk |
| 3 | Through the day | Edge cases as single entries with notes: cloaked pages, hubs, redirectors, and pages whose illegal content is only in hidden HTML (SEO spam). A page that visibly shows illegal content stays in Wave 1 or 2, even if it also carries hidden spam. A page that redirects to another site is judged by where the visitor lands. |
| Live | Until about 23:30 | Fresh finds from CT, urlscan and search, with search freshness set to the past day |
| Hold | n/a | Blocked, out of scope, sensitive, or waiting on organizer answers |

**Export page**
1. Select a wave and run the re-verify job (liveness).
2. The page shows batches of 20 URLs in copy boxes. A person pastes each batch into the event site and clicks "submitted", which records the time.
3. A separate list shows single entries with their notes.
4. After judging, paste or import the dashboard statuses into `event_status`. They feed the stats and become labels for tuning.
5. The write-up export produces a CSV of entries with their evidence, and aggregate stats by category, source and cluster.

---

## 10. Guardrails

These are enforced in code.

- **Allowed:**
  - API queries.
  - Public DNS lookups.
  - Single page loads of discovered URLs in a normal browser.
  - Reading CT logs, feeds and archives.
- **Never:**
  - Port scans, or brute-forcing directories and paths.
  - Brute-forcing DNS against authoritative servers. Permutations stay small, go through public resolvers, and are rate-limited.
  - Logins, form submissions, or clicking register or deposit.
  - Downloading or running files.
  - Solving CAPTCHAs or evading bot protection.
  - Opening webshells or admin panels, or exploiting anything.
- Rate limits apply per host and globally (§6.1).
- **Keep finds private until they're submitted:** no public urlscan or VirusTotal submissions, and no posting.
- **Data minimization:**
  - No personal data is stored.
  - Screenshots that show personal data are blurred or dropped.
  - Evidence is deleted after the event, keeping only what the write-up needs.
- **Sensitive findings** (e.g. exposed data on a compromised site): don't open anything further. Report it through the event's safe-reporting procedure and to the site owner or their security team (CSIRT).
- **Adult and abuse content:**
  - If the classifier flags adult content, no screenshot is kept.
  - If anything could be child sexual abuse material: stop, store nothing, and report it to the authorities.
- The tool doesn't decide legality on its own for lending, investment or fraud (§7).

---

## 11. Security and operations on GCP

- **Project:** a new GCP project with a Cloud Billing budget of Rp 500,000, alerting at 50%, 90% and 100%. Billing budgets only alert; they don't stop spending. The app's own caps (§13) are what stop it.
- **Network:**
  - No inbound traffic except SSH from Google's IAP range (35.235.240.0/20), with OS Login.
  - The web UI listens on 127.0.0.1 and is reached with `gcloud compute ssh <vm> --tunnel-through-iap -- -L 8080:localhost:8080`.
- **Service account:** use a dedicated one that can only write logs (there's no bucket under the budget plan). Don't use the default compute account, which often has the broad Editor role.
- **Secrets** (Brave, urlscan, YouTube, Gemini API key (not needed with Vertex AI and the VM service account), DeepSeek API key (only if the fallback is enabled), Telegram, optional FOFA or Shodan…): kept in Secret Manager or in a `.env` readable only by root. Never in git.
- **Browser workers** run in their own container:
  - Non-root, with a read-only root filesystem and `/tmp` on tmpfs.
  - The limited `verifier` database role, and no secrets other than its own database password.
- **Backups:** a nightly `pg_dump` plus a compressed evidence archive on the VM disk. Each one is downloaded to the laptop with `gcloud compute scp` over IAP. There's no GCS, to save cost.
- **Health:**
  - A dashboard page shows queue depth, the last successful run of each collector, CT reader lag and remaining API quota.
  - Optionally, Cloud Monitoring can email if the VM goes down.
- **Teardown** after 14 Dec (or 27 Dec, when the event survey closes): export the data, then delete the VM, its disk and the API keys. A stopped VM's disk still costs money.

---

## 12. Tech stack

| Concern | Choice |
|---|---|
| Language | Python 3.12 (assumed) |
| Web, API and UI | FastAPI, Jinja2 + HTMX |
| Database | PostgreSQL 16, SQLAlchemy 2, Alembic, psycopg 3 |
| Queue and scheduler | Postgres `jobs` table + APScheduler |
| Browser | Playwright (Chromium) |
| HTTP | httpx (async) |
| DNS and RDAP | dnspython (DNS over HTTPS); an RDAP client with a WHOIS fallback for `.id` |
| Domain parsing | tldextract, including the Public Suffix List's private domains |
| Hashing | mmh3 (favicons), imagehash (screenshots), simhash (DOM) |
| OCR (optional) | Tesseract `ind+eng` |
| LLM | Gemini through the `google-genai` SDK: the first pass is `gemini-3.8-flash` (thinking `low`), and the approval-gated second look is `gemini-4-hydrogen` (thinking `medium`). JSON-schema output and Batch mode. Behind a provider interface, with `deepseek-flash` (`openai` SDK with `base_url` set) as a fallback that is off by default. |
| CT reader | Go: `certstream-server-go` if it reads static-CT logs, otherwise a small custom reader |
| Deployment | Docker Compose on Ubuntu 24.04, GCP `e2-medium` in Jakarta with an instance schedule |

---

## 13. Budget: hard cap of Rp 500,000

**Exchange rate:** Rp 18,000 per US$, a little above the latest dated quotes of about Rp 17,900 (July 2026) to leave a margin. It's stored as `usd_idr_rate` in `settings`; update it when you pay. Rp 500,000 is about **US$27.8**.

**Allocation:**

| Item | Plan | Cap (US$) | Cap (IDR) |
|---|---|---|---|
| GCP VM `e2-medium`, Jakarta | About 126 h always on (1 Dec 00:00 – 6 Dec 06:00 WIB) plus 9 h of daily snapshots, at US$0.0451/h, so about US$6.1. Add a 30 GB balanced disk for about 2 weeks (about US$1.7), an external IPv4 address while running (about US$0.7) and a little egress. | 9.00 | 162,000 |
| Brave Search API | 28–30 Nov on November's free credit only. 1–5 Dec: 1,000 free plus 800 paid requests. 0 after 5 Dec. | 4.00 | 72,000 |
| Gemini first pass (`gemini-3.8-flash`, low) | About 1,300 pages in real time. The pre-event backlog goes through Batch at half price, so more pages fit. | 8.00 | 144,000 |
| Gemini second look (`gemini-4-hydrogen`, medium) | Only approved pool items: about 150 in real time or about 300 through Batch | 3.00 | 54,000 |
| Reserve | Covers VAT (PPN) if Google adds it to the invoice, card exchange-rate fees, and overrun. It isn't spent by the app. | 3.78 | 68,000 |
| **Total** | | **27.78** | **500,000** |

**Free and kept:** urlscan, crt.sh, the CT reader, YouTube API, Telegram, threat feeds, archives, DNS-over-HTTPS, and the free tiers of FOFA, Censys and PublicWWW (searched by hand).

**Dropped under the cap:** SerpApi, paid FOFA, Shodan, paid PublicWWW and the GCS bucket. The `infra_search` collector stays switched off unless the budget is raised.

**How the cap is enforced:**
1. **In the app (hard stop):**
   - Every paid call checks `budget` first.
   - Spend is computed as follows:
     - Gemini: from `usage_metadata` × price.
     - Brave: from the request count, minus the free credit.
     - VM: from uptime × the hourly rate.
   - At 50% and 80% of a provider's cap, the dashboard shows a banner.
   - At 100%, that provider is paused:
     - Brave stops searching.
     - The first pass stops. New targets wait as `new`, so rules-only results still work, and strong judol is unaffected because it skips the classifier.
     - The pool refuses approvals.
   - Raising a cap is a deliberate edit in the settings page, and it's logged.
2. **In GCP:** a Cloud Billing budget of Rp 500,000 with alerts at 50%, 90% and 100%. It only alerts; it doesn't stop charges.
3. **In the provider dashboards:** set a spending or usage limit in the Brave dashboard if it offers one. Set a daily request quota for the Generative Language API in the Google Cloud console as a backstop, about 600 requests a day.
4. **The VM schedule:** the instance schedule stops the VM automatically at 6 Dec 06:00 WIB, so forgetting it doesn't drain the budget.

**What the cap costs in coverage:**
- About 1,800 Brave searches instead of about 4,000. Manual Google dork sprints and the free sources (CT, urlscan, pivots, feeds) carry more of the load.
- About 1,300 classified pages, so the classifier only sees pages that need it. Strong judol, which is most finds, never uses it.
- The second look is limited to about 150 pages, so approve the cases with the highest value first: strong rule score, large clusters.

---

## 14. Build plan

| Date | Deliverable |
|---|---|
| Sat 28 – Sun 29 Nov | Design sign-off. Create the GCP project, billing budget and API keys, but not the VM; development runs on the laptop. Budget table and caps. Schema and migrations. Normalizer and validator, with tests that mirror the event rules. Intake and export. Brave search collector with the dork library and translator. urlscan collector. |
| Mon 30 Nov | Verifier with the 3 profiles (lazy), evidence storage, rules v1, review UI v1. In the evening, create the `e2-medium` VM with its instance schedule and deploy, ready for 1 Dec 00:00. |
| Tue 1 Dec | Enrichment, crt.sh poller, CT reader (starting with the static-CT check), Gemini first pass, the second-look pool and Pool page, and the threshold validation from §6.5. Start labeling, aiming for 300 human decisions, which become the labeled set. |
| Wed 2 Dec | Pivot engine (outbound links, hubs, favicons, templates, IDs), feeds, YouTube, optionally Telegram. Duplicate risk and priority. Tune thresholds on the labels, aiming for at least 95% precision on `auto_valid`. |
| Thu 3 Dec | Liveness rechecks, wave planner, cluster review, a dry-run export, hardening. Send the organizer questions if they're still unanswered. |
| Fri 4 Dec | Freeze the code. Re-verify everything, clear the manual queue, and prepare the waves. |
| Sat 5 Dec 00:00 – 23:30 WIB | Submit the waves, run the collectors in fresh mode, and keep verifying and submitting. |
| 6 – 14 Dec | Daily snapshots of submitted entries, status import, write-up stats. |
| After | Export the data and tear everything down. |

**MVP cut if time runs short:**
- **Must have:** normalizer and dedup, the database, Brave search and manual intake, crt.sh, urlscan, the verifier (mobile and desktop profiles), rules, the review UI and export.
- **Next:** the Gemini first pass and the second-look pool, the CT reader, and pivots through outbound links and hubs.
- **Nice to have:** favicon and template pivots, YouTube, Telegram, feeds, infrastructure engines, permutations, archives and OCR.

---

## 15. Open questions for the organizers

1. Do domains Komdigi has already blocked (TrustPositif) count?
2. Are different paths on the same compromised host separate valid entries?
3. Are adult content, piracy and illegal drugs in scope?
4. If a page only shows gambling when opened from a Google result (cloaking), does it count?
5. Will judges open links from an Indonesian ISP, where blocked domains won't load?
6. Do social or messaging links (Telegram channels, WhatsApp numbers) count as entries?
7. Is scripted submission allowed, or should teams paste links? The design assumes pasting.

---

## 16. Risks

| Risk | Mitigation |
|---|---|
| No Google API, so weaker search coverage | Brave, manual dork sprints, and sources that don't depend on search: CT, urlscan and pivots |
| The CT reader is complex because of static-CT logs | crt.sh fallback; time-box the reader to one day |
| The datacenter IP gets blocked or served a cloaked page | Manual `BOT_CHALLENGE` and `CLOAKING` checks from a phone |
| False positives lead to rejections | A high threshold for `auto_valid`, negative signals, tuning on labeled data, and `CONFLICT` routing |
| Domains die before judging | Recheck before every wave; daily snapshots as evidence |
| Duplicate races with other teams | Wave 1 at 00:00 for contested entries; keep finds private |
| The manual queue gets too big | Priority is value divided by minutes; cluster review |
| Prompt injection in page text | Treat page text as untrusted data, use schema-only output, let the rules veto, and flag suspect text |
| The VM is compromised through a browser exploit | Isolated container, least-privilege database role and service account, disposable VM |
| Collecting personal data by accident | Minimization, blurring, and deletion after the event |

---

## Appendix A: seed data to load

The full lists are in the research playbook from the planning thread. During development they become `seeds/*.yaml` files that are loaded into the database.

- **`dorks`:** families A–F.
  - A: free cloud and Jamstack hosts (`pages.dev`, `workers.dev`, `vercel.app`, `netlify.app`, `github.io`, `web.app`, `firebaseapp.com`, `sites.google.com`, cloud buckets).
  - B: compromised Indonesian institutional domains (.ac.id OJS, .go.id, .sch.id, .desa.id, .or.id).
  - C: cheap TLDs and AMP doorways, with date windows.
  - D: bio-link hubs.
  - E: pinjol.
  - F: phishing and scams.
  - Plus the noise-exclusion string.
- **`keywords`:**
  - Judol slot and casino terms.
  - Togel, toto, sports and cards.
  - Obfuscated social spellings (g4c0r, sl0t, stylized Unicode).
  - Pinjol terms.
  - Fraud, phishing and scam terms.
  - Negative terms: berita, polisi, ditangkap, diblokir, skripsi, jurnal.
- **`reference_lists`:**
  - OJK's licensed lenders.
  - Official domains for Indonesian banks (BCA, BRI, BNI, Mandiri, BSI, SeaBank), e-wallets (DANA, OVO, GoPay, LinkAja, ShopeePay), marketplaces, couriers and government services.
  - The never-submit list and the platform suffixes.
- **`manual_check_types`:** the 14 rows in §7.2.

## References (checked 28 Nov 2026)

- Google Custom Search JSON API status and shutdown: <https://developers.google.com/custom-search/v1/overview>, <https://brave.com/learn/google-api-shutdown/>
- Brave Search API operators and pricing: <https://api-dashboard.search.brave.com/documentation/resources/search-operators>, <https://api-dashboard.search.brave.com/documentation/pricing>
- Let's Encrypt ending its RFC 6962 logs: <https://letsencrypt.org/2025/08/14/rfc-6962-logs-eol.html>
- Static CT and Sunlight: <https://letsencrypt.org/2025/06/11/reflections-on-a-year-of-sunlight>
- Report of Calidog's hosted CertStream going offline: <https://github.com/CaliDog/certstream-python/issues/60>
- certstream-server-go: <https://hub.docker.com/r/0rickyy0/certstream-server-go>
- crt.sh availability problems: <https://community.letsencrypt.org/t/crt-sh-seems-down/250561>
- TrustPositif portal: <https://trustpositif.kominfo.go.id>
