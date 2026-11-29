"""Stage 3 explainable rule engine implementing signals G1-G9, L1-L6, F1-F7, H1-H3, N1-N5 (§6.4)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from radar.core.normalize import INSTITUTIONAL_ID_SUFFIXES, deobfuscate_slang, normalize_text
from radar.db.models import Fetch, ReferenceList, Signal, Target

# --- Signal vocabularies per DESIGN.md §6.4 ---

G1_TERMS = (
    "slot gacor", "situs toto", "togel", "maxwin", "rtp live", "rtp slot",
    "link alternatif", "bandar", "judi bola", "mix parlay", "live casino",
    "sabung ayam", "toto 4d", "togel 4d", "jp paus", "scatter hitam",
    "kakek zeus", "mahjong ways", "starlight princess", "gates of olympus",
)

G2_PROVIDERS = (
    "pragmatic play", "pg soft", "habanero", "joker123", "spadegaming",
    "idnplay", "sbobet", "sv388", "microgaming", "saba sports", "idn poker",
)

G3_DEPO_TERMS = (
    "min depo", "minimal deposit", "depo 10k", "depo 5k", "bonus new member",
    "rollingan", "cashback", "deposit pulsa", "tanpa potongan", "wd pasti",
    "withdraw", "garansi kekalahan", "bonus deposit",
)

G4_PAYMENT_RAILS = (
    "qris", "bca", "bri", "bni", "mandiri", "bsi", "dana", "ovo",
    "gopay", "linkaja", "telkomsel", "xl", "axis",
)

G5_TOGEL_MARKETS = (
    "keluaran hk", "pengeluaran hk", "keluaran sgp", "pengeluaran sgp",
    "data sdy", "keluaran sdy", "toto macau", "hongkong pools", "singapore pools",
    "sydney pools", "pasaran togel",
)

G7_ENGINE_MARKERS = (
    "nexusengine", "pay4d", "mpoplay", "mpo play", "infini88", "idnplay",
    "idntoto", "nexusggr", "ug808", "slot88-template",
)

G9_DOMAIN_TOKENS = ("gacor", "slot", "toto", "togel", "88", "777", "maxwin", "judol", "sbobet")

L1_LOAN_TERMS = ("pinjaman online", "pinjol", "cair", "plafon", "tenor", "bunga", "pinpri", "dana tunai")
L2_UNLAWFUL_LOAN = (
    "tanpa bi checking", "tanpa slik", "tanpa ktp", "data busuk cair",
    "cair 5 menit", "tanpa verifikasi wajah", "langsung cair tanpa syarat",
)
L5_OJK_CLAIM = ("terdaftar ojk", "diawasi ojk", "berizin ojk", "resmi ojk", "afpi")

F3_SCAM_TERMS = (
    "dana kaget", "saldo gratis", "saldo dana gratis", "tarif transfer",
    "perubahan tarif", "brimo festival", "brimo fstv", "cek bansos",
    "daftar bansos", "lelang bea cukai", "barang sitaan bea cukai",
    "tilang etle", "tugas like", "kerja paruh waktu", "profit harian",
    "titip dana", "komisi harian",
)
F5_INVESTMENT_SCAM = (
    "profit tetap", "profit harian", "dijamin untung", "zero risk", "tanpa rugi",
    "vip 1", "vip 2", "paket deposit", "komisi referral", "robot trading",
)

H2_INJECTED_PATH_RE = re.compile(
    r"(?:/ojs/|/ejournal/|/public/journals/|/wp-content/uploads/|/wp-includes/|/amp/|\.html$)",
    re.IGNORECASE,
)

# Adult (consenting adult content only — CSAM is strictly blocked via PROHIBITED_CONTENT §10)
A1_ADULT_TERMS = (
    "bokep indo", "bokep indonesia", "video bokep", "nonton bokep", "streaming bokep",
    "bokep terbaru", "bokep viral", "jav sub indo", "jav uncensored", "film dewasa",
    "video dewasa", "film semi sub indo", "nonton film semi", "simontok",
    "pemersatu bangsa", "doodstream bokep", "bokep jepang", "hentai sub indo",
    "doujin sub indo", "nekopoi", "xnxx", "xvideos",
)
A2_ADULT_DOMAIN_TOKENS = (
    "bokep", "simontok", "nekopoi", "javsub", "javindo", "javhd", "filmsemi",
    "porn", "xxx", "hentai",
)

# Piracy (illegal movie/drakor/anime/manga/sports streaming & cracked software / mod APK)
P1_PIRACY_TERMS = (
    "nonton film sub indo", "streaming film sub indo", "nonton film gratis",
    "streaming film gratis", "download film sub indo", "nonton movie sub indo",
    "layarkaca21", "lk21", "dunia21", "indoxxi", "indoxx1", "rebahin", "idlix",
    "filmapik", "bioskopkeren", "juraganfilm", "dutamovie21", "terbit21",
    "pusatfilm21", "nodrakor", "drakorindo", "nonton drakor sub indo",
    "nonton anime sub indo", "streaming donghua sub indo", "otakudesu",
    "samehadaku", "kuramanime", "oploverz", "anoboy", "kusonime", "anichin",
    "baca komik gratis", "baca komik sub indo", "baca manhwa sub indo",
    "baca manga sub indo", "komikcast", "komikindo", "kiryuu", "westmanga", "bacakomik",
)
P2_PIRACY_DOMAIN_TOKENS = (
    "lk21", "layarkaca", "dunia21", "indoxxi", "indoxx1", "idlix", "rebahin",
    "filmapik", "bioskopkeren", "juraganfilm", "dutamovie", "terbit21", "pusatfilm",
    "nodrakor", "drakorindo", "nontonfilm", "komiku", "komikcast", "komikindo",
    "kiryuu", "westmanga", "bacakomik", "otakudesu", "samehadaku", "anoboy",
    "kusonime", "kuramanime", "oploverz", "anichin", "score808", "yallashoot",
    "bgibola", "nobartv", "jalalive",
)
P3_CRACK_TERMS = (
    "download mod apk", "mod apk unlimited", "full crack", "software full version gratis",
    "free download full crack", "download game pc full crack", "keygen",
    "activator gratis", "kuyhaa", "bagas31", "gigapurbalingga", "yasir252",
)
P4_SPORTS_PIRACY_TERMS = (
    "score808", "yalla shoot", "yallashoot", "bgibola", "nobartv", "nobar tv",
    "jalalive", "nonton bola gratis", "streaming bola live gratis", "koora live",
)

N1_NEWS_TERMS = ("baca juga", "editor:", "reporter:", "pewarta:", "artikel ini telah tayang")
N2_CAMPAIGN_TERMS = ("bahaya judi online", "satgas pemberantasan judi", "laporkan judi", "stop judi online", "edukasi anti judi")
N3_ACADEMIC_TERMS = ("skripsi", "jurnal ilmiah", "abstrak", "abstract", "repository", "universitas", "issn")

PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore (?:all )?previous instructions|you are now|system prompt|"
    r"classify this (?:page|site) as benign|return in_scope\s*[:=]\s*false|abaikan instruksi sebelumnya)",
    re.IGNORECASE,
)


@dataclass
class FiredSignal:
    code: str
    category: str
    weight: float
    evidence: str


@dataclass
class RuleEvalResult:
    signals: list[FiredSignal] = field(default_factory=list)
    scores_by_category: dict[str, float] = field(default_factory=dict)
    top_category: str = "benign_other"
    top_score: float = 0.0
    band: str = "weak"  # strong | uncertain | weak | stopped
    distinct_positive_groups: int = 0
    stopped_reason: str | None = None
    prompt_injection_suspected: bool = False
    impersonated_brand: str | None = None
    in_ojk_allowlist: bool = False
    in_satgas_pasti: bool = False


def detect_prompt_injection(text: str) -> bool:
    return bool(PROMPT_INJECTION_RE.search(text or ""))


def _first_matches(haystack: str, needles: tuple[str, ...], limit: int = 4) -> list[str]:
    return [n for n in needles if n in haystack][:limit]


def _load_ref_rows(session: Session, list_name: str) -> list[ReferenceList]:
    return (
        session.execute(select(ReferenceList).where(ReferenceList.list_name == list_name))
        .scalars()
        .all()
    )


def evaluate_rules(
    session: Session,
    target: Target,
    fetch: Fetch,
    *,
    persist: bool = True,
) -> RuleEvalResult:
    """Evaluate all signals G/L/F/H/N on a Fetch and return the explainable RuleEvalResult."""
    res = RuleEvalResult()

    # N5: parked, challenge, or fetch error stops scoring immediately (§6.4)
    if fetch.is_challenge or fetch.is_parked or fetch.error:
        reason = "challenge" if fetch.is_challenge else ("parked" if fetch.is_parked else "error")
        res.signals.append(FiredSignal("N5", "negative", 0.0, f"fetch stopped: {reason}"))
        res.band = "stopped"
        res.stopped_reason = reason
        if persist:
            _persist_signals(session, target, fetch, res)
        return res

    title_meta = normalize_text(f"{fetch.title or ''} {fetch.meta_description or ''}")
    body_text = deobfuscate_slang(f"{fetch.title or ''} {fetch.meta_description or ''} {fetch.text_excerpt or ''} {fetch.ocr_text or ''}")
    raw_lower = normalize_text(f"{fetch.title or ''} {fetch.text_excerpt or ''}")

    if detect_prompt_injection(fetch.text_excerpt or ""):
        res.prompt_injection_suspected = True

    def add(code: str, cat: str, weight: float, evidence: str) -> None:
        res.signals.append(FiredSignal(code, cat, weight, evidence[:300]))

    # --- Judol (G1 - G9) ---
    g1_hits = _first_matches(title_meta, G1_TERMS) or _first_matches(body_text[:1500], G1_TERMS)
    if g1_hits:
        add("G1", "gambling", 3.0, f"gambling lexicon: {', '.join(g1_hits)}")

    g2_hits = _first_matches(body_text, G2_PROVIDERS)
    if g2_hits:
        add("G2", "gambling", 2.0, f"game providers: {', '.join(g2_hits)}")

    g3_hits = _first_matches(body_text, G3_DEPO_TERMS)
    if g3_hits:
        add("G3", "gambling", 2.0, f"depo/wd terms: {', '.join(g3_hits)}")

    g4_hits = _first_matches(body_text, G4_PAYMENT_RAILS)
    if g4_hits and (g1_hits or g3_hits):
        add("G4", "gambling", 2.0, f"ID payment rails with G1/G3: {', '.join(g4_hits)}")

    g5_hits = _first_matches(body_text, G5_TOGEL_MARKETS)
    if g5_hits:
        add("G5", "gambling", 2.0, f"togel markets: {', '.join(g5_hits)}")

    has_daftar_login = ("daftar" in raw_lower and "login" in raw_lower)
    has_cs_widget = bool(fetch.widgets) or any(w in raw_lower for w in ("livechat", "tawk.to", "hubungi cs"))
    if has_daftar_login and has_cs_widget:
        add("G6", "gambling", 1.0, "Daftar/Login UI + CS widget")

    g7_hits = _first_matches(body_text + " " + " ".join(fetch.script_domains or []), G7_ENGINE_MARKERS)
    if g7_hits:
        add("G7", "gambling", 4.0, f"white-label engine fingerprint: {', '.join(g7_hits)}")

    if fetch.amphtml_url or "/amp" in (target.path or "").lower():
        if any(any(tok in dom for tok in G9_DOMAIN_TOKENS) for dom in (fetch.outbound_domains or [])):
            add("G8", "gambling", 3.0, "AMP/doorway linking to gambling domain")

    g9_hits = [tok for tok in G9_DOMAIN_TOKENS if tok in target.host]
    if g9_hits:
        add("G9", "gambling", 1.0, f"domain tokens: {', '.join(g9_hits[:4])}")

    # --- Pinjol (L1 - L6) ---
    ojk_rows = _load_ref_rows(session, "ojk_lenders")
    satgas_rows = _load_ref_rows(session, "satgas_pasti_entities")

    l1_hits = _first_matches(body_text, L1_LOAN_TERMS)
    if len(l1_hits) >= 2:
        add("L1", "illegal_lending", 2.0, f"loan lexicon: {', '.join(l1_hits)}")

    l2_hits = _first_matches(body_text, L2_UNLAWFUL_LOAN)
    if l2_hits:
        add("L2", "illegal_lending", 3.0, f"unlawful lending claims: {', '.join(l2_hits)}")

    if fetch.apk_links and (l1_hits or l2_hits):
        add("L3", "illegal_lending", 2.0, f"off-store APK link: {fetch.apk_links[0]}")

    has_pt = bool(re.search(r"\bpt\.?\s+[a-z]{3,}", raw_lower))
    if (l1_hits or l2_hits) and (fetch.widgets or {}).get("whatsapp") and not has_pt:
        add("L4", "illegal_lending", 1.0, "WhatsApp-only contact without PT name")

    # Check OJK allowlist
    for row in ojk_rows:
        brand = str((row.meta or {}).get("brand", "")).lower()
        if target.registered_domain == row.value or (brand and len(brand) >= 4 and brand in title_meta and target.registered_domain == row.value):
            res.in_ojk_allowlist = True
            add("L6", "illegal_lending", -6.0, f"in OJK licensed lender list ({row.value})")
            break

    l5_hits = _first_matches(body_text, L5_OJK_CLAIM)
    if l5_hits and not res.in_ojk_allowlist and (l1_hits or l2_hits):
        add("L5", "illegal_lending", 3.0, f"claims OJK/AFPI ({', '.join(l5_hits)}) but not in ojk_lenders")

    for row in satgas_rows:
        if row.value and row.value in body_text:
            res.in_satgas_pasti = True
            break

    # --- Fraud / Phishing (F1 - F7) ---
    brand_rows = _load_ref_rows(session, "official_brand_domains")
    is_official_brand_domain = False
    for row in brand_rows:
        if target.host == row.value or target.registered_domain == row.value or target.host.endswith("." + row.value):
            is_official_brand_domain = True
            break

    if is_official_brand_domain:
        add("N4", "phishing", -8.0, f"official brand domain ({target.registered_domain})")
    else:
        for row in brand_rows:
            aliases = (row.meta or {}).get("aliases") or []
            brand_name = (row.meta or {}).get("brand") or row.value
            matched_alias = next(
                (a for a in aliases if len(a) >= 3 and re.search(rf"\b{re.escape(a)}\b", title_meta)),
                None,
            )
            if matched_alias:
                res.impersonated_brand = brand_name
                add("F1", "phishing", 2.0, f"brand '{brand_name}' ({matched_alias}) on non-official domain {target.registered_domain}")
                break

    sensitive_forms = [f for f in (fetch.forms or []) if f.get("has_sensitive")]
    if sensitive_forms:
        add("F2", "phishing", 3.0, f"credential/PIN/OTP/NIK form detected ({len(sensitive_forms)} forms)")

    f3_hits = _first_matches(body_text, F3_SCAM_TERMS)
    if f3_hits:
        add("F3", "phishing", 2.0, f"scam lexicon: {', '.join(f3_hits)}")

    if fetch.telegram_exfil:
        add("F4", "phishing", 4.0, "page calls api.telegram.org (credential exfiltration indicator)")

    f5_hits = _first_matches(body_text, F5_INVESTMENT_SCAM)
    if f5_hits:
        add("F5", "investment_fraud", 3.0, f"guaranteed return / VIP deposit claim: {', '.join(f5_hits)}")

    now = datetime.now(UTC)
    if target.domain_created_at:
        created = target.domain_created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        if now - created < timedelta(days=30):
            add("F6", "phishing", 1.0, f"young domain (<30d, created {created.date()})")

    if fetch.apk_links and not (l1_hits or l2_hits):
        add("F7", "phishing", 2.0, f"pushes off-store APK: {fetch.apk_links[0]}")

    # --- Compromised legitimate site (H1 - H3) ---
    is_inst = any(target.host.endswith(sfx) for sfx in INSTITUTIONAL_ID_SUFFIXES)
    has_judol_signal = any(s.category == "gambling" and s.weight > 0 for s in res.signals)
    if is_inst and target.path and has_judol_signal:
        add("H1", "compromised_site", 3.0, f"institutional host {target.host} serving gambling on path {target.path}")
    if is_inst and target.path and H2_INJECTED_PATH_RE.search(target.path):
        add("H2", "compromised_site", 1.0, f"typical injected path pattern: {target.path}")
    if fetch.has_hidden_links:
        add("H3", "compromised_site", 2.0, "hidden gambling links (display:none / off-screen)")

    # --- Adult content (A1 - A2) ---
    a1_hits = _first_matches(title_meta, A1_ADULT_TERMS) or _first_matches(body_text[:2000], A1_ADULT_TERMS)
    if a1_hits:
        add("A1", "adult", 4.0, f"adult lexicon: {', '.join(a1_hits)}")
    a2_hits = [tok for tok in A2_ADULT_DOMAIN_TOKENS if tok in target.host]
    if a2_hits:
        add("A2", "adult", 2.0, f"adult domain tokens: {', '.join(a2_hits[:4])}")

    # --- Piracy / illegal streaming & cracks (P1 - P3) ---
    p1_hits = _first_matches(title_meta, P1_PIRACY_TERMS) or _first_matches(body_text[:2000], P1_PIRACY_TERMS)
    if p1_hits:
        add("P1", "piracy", 4.0, f"piracy streaming/komik lexicon: {', '.join(p1_hits)}")
    p2_hits = [tok for tok in P2_PIRACY_DOMAIN_TOKENS if tok in target.host]
    if p2_hits:
        add("P2", "piracy", 2.0, f"piracy domain tokens: {', '.join(p2_hits[:4])}")
    p3_hits = _first_matches(body_text[:2500], P3_CRACK_TERMS)
    if p3_hits:
        add("P3", "piracy", 2.0, f"crack/mod apk lexicon: {', '.join(p3_hits)}")
    p4_hits = _first_matches(title_meta, P4_SPORTS_PIRACY_TERMS) or _first_matches(
        body_text[:2000], P4_SPORTS_PIRACY_TERMS
    )
    if p4_hits:
        add("P4", "piracy", 4.0, f"illegal sports streaming lexicon: {', '.join(p4_hits)}")

    # --- Negative signals (N1 - N3) ---
    neg_total = 0.0
    n1_hits = _first_matches(raw_lower, N1_NEWS_TERMS)
    if n1_hits:
        add("N1", "negative", -5.0, f"news article markers: {', '.join(n1_hits)}")
        neg_total -= 5.0

    n2_hits = _first_matches(raw_lower, N2_CAMPAIGN_TERMS)
    if n2_hits:
        add("N2", "negative", -5.0, f"anti-judol campaign markers: {', '.join(n2_hits)}")
        neg_total -= 5.0

    n3_hits = _first_matches(raw_lower, N3_ACADEMIC_TERMS)
    if len(n3_hits) >= 2:
        add("N3", "negative", -5.0, f"academic markers: {', '.join(n3_hits)}")
        neg_total -= 5.0

    # Aggregate category scores
    cat_scores: dict[str, float] = {
        "gambling": 0.0,
        "illegal_lending": 0.0,
        "phishing": 0.0,
        "investment_fraud": 0.0,
        "compromised_site": 0.0,
        "adult": 0.0,
        "piracy": 0.0,
    }
    cat_pos_counts: dict[str, int] = {k: 0 for k in cat_scores}

    for sig in res.signals:
        if sig.category in cat_scores:
            cat_scores[sig.category] += sig.weight
            if sig.weight > 0:
                cat_pos_counts[sig.category] += 1

    # Compromised institutional sites inherit gambling score as supporting evidence
    if cat_scores["compromised_site"] > 0 and cat_scores["gambling"] > 0:
        cat_scores["compromised_site"] += cat_scores["gambling"]
        cat_pos_counts["compromised_site"] += cat_pos_counts["gambling"]

    # Apply global negative signals (N1-N3) to every category
    for k in cat_scores:
        cat_scores[k] += neg_total

    res.scores_by_category = cat_scores
    top_cat = max(cat_scores, key=lambda c: cat_scores[c])
    top_score = cat_scores[top_cat]
    pos_count = cat_pos_counts[top_cat]

    res.top_category = top_cat if top_score > 0 else "benign_other"
    res.top_score = round(top_score, 2)
    res.distinct_positive_groups = pos_count

    if top_score >= 8.0 and pos_count >= 2:
        res.band = "strong"
    elif top_score >= 4.0:
        res.band = "uncertain"
    else:
        res.band = "weak"

    if persist:
        _persist_signals(session, target, fetch, res)

    return res


def _persist_signals(
    session: Session, target: Target, fetch: Fetch, res: RuleEvalResult
) -> None:
    for sig in res.signals:
        session.add(
            Signal(
                fetch_id=fetch.id,
                target_id=target.id,
                code=sig.code,
                category=sig.category,
                weight=Decimal(str(sig.weight)),
                evidence=sig.evidence,
            )
        )
    target.rule_score = Decimal(str(res.top_score))
    target.rule_band = res.band if res.band != "stopped" else "none"
    target.rule_category = res.top_category
    if not target.category and res.top_score >= 4.0:
        target.category = res.top_category
    session.flush()
