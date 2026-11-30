# Panduan Review Manual di Halaman `/targets/{id}` (Radar)

Dokumen ini adalah panduan praktis cara menggunakan halaman detail target **`http://localhost:8080/targets/<id>`** untuk melakukan review manual — terutama untuk kasus **konten ilegal yang tidak langsung terlihat di layar** (*hidden HTML*, SEO spam/poisoning, *cloaking*, dan *redirect*).

> **Catatan akses:** Pastikan SSH/IAP tunnel ke VM sudah aktif agar `http://localhost:8080` bisa dibuka di browser:
> ```bash
> gcloud compute ssh radar-vm --zone=asia-southeast2-a --tunnel-through-iap -- -L 8080:localhost:8080
> ```

---

## 1. Mengenal Bagian Halaman `/targets/{id}`

Dari atas ke bawah, halaman detail target berisi 5 bagian utama:

1. **Header & Badge Status**
   - Menampilkan `submit_url`, `event_key` (kunci deduplikasi hackathon), `type` (`dedicated_domain`, `compromised_path`, `platform_hosted`, `hub_page`, dll.), `source`, `wave`, dan `dup_risk`.
   - Badge penting:
     - `DO NOT FETCH` (merah) — terkena Stage 0 Safety Gate (webshell, `.apk`, panel admin, dump data). **JANGAN dibuka di browser!**
     - `CLOAKING` (kuning) — konten berbeda antara kunjungan langsung vs dari Google/mobile.
   - Tombol **`Next Manual →`** di pojok kanan atas untuk loncat ke target manual berikutnya tanpa simpan perubahan.

2. **Manual Verification Instructions (kotak border kuning)**
   - Muncul jika target masuk antrean manual (`needs_manual`).
   - Menampilkan kode alasan (mis. `CLOAKING`, `BOT_CHALLENGE`, `GEO_OR_ISP_BLOCK`, `LICENSE_OJK_LENDING`, `CONFLICT`, `LOW_CONFIDENCE`, `SENSITIVE_DO_NOT_OPEN`) dan langkah cek spesifik untuk URL ini.
   - Jika ada tombol seperti **`Open OJK Portal ↗`**, klik untuk langsung cek legalitas pinjol/investasi.

3. **Reviewer Decision (Form Keputusan)**
   - **Category:** pilih kategori ilegal yang tepat (`gambling`, `compromised_site`, `illegal_lending`, `phishing`, `investment_fraud`, `scam_other`, `adult`, `piracy`, atau `benign_other` jika bersih).
   - **Judge visible on direct visit?:**
     - `Yes — visible directly (Bulk Wave 1/2)` → konten ilegal langsung kelihatan saat juri membuka URL secara normal.
     - `No — cloaked / Google-only (Single Wave 3 + note)` → halaman terlihat bersih/normal saat dibuka langsung, sehingga **wajib masuk Single Submission (Wave 3)** disertai catatan agar juri tahu harus cek di mana.
   - **140-char Indonesian submission note:** catatan maksimal **140 karakter** berbahasa Indonesia khusus untuk single submission (Wave 3).
   - **Review notes:** catatan internal tim (tidak dikirim ke juri).
   - **Tombol & Shortcut Keyboard** (saat kursor tidak sedang di kotak input):
     - **`V`** → `Valid (V)` (simpan `manual_valid` & otomatis lanjut ke target berikutnya)
     - **`R`** → `Reject (R)` (simpan `manual_rejected` — situs bersih, parked, mati, atau false positive)
     - **`H`** → `Hold (H)` (simpan `on_hold` — sensitif, ragu-ragu, atau butuh diskusi)
   - **Approve Cluster #X Siblings:** muncul jika target tergabung dalam cluster situs kembar (favicon/DOM/analytics sama) dan sudah ada minimal 3 sampel valid. Bisa dipakai untuk approve massal saudara satu template-nya.

4. **Fired Rule Signals & LLM Classifications**
   - **Fired Rule Signals:** daftar sinyal aturan otomatis (mis. `G1` kata kunci judol, `H1` situs `.ac.id`/`.go.id` tersusup, `H3` hidden links, `F2` form PIN/OTP/NIK) beserta skor dan potongan buktinya.
   - **LLM Classifications:** hasil analisis DeepSeek / Gemini (`category`, `in_scope`, `confidence`, `summary`, dan `evidence`).

5. **Fetches & Screenshots**
   - Menampilkan hasil kunjungan otomatis per profil: `mobile_direct`, `desktop_direct`, `mobile_google`, dan `http_probe`.
   - Perhatikan **`Final:`** (URL akhir setelah redirect), **`Title:`**, **gambar screenshot**, dan dropdown **`Visible text excerpt`** untuk melihat teks yang terekstrak.

---

## 2. Aturan Keselamatan Wajib Sebelum Membuka URL

- Jika ada badge merah **`DO NOT FETCH`** atau kode **`SENSITIVE_DO_NOT_OPEN`** (webshell, `.apk`/`.exe`, `.sql`/`.env`, `wp-admin`, file manager): **JANGAN PERNAH buka URL tersebut di browser/HP sendiri.** Biarkan **`Hold (H)`**.
- Jika harus membuka URL manual (mis. karena `BOT_CHALLENGE` atau `GEO_OR_ISP_BLOCK`), gunakan **Incognito/Private tab**, **jangan login**, **jangan isi form**, dan **jangan download file apa pun**.

---

## 3. Cara Menangani Kasus Konten Ilegal yang TIDAK Terlihat Langsung

Ini bagian paling krusial karena **juri hackathon membuka link secara manual**. Jika saat dibuka halaman tampak seperti web kampus/pemda/toko biasa, juri kemungkinan besar akan langsung me-reject kecuali kita masukkan ke **Wave 3 (Single Entry)** dengan catatan yang jelas menunjuk lokasi bukti ilegalnya.

### Kasus A — Hidden HTML / SEO Spam (Disembunyikan dengan CSS atau Atribut HTML)

**Ciri-ciri di `/targets/{id}`:**
- Screenshot `desktop_direct` dan `mobile_direct` terlihat **100% normal** (misalnya halaman berita kampus `.ac.id`, profil dinas `.go.id`, atau toko biasa).
- Tapi di **Fired Rule Signals** atau **LLM Classifications** muncul bukti kata kunci judol (`slot gacor`, `situs toto`, `maxwin`, `togel 4d`) atau sinyal hidden link.
- Di dropdown **`Visible text excerpt`**, teks judol sering ikut terekstrak walau di screenshot tidak kelihatan.

**Contoh kode HTML yang sering ditemui:**

1. Disembunyikan dengan `display:none` atau `visibility:hidden`:
   ```html
   <div style="display:none">
     <a href="https://jerukbet-fresh.com/daftar">Slot Gacor Maxwin Situs Toto 4D Resmi</a>
   </div>
   ```
2. Dilempar ke luar layar (*off-screen*):
   ```html
   <div style="position:absolute; left:-9999px; top:-9999px">
     Daftar bandar togel online deposit QRIS 10k:
     <a href="https://mirror-toto88.xyz/">Link Alternatif</a>
   </div>
   ```
3. Ukuran nol / transparan / kelas screen-reader / `<noscript>`:
   ```html
   <div style="font-size:0px; height:0; overflow:hidden">slot gacor pragmatic play</div>
   <div class="sr-only"><a href="https://gacor88.vip">RTP Live Slot88</a></div>
   <noscript><a href="https://slotmaxwin.xyz">Situs Slot Online</a></noscript>
   ```

**Cara memverifikasi:**
1. Buka URL di tab Incognito, tekan **`Ctrl + U`** (*View Page Source*) atau **`Ctrl + Shift + I`** (*Inspect Element*).
2. Tekan **`Ctrl + F`**, lalu cari kata kunci yang muncul di kolom *Signals* / *LLM Evidence* (mis. `slot`, `gacor`, `toto`, `maxwin`, `togel`, atau nama brand judolnya).
3. Jika teks/link judol benar-benar ada di source HTML tetapi tidak tampil di layar → **Valid (Non-Visible)**.

**Cara mengisi form di `/targets/{id}`:**
- **Category:** `compromised_site` (jika web resmi/kampus/toko yang disusupi) atau `gambling` (jika memang domain spam khusus judol).
- **Judge visible on direct visit?:** pilih **`No — cloaked / Google-only (Single Wave 3 + note)`**.
- **140-char Indonesian submission note:** sebutkan **cara cek** + **kata kunci yang dicari** (maks. 140 karakter). Contoh:
  ```text
  Konten judol disembunyikan di kode HTML (display:none), tidak tampak di layar. Buka view-source (Ctrl+U), cari "slot gacor".
  ```
- Klik **`Valid (V)`**.

---

### Kasus B — Kata Kunci Judol Hanya di `<title>` / `<meta>` (SEO Poisoning)

**Ciri-ciri:**
- Halaman tampil normal (atau halaman kosong/artikel biasa), tapi di bagian **Fetches** kolom **`Title:`** bertuliskan judul judol, atau sinyal `G1` hanya terpicu di meta tag.

**Contoh HTML:**
```html
<head>
  <title>SLOT GACOR MAXWIN HARI INI - Jurnal Riset Kampus</title>
  <meta name="description" content="Daftar situs toto togel 4d resmi deposit QRIS DANA.">
</head>
```

**Cara mengisi form:**
- **Category:** `compromised_site` (atau `gambling`).
- **Judge visible on direct visit?:** **`No — cloaked / Google-only (Single Wave 3 + note)`**.
- **140-char Indonesian submission note:**
  ```text
  Kata kunci judol disusupkan di tag title/meta HTML walau isi halaman tampak normal. Buka view-source (Ctrl+U), cari "slot gacor".
  ```
- Klik **`Valid (V)`**.

---

### Kasus C — Cloaking (Konten Judol Hanya Muncul dari Google / Mobile)

**Ciri-ciri:**
- Ada badge **`CLOAKING`** di header atau kode check **`CLOAKING`** di kotak instruksi.
- Screenshot `desktop_direct` / `mobile_direct` tampil bersih (atau 404/halaman toko), sedangkan **`mobile_google`** (dengan `Referer: https://www.google.com/`) atau snippet hasil pencarian menampilkan halaman judol.

**Cara memverifikasi:**
1. Lihat perbandingan screenshot `desktop_direct` vs `mobile_google` di bagian **Fetches & Screenshots**.
2. Jika masih ragu, cari URL/domain tersebut di Google lewat HP (Incognito) lalu klik dari hasil pencarian Google.

**Cara mengisi form:**
- **Category:** `compromised_site` atau `gambling`.
- **Judge visible on direct visit?:** **`No — cloaked / Google-only (Single Wave 3 + note)`**.
- **140-char Indonesian submission note:**
  ```text
  Halaman memakai cloaking: tampak normal saat dibuka langsung, konten judol muncul jika diakses lewat pencarian Google (mobile).
  ```
- Klik **`Valid (V)`**.

---

### Kasus D — Doorway / Redirect (Meta Refresh, JS `location`, atau Base64 `atob()`)

**Contoh HTML doorway:**
```html
<meta http-equiv="refresh" content="0; url=https://jerukbet-fresh.com/">
<!-- atau via JavaScript -->
<script>
  var u = atob("aHR0cHM6Ly9qZXJ1a2JldC1mcmVzaC5jb20v");
  window.location = u;
</script>
```

**Perbedaan penting saat mengisi `Judge visible`:**
- **Redirect terjadi otomatis saat dibuka langsung** (di **Fetches** kolom `Final:` sudah pindah ke domain judol, atau saat dibuka langsung langsung melempar ke web judol):
  - Pilih **`Yes — visible directly (Bulk Wave 1/2)`** karena juri yang membuka URL akan langsung melihat situs judolnya.
- **Redirect hanya jalan lewat Google / butuh klik dari bio-link hub (`linktr.ee`, `heylink.me`, `s.id`):**
  - Pilih **`No — cloaked / Google-only (Single Wave 3 + note)`** dan tulis note singkat, misalnya:
    ```text
    Halaman hub/pengalih yang memuat tautan ke situs judol (jerukbet-fresh.com); cek tombol/link keluar pada halaman.
    ```

*(Info tambahan: Radar otomatis mengekstrak link tujuan hidden HTML & redirect JS/atob tersebut menjadi target baru terpisah, jadi domain tujuan akhirnya juga ikut diverifikasi.)*

---

### Kasus E — Bot Challenge / Cloudflare / Geo-Block (`BOT_CHALLENGE`, `GEO_OR_ISP_BLOCK`)

**Ciri-ciri:**
- Screenshot di Radar hanya menampilkan *"Just a moment..."*, Cloudflare CAPTCHA, *"Access Denied"*, atau gagal dimuat (`ERR`) karena situs memblokir IP datacenter GCP.

**Cara memverifikasi:**
1. Buka URL di browser HP/laptop menggunakan jaringan internet Indonesia (seluler / Wi-Fi rumah) dalam mode Incognito.
2. **Jika terbuka dan konten ilegal langsung terlihat jelas:**
   - **Category:** sesuai konten (`gambling`, `phishing`, `adult`, `piracy`, dll.).
   - **Judge visible:** **`Yes — visible directly (Bulk Wave 1/2)`**.
   - Klik **`Valid (V)`**.
3. **Jika situs memang mati, domain parkir (*domain for sale*), atau situs resmi/bersih:**
   - Klik **`Reject (R)`** (tulis singkat di *Review notes*, mis. `parked` / `404` / `benign`).

---

## 4. Cheat Sheet Cepat (Ringkasan Keputusan)

| Yang Kamu Lihat | Category | Judge Visible | Contoh `submission_note` (≤140 karakter) | Keputusan |
|---|---|---|---|---|
| Judol tampil jelas langsung di screenshot | `gambling` / `compromised_site` | `Yes` (Bulk W1/W2) | *(kosongkan saja)* | **Valid (V)** |
| Halaman tampak bersih, tapi ada judol di `display:none` / off-screen HTML | `compromised_site` / `gambling` | `No` (Wave 3) | `Konten judol disembunyikan di kode HTML (display:none), tidak tampak di layar. Buka view-source (Ctrl+U), cari "slot gacor".` | **Valid (V)** |
| Halaman tampak bersih, judol hanya di `<title>` / `<meta>` | `compromised_site` / `gambling` | `No` (Wave 3) | `Kata kunci judol hanya ada di tag title/meta HTML, tidak tampak di halaman. Buka view-source (Ctrl+U), cari "slot gacor".` | **Valid (V)** |
| Cloaking (hanya muncul kalau klik dari Google / mobile) | `compromised_site` / `gambling` | `No` (Wave 3) | `Halaman memakai cloaking: tampak normal saat dibuka langsung, konten judol muncul jika diakses lewat pencarian Google.` | **Valid (V)** |
| Doorway otomatis redirect ke situs judol saat dibuka langsung | `gambling` / `compromised_site` | `Yes` (Bulk W1/W2) | *(kosongkan saja)* | **Valid (V)** |
| Bio-link hub (`linktr.ee`, `heylink.me`, `s.id`) menuju judol | `gambling` | `No` (Wave 3) | `Halaman hub/pengalih yang mengarah ke situs judol; cek daftar tombol/link keluar pada halaman.` | **Valid (V)** |
| Situs streaming bajakan / dewasa tampil jelas | `piracy` / `adult` | `Yes` (otomatis ke Wave 4) | *(kosongkan saja)* | **Valid (V)** |
| Situs bersih, berita, parked, mati/404 tanpa konten ilegal | `benign_other` | *(biarkan)* | *(kosongkan)* | **Reject (R)** |
| Badge merah `DO NOT FETCH` / webshell / `.apk` / admin panel | *(biarkan)* | *(biarkan)* | *(kosongkan)* | **Hold (H)** — JANGAN BUKA |
