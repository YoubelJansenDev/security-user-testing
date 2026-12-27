# SentinelUX (`security-user-testing`)

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178C6?logo=typescript&logoColor=white)
![Playwright](https://img.shields.io/badge/Playwright-Chromium-2EAD33?logo=playwright&logoColor=white)

**SentinelUX** adalah **Security & UX Audit Engine** berbasis CLI, AI Coding Agent, dan GitHub Actions (tanpa Web Dashboard) yang membantu pengembang mengaudit aplikasi web sebelum rilis ke produksi.

Dalam satu perintah, SentinelUX menjalankan **Audit Keamanan Defensif 28 Poin** sekaligus **Simulasi Pengalaman Pengguna (User Testing + Audit Gambar Berat & Performa)**, lalu menerbitkan **dua dokumen laporan terpisah** dalam format **Markdown (`.md`)**, **HTML (`.html`)**, dan **PDF (`.pdf`)**.

---

## Untuk Apa Repositori Ini?

Banyak aplikasi web diluncurkan dengan celah keamanan yang terlewat (seperti header keamanan kosong, CORS terlalu longgar, API privat tanpa proteksi, atau *secret* bocor) serta masalah kenyamanan pengguna (alur login/form membingungkan, *console error*, atau gambar PNG/JPEG terlalu besar yang membuat website lambat).

**SentinelUX** dirancang untuk mengatasi kedua hal tersebut sekaligus:
1. **Dokumen 1 — Security Audit Report (`security-report.{md,html,pdf}`):**
   Menilai keamanan aplikasi secara **defensif & non-destruktif** berdasarkan **28 Poin Checklist Keamanan & Performa Pra-Peluncuran**, merangkum **apa yang sudah bagus**, **celah/kekurangan**, bukti teknis, tingkat keparahan, langkah perbaikan, dan poin yang perlu verifikasi manual (`MANUAL_CHECK`).
2. **Dokumen 2 — User Experience, Performance & Image Report (`user-report.{md,html,pdf}`):**
   Mensimulasikan pengguna nyata menggunakan **Playwright (Desktop & Mobile)** untuk mengevaluasi **alur yang sudah mulus**, **bagian yang membingungkan/bermasalah bagi user**, *console/network errors*, aksesibilitas (`axe-core`), *Core Web Vitals*, serta **audit gambar berat** (format non-WebP/AVIF, ukuran file besar, resolusi *oversized*, dan penerapan `loading="lazy"` *below-the-fold* vs *hero image*).

> **Catatan Etika & Keamanan:** Seluruh pemeriksaan di repositori ini bersifat **defensif dan non-destruktif** (tidak mengandung *exploit payload* atau skrip peretasan). Jalankan audit hanya pada website, server lokal, staging, atau repositori yang Anda miliki atau memiliki izin resmi untuk diuji.

---

## Fitur Utama

### 1. Audit Keamanan Defensif 28 Poin (Runtime + Opsional SAST/SCA)
- **Runtime Checks (cukup pakai `--url`):**
  - HTTPS & redirect otomatis dari HTTP (#13)
  - HTTP Security Headers: `CSP`, `HSTS`, `X-Frame-Options` / `frame-ancestors`, `X-Content-Type-Options: nosniff` (#15)
  - Kebijakan CORS aman — deteksi wildcard `*` & pantulan origin berisiko (#14)
  - Keamanan Cookie (`HttpOnly`, `Secure`, `SameSite`) & sinyal CSRF (#3)
  - Deteksi akses publik file sensitif (`/.env`, `/.git/HEAD`), rute debug terbuka, *directory listing*, dan kebocoran *stack trace*/mode debug (#4, #10, #16, #17, #18)
  - Pemindaian pola API key/secret pada HTML & bundel JS sisi browser (#9)
  - Uji kontrak API non-destruktif: endpoint privat menolak tanpa token (`401`/`403`), keberadaan header *rate-limiting*, dan validasi input sisi server (`400`/`422`) (#2, #5, #7)
- **Opsional SAST & Dependency Audit (tambahkan `--source <folder-kode>`):**
  - Hashing kata sandi (`Argon2id`/`bcrypt` vs `MD5`/`SHA-1`/`SHA-256`) (#1), pola konkatenasi SQL mentah & DOM XSS sink (#8), perhitungan harga/diskon sisi server (#6), kelengkapan `.gitignore` (#10), pencatatan data sensitif di log (#11), validasi upload *magic bytes*/UUID (#12), timeout HTTP eksternal (#19), `npm audit` (#25), serta strategi backup & monitoring (#26, #27)
- **Transparansi Penuh (#28):** Poin yang tidak dapat diverifikasi otomatis ditandai jelas sebagai `MANUAL_CHECK`.

### 2. Simulasi User, UX, Performa & Audit Gambar Berat
- **Simulasi Alur Pengguna (Desktop `1280x800` & Mobile `390x844`):** Menjalankan skenario kustom (*register*, *login*, isi form, klik navigasi) atau eksplorasi otomatis tautan internal, lengkap dengan tangkapan layar terkompresi (`WebP`).
- **Audit Gambar & Aset Berat (#21 & #22):**
  - Menandai gambar berat (default `> 200 KB`) yang memperlambat loading website.
  - Menandai format gambar lama (`PNG`/`JPEG`/`BMP`/`GIF` besar) yang sebaiknya dikonversi ke `WebP`/`AVIF`.
  - Menandai *oversized resolution* (dimensi asli jauh lebih besar dibanding ukuran render di layar).
  - Memverifikasi `loading="lazy"` pada gambar *below the fold* dan memberi peringatan jika **gambar utama (*hero / above the fold*)** salah memakai `loading="lazy"` (karena memperlambat LCP).
  - Mendeteksi *broken images* dan gambar tanpa atribut `alt`.
- **Performa & Aksesibilitas (#20, #23, #24):** Mengukur `LCP`, `CLS`, `TTFB`, deteksi *skeleton screen*, panggilan API lambat (kandidat *background job*), payload JSON list besar tanpa paginasi, *console/network errors*, dan audit WCAG A/AA via `@axe-core/playwright`.

### 3. Tiga Mode Analisis AI (`agent` | `api` | `none`)
| Mode | Kapan Dipakai? | Butuh API Key? |
| :--- | :--- | :---: |
| **`agent`** *(Agent-First)* | Dipakai langsung oleh AI Coding Agent (**Antigravity, Cursor, Claude Code**). Agent memakai kecerdasan & vision-nya sendiri untuk membaca `raw/*-findings.json` + *screenshot* WebP, lalu memanggil `npm run render`. | **Tidak perlu** |
| **`api`** *(Standalone / CI)* | Dijalankan mandiri di terminal atau GitHub Actions. Mendukung **Gemini** (default, multimodal), **OpenAI**, **Anthropic**, dan **Ollama** lokal via `.env`. | **Ya** *(kecuali Ollama)* |
| **`none`** *(Offline Fallback)* | Tanpa AI atau saat API *timeout* — tetap menghasilkan 2 dokumen laporan deterministik yang lengkap. | **Tidak perlu** |

---

## Cara Menggunakan

### Prasyarat
- **Node.js >= 20** (disarankan Node 22 LTS)
- **npm >= 10**

### Opsi A — Dipakai Langsung oleh AI Coding Agent (Antigravity / Cursor / Claude Code)
Repositori ini menyertakan [`SKILL.md`](SKILL.md) sehingga AI Coding Agent langsung memahami cara menggunakannya **tanpa perlu API key eksternal**.

Cukup berikan link repositori ini ke AI Agent Anda dengan contoh prompt:
> *"Saya punya repo `https://github.com/YoubelJansenDev/security-user-testing.git` untuk security audit dan user testing. Tolong manfaatkan repo ini (mode `--ai-mode agent`) untuk mengaudit aplikasi saya di `http://localhost:3000` beserta folder source code-nya, lalu hasilkan 2 laporan terpisah (Security & User/UX)."*

Agent akan secara otomatis:
1. Menginstal engine & menjalankan audit dengan `--ai-mode agent`.
2. Membaca hasil mentah ter-*redact* (`raw/security-findings.json`, `raw/user-findings.json`) dan meninjau *screenshot* WebP.
3. Menulis analisis AI terpisah (`raw/security-ai-analysis.json` dan `raw/user-ai-analysis.json`).
4. Menjalankan `npm run render -- --run-id <runId>` untuk menerbitkan dokumen `.md`, `.html`, dan `.pdf`.

---

### Opsi B — Menjalankan Sendiri di Terminal Lokal (CLI)

#### 1. Clone & Install
```bash
git clone https://github.com/YoubelJansenDev/security-user-testing.git
cd security-user-testing
npm install
npx playwright install chromium
```

#### 2. (Opsional) Konfigurasi AI API
Jika ingin memakai `--ai-mode api`, salin `.env.example` menjadi `.env`:
```bash
cp .env.example .env
```
Isi `AI_PROVIDER` (`gemini`, `openai`, `anthropic`, atau `ollama`) dan API key yang sesuai.

#### 3. Jalankan Audit
- **Audit URL staging/publik Anda (tanpa API key AI):**
  ```bash
  npm run audit -- --url https://staging.website-anda.com --ai-mode none
  ```
- **Audit server lokal (`localhost`) + SAST kode sumber penuh (28 poin):**
  ```bash
  npm run audit -- --url http://localhost:3000 --source ../aplikasi-anda --allow-local --ai-mode none
  ```
- **Audit lengkap dengan skenario user (register/login/form) & daftar endpoint API:**
  Salin dan sesuaikan [`config/audit.config.example.json`](config/audit.config.example.json), lalu jalankan:
  ```bash
  npm run audit -- --config ./config/audit.config.example.json --source ../aplikasi-anda --ai-mode api
  ```
- **Audit parsial (hanya Security atau hanya User/UX & Gambar):**
  ```bash
  npm run audit -- --url https://staging.website-anda.com --mode security --ai-mode none
  npm run audit -- --url https://staging.website-anda.com --mode user --ai-mode none
  ```

#### 4. Buka 2 Dokumen Laporan Terpisah
Setiap sesi audit membuat folder `reports/<runId>/` berisi dua dokumen independen:
```text
reports/<runId>/
├── security-report.md      # Dokumen 1: Laporan Keamanan (Markdown)
├── security-report.html    # Dokumen 1: Laporan Keamanan (HTML ter-sanitasi)
├── security-report.pdf     # Dokumen 1: Laporan Keamanan (PDF siap cetak A4)
├── user-report.md          # Dokumen 2: Laporan User, UX & Gambar (Markdown)
├── user-report.html        # Dokumen 2: Laporan User, UX & Gambar (HTML ter-sanitasi)
├── user-report.pdf         # Dokumen 2: Laporan User, UX & Gambar (PDF siap cetak A4)
└── raw/                    # Data JSON ter-redact, prompt agent, & screenshot WebP
```

---

### Opsi C — Otomatis di GitHub Actions CI/CD
Template workflow tersedia di [`.github/workflows/sentinel-audit.yml`](.github/workflows/sentinel-audit.yml).
1. Buka tab **Actions** -> **SentinelUX Security & User Audit** -> **Run workflow**.
2. Masukkan `target_url`, pilih `audit_mode` (`all` / `security` / `user`), dan `ai_mode` (`none` / `api`).
3. Jika memilih `ai_mode: api`, simpan API key Anda di **Settings -> Secrets and variables -> Actions** (`GEMINI_API_KEY`, dll.).
4. Unduh kedua laporan terpisah pada bagian **Artifacts -> `sentinel-ux-reports`**.

---

## Daftar Opsi CLI

| Opsi | Keterangan |
| :--- | :--- |
| `-u, --url <targetUrl>` | URL website/API target yang akan diaudit |
| `-c, --config <path>` | Path file konfigurasi JSON (skenario user, API endpoints, threshold gambar) |
| `-s, --source <dir>` | Opsional: folder kode sumber target untuk SAST & `npm audit` |
| `-m, --mode <mode>` | `all` (default) \| `security` \| `user` |
| `--ai-mode <aiMode>` | `agent` \| `api` \| `none` |
| `--ai-provider <provider>` | `gemini` (default) \| `openai` \| `anthropic` \| `ollama` |
| `--ai-model <model>` | Override nama model AI |
| `--allow-local` | Izinkan target `localhost`/IP privat (hanya untuk server dev lokal Anda) |
| `-o, --reports-dir <dir>` | Folder penyimpanan hasil laporan (default: `./reports`) |
| `--fail-on-critical` | Exit code `1` jika ada temuan keamanan `FAIL` berseverity `critical`/`high` |
| `--skip-pdf` | Hanya hasilkan `.md` dan `.html` tanpa render PDF |

---

## Struktur Repositori & Tech Stack

```text
security-user-testing/
├── src/
│   ├── cli/                # Entry point CLI (`audit` dan `render`)
│   ├── orchestrator/       # Pipeline Pre-flight -> Track 1 & 2 paralel -> AI -> Dual Export
│   ├── security/           # Track 1: runtime/ + sast/ + sca/ + checklist-28.ts
│   ├── user-testing/       # Track 2: runner.ts, image-auditor.ts, perf-auditor.ts, a11y-auditor.ts
│   ├── ai/                 # Prompts terpisah, multi-provider adapter & fallback deterministik
│   ├── reporters/          # Generator 2 dokumen terpisah (.md, sanitized .html, .pdf via Playwright)
│   ├── types/              # Definisi tipe TypeScript strict mode
│   └── utils/              # Zod schema, SSRF guard, path guard, log redactor, HTML sanitizer
├── config/                 # audit.config.example.json
├── .github/workflows/      # sentinel-audit.yml
├── tests/                  # Unit & E2E integration tests (Vitest)
├── docs/                   # PRD, WORKFLOW, ARCHITECTURE, SECURITY, DESIGN_SYSTEM
├── SKILL.md                # Panduan otomatis untuk AI Coding Agent
├── AGENTS.md               # Aturan pengembangan repositori untuk AI Agent
├── .env.example            # Template environment variables tanpa secret
└── LICENSE                 # MIT License
```

- **Tech Stack:** Node.js 20+, TypeScript (`strict`), Commander.js, Zod v4, Playwright (Chromium untuk E2E, kompresi WebP, & render PDF), `@axe-core/playwright`, Vitest v5.
- **Dokumentasi Lengkap:** [docs/PRD.md](docs/PRD.md) | [docs/WORKFLOW.md](docs/WORKFLOW.md) | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | [docs/SECURITY.md](docs/SECURITY.md)

---

## Keamanan Engine (Security Built-In)

SentinelUX sendiri menerapkan standar keamanan ketat ([docs/SECURITY.md](docs/SECURITY.md)):
- **SSRF Guard:** Hanya mengizinkan `http:`/`https:`, memblokir permanen alamat metadata cloud (`169.254.169.254`, `metadata.google.internal`), dan memblokir `localhost`/IP privat secara default kecuali flag `--allow-local` diaktifkan.
- **Path Traversal Guard:** Memvalidasi path `--source` dengan `realpathSync` (mendukung `ALLOWED_SAST_ROOT`) dan membatasi `runId` hanya pada format UUID v4.
- **Anti-Stored XSS pada Laporan:** Seluruh metadata target di-*escape* (`escapeHtml`), file HTML menerapkan `Content-Security-Policy` ketat, dan render PDF menonaktifkan eksekusi JavaScript (`javaScriptEnabled: false`).
- **Log & Report Redaction:** Menyaring otomatis token JWT, header `Authorization`, nilai cookie, API key, dan kata sandi uji skenario Playwright.

---

## Variabel `.env.example`

| Variabel | Default | Keterangan |
| :--- | :--- | :--- |
| `AI_MODE` | `api` | Mode AI default (`agent`, `api`, atau `none`) |
| `AI_PROVIDER` | `gemini` | Provider saat `AI_MODE=api` (`gemini`, `openai`, `anthropic`, `ollama`) |
| `AI_MODEL` | `gemini-2.5-flash` | Nama model AI |
| `GEMINI_API_KEY` | *(kosong)* | API key Google Gemini |
| `OPENAI_API_KEY` | *(kosong)* | API key OpenAI |
| `ANTHROPIC_API_KEY` | *(kosong)* | API key Anthropic |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | URL server Ollama lokal |
| `AI_TIMEOUT_MS` | `45000` | Timeout panggilan AI API (ms) |
| `ALLOW_LOCAL_TARGETS` | `false` | Izinkan audit target `localhost`/IP privat |
| `ALLOWED_SAST_ROOT` | *(kosong)* | Opsional: batasi root folder `--source` |
| `REPORTS_DIR` | `./reports` | Direktori penyimpanan laporan |

---

## Pengembangan & Pengujian

```bash
npm run typecheck   # Validasi tipe TypeScript
npm run build       # Kompilasi ke dist/
npm test            # Jalankan seluruh unit test & E2E pipeline test (Vitest)
npm audit           # Audit kerentanan dependensi
```

---

## Lisensi

Proyek ini dilisensikan di bawah **MIT License** ([LICENSE](LICENSE)):

```text
MIT License

Copyright (c) 2026 Youbel Jansen

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
