# System & Audit Workflow — SentinelUX

Dokumen ini memetakan alur kerja lengkap **SentinelUX (`security-user-testing`)** sebagai **Security & UX Audit Engine** murni (berbasis CLI & GitHub Actions, tanpa aplikasi Web UI/desain website) yang menghasilkan **2 dokumen laporan terpisah**: Laporan Keamanan (`security-report`) dan Laporan Pengalaman Pengguna & Performa Gambar (`user-report`).

---

## 01 Alur Kerja End-to-End (Pipeline Audit)

```mermaid
flowchart TD
    START["Trigger Audit: CLI Lokal atau GitHub Actions"] --> INPUT["Input Konfigurasi: Target URL, Mode, Skenario User, Opsional Source Path"]
    INPUT --> PREFLIGHT["Pre-Flight Guard: Validasi Zod, SSRF Check, Path Traversal Guard, Reachability"]
    PREFLIGHT -->|"Gagal Validasi"| ABORT["Hentikan Aman & Tampilkan Pesan Galat Jelas"]
    PREFLIGHT -->|"Lolos Validasi"| RUNID["Buat runId UUID & Folder Output reports/runId"]

    RUNID --> SEC_START["Track 1: Security Audit Engine (28 Poin Defensif)"]
    RUNID --> UX_START["Track 2: User, UX & Image Audit Engine (Playwright)"]

    subgraph TRACK1["Track 1: Defensive Security Audit"]
        SEC_START --> SEC_NET["Network & Headers: HTTPS Redirect, CSP, HSTS, X-Frame, CORS, Dir Listing"]
        SEC_NET --> SEC_AUTH["Auth, Session & API Contract: Cookie Flags, CSRF, 401/403 Guard, Rate-Limit, Validasi 400/422"]
        SEC_AUTH --> SEC_EXP["Exposure & Error Check: File .env/.git, Stack Trace/Debug Leak, Frontend Secret Scan"]
        SEC_EXP --> SEC_SAST["Opsional SAST & SCA: Hash Password, SQLi/XSS Pattern, IDOR, Upload Magic Bytes, Timeout, npm audit"]
        SEC_SAST --> SEC_AGG["Agregasi 28 Poin Checklist (PASS / WARN / FAIL / MANUAL_CHECK) + Log Redaction"]
    end

    subgraph TRACK2["Track 2: User Journey, UX & Image Audit"]
        UX_START --> UX_FLOW["Simulasi User Playwright: Register, Login, Navigasi & Form (Desktop & Mobile)"]
        UX_FLOW --> UX_IMG["Audit Gambar & Media: Format WebP/AVIF, File Berat, Oversized Resolution, Lazy-Load vs Hero, Alt/Broken"]
        UX_IMG --> UX_PERF["Audit Performa & A11y: Core Web Vitals, Skeleton Screen, Slow API, Unpaginated Payload, axe-core"]
        UX_PERF --> UX_AGG["Kumpulkan Telemetri, Console/Network Error & Screenshot WebP Terkompresi"]
    end

    SEC_AGG --> AI_SEC["AI Security Reviewer (Konteks Terpisah 1) + Fallback Deterministik"]
    UX_AGG --> AI_UX["AI UX & Performance Reviewer (Konteks Terpisah 2 + Multimodal Screenshot) + Fallback"]

    AI_SEC --> SANITIZE1["Sanitasi HTML & Rendering Dokumen 1"]
    AI_UX --> SANITIZE2["Sanitasi HTML & Rendering Dokumen 2"]

    SANITIZE1 --> OUT1["Dokumen 1: security-report.md, .html, .pdf"]
    SANITIZE2 --> OUT2["Dokumen 2: user-report.md, .html, .pdf"]

    OUT1 --> SUMMARY["Ringkasan Terminal & CI Exit Code"]
    OUT2 --> SUMMARY
```

---

## 02 Urutan Interaksi Komponen (Sequence Diagram)

```mermaid
sequenceDiagram
    actor User as Developer / GitHub Actions
    participant CLI as CLI & Orchestrator
    participant Guard as Pre-Flight Security Guard
    participant SecEngine as Security Engine (28 Poin)
    participant UxEngine as Playwright UX & Image Engine
    participant AI as Multi-Provider AI Adapter
    participant Reporter as Dual Report Exporter

    User->>CLI: Jalankan audit (--url, --config, --source)
    CLI->>Guard: Validasi skema Zod, SSRF URL & path SAST
    Guard-->>CLI: Valid (runId dibuat)

    par Track 1: Security Audit (Defensif)
        CLI->>SecEngine: Jalankan Runtime Checks + Opsional SAST/SCA
        SecEngine-->>CLI: SecurityAuditResult (28 Poin + Evidence ter-redact)
    and Track 2: User & Image Audit
        CLI->>UxEngine: Jalankan skenario user (Desktop & Mobile)
        UxEngine-->>CLI: UserAuditResult (Journey, Image Audit, CWV, a11y, Screenshots)
    end

    par Analisis AI Terpisah
        CLI->>AI: Kirim SecurityAuditResult (Prompt Security Auditor)
        AI-->>CLI: Narasi Security (Apa yang Bagus, Celah, Rekomendasi)
    and
        CLI->>AI: Kirim UserAuditResult + Screenshots (Prompt UX Reviewer)
        AI-->>CLI: Narasi UX (Alur Mulus, Bagian Membingungkan, Gambar Berat)
    end

    CLI->>Reporter: Render & Sanitasi 2 Dokumen Terpisah
    Reporter-->>User: reports/runId/security-report.{md,html,pdf}
    Reporter-->>User: reports/runId/user-report.{md,html,pdf}
```

---

## 03 Rincian Tahapan Workflow

### Tahap 1 — Input & Konfigurasi
Pengguna menjalankan audit melalui salah satu cara:
1. **CLI Cepat (Tanpa File Config):**
   ```bash
   npm run audit -- --url https://staging.contoh.com
   ```
2. **CLI Lengkap (Dengan Skenario User + API Endpoints + Source Code SAST):**
   ```bash
   npm run audit -- --config ./config/audit.config.json --source ../target-app
   ```
3. **Mode Parsial (Hanya Security atau Hanya User/UX):**
   ```bash
   npm run audit -- --url https://staging.contoh.com --mode security
   npm run audit -- --url https://staging.contoh.com --mode user
   ```
4. **Otomatis via GitHub Actions:** Berjalan saat *Pull Request*, jadwal berkala, atau tombol manual `workflow_dispatch`, lalu mengunggah kedua laporan sebagai GitHub Actions Artifacts.

### Tahap 2 — Pre-Flight Security Guard
Sebelum mengirim satu pun request ke target:
- Memastikan seluruh argumen & file JSON valid dengan skema **Zod**.
- **SSRF Guard:** Hanya mengizinkan protokol `http:` / `https:`; memblokir IP metadata cloud (`169.254.169.254`) dan alamat jaringan privat kecuali flag eksplisit lokal (`ALLOW_LOCAL_TARGETS=true`) diaktifkan untuk menguji `localhost`.
- **Path Traversal Guard:** Jika `--source` diberikan, memvalidasi direktori target menggunakan `path.resolve` agar aman dibaca (*read-only*).

### Tahap 3 — Eksekusi 2 Track Audit Secara Paralel

#### Track 1: Defensive Security Audit (28 Poin Checklist)
Seluruh pengecekan bersifat **defensif dan non-destruktif** (tanpa *exploit payload* berbahaya):
- **Runtime Checks (URL & API):**
  - Poin #13: HTTPS aktif & redirect otomatis dari HTTP.
  - Poin #15: HTTP Security Headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`).
  - Poin #14: Kebijakan CORS (mendeteksi `Access-Control-Allow-Origin: *` atau pantulan origin berisiko).
  - Poin #3: Atribut cookie sesi (`HttpOnly`, `Secure`, `SameSite`) & sinyal proteksi CSRF.
  - Poin #10 & #18: Akses publik file sensitif (`.env`, `.git/HEAD`) & *directory listing*.
  - Poin #16 & #17: Kebocoran *stack trace* / mode debug saat halaman error (404/400/500).
  - Poin #9: Pemindaian pola API key/secret pada bundel HTML/JS sisi browser.
  - Poin #2, #5, #7: Uji kontrak API non-destruktif (endpoint privat menolak tanpa token dengan `401`/`403`, indikasi *rate-limiting*, validasi input menolak skema tidak valid dengan `400`/`422`).
- **Opsional SAST & SCA (jika `--source` diberikan):**
  - Poin #1: Deteksi hashing kata sandi (`Argon2id`/`bcrypt` vs `MD5`/`SHA-1`/`SHA-256`).
  - Poin #4: Deteksi akun uji coba / rute pengujian / flag debug aktif.
  - Poin #5 & #6: Pola pemeriksaan otorisasi kepemilikan data (IDOR) & perhitungan harga/diskon di server.
  - Poin #8: Deteksi pola raw SQL string concatenation vs *parameterized query*/ORM & *output encoding* (XSS).
  - Poin #10 & #11: Kelengkapan `.gitignore` & deteksi logging data sensitif (password/token/key).
  - Poin #12: Aturan batas ukuran upload, allowlist, dan validasi *magic bytes*.
  - Poin #19: Keberadaan `timeout` pada panggilan HTTP/API eksternal.
  - Poin #25, #26, #27: Jalankan audit dependensi (`npm audit`/setara) + cek dokumentasi backup & monitoring.
- **Poin #28:** Item yang tidak dapat dipastikan 100% secara otomatis ditandai jujur sebagai `MANUAL_CHECK`.

#### Track 2: User Simulation, UX & Image Optimization Audit (Playwright)
- **Simulasi Alur User:** Membuka Chromium headless di viewport **Desktop (`1280×800`)** dan **Mobile (`390×844`)**, menjalankan langkah pada konfigurasi (buka halaman, register/login dengan kredensial uji yang di-redact, klik menu, isi form, cek respons), atau eksplorasi tautan dasar jika skenario tidak diisi.
- **Audit Gambar & Media Berat (Poin #21 & #22):**
  - Menandai gambar berformat non-modern (PNG/JPEG/BMP/GIF besar → saran konversi WebP/AVIF).
  - Menandai file gambar berat (> 200 KB).
  - Menandai *oversized images* (dimensi asli > 2× ukuran render di layar).
  - Memverifikasi `loading="lazy"` pada gambar *below the fold* dan menandai peringatan jika *hero image* (*above the fold*) justru memakai `loading="lazy"`.
  - Mendeteksi *broken images* dan atribut `alt` yang kosong.
- **Performa, UX & Aksesibilitas (Poin #20, #23, #24):**
  - Mengukur *Core Web Vitals* (LCP, CLS, TTFB) dan waktu muat halaman.
  - Mendeteksi *console errors*, *uncaught exceptions*, dan *failed network requests*.
  - Memeriksa indikasi *skeleton screen / loading state* (#20), payload JSON list sangat besar tanpa paginasi (#23), serta endpoint lambat yang berpotensi perlu *background job* (#24).
  - Menjalankan `@axe-core/playwright` untuk temuan aksesibilitas.

### Tahap 4 — Analisis AI (3 Mode Fleksibel: `agent` | `api` | `none`)
- **Mode `agent` (Utama untuk AI Coding Agent seperti Antigravity — tanpa API key tambahan):**
  - Engine menyelesaikan Track 1 & Track 2, lalu menulis data mentah terstruktur yang sudah di-*redact* ke `reports/<runId>/raw/security-findings.json`, `raw/user-findings.json`, `raw/screenshots/*.webp`, serta prompt siap pakai di `raw/agent-prompts/`.
  - Host AI Agent membaca data + *screenshot* WebP secara langsung, menulis file analisis terpisah (`raw/security-ai-analysis.json` dan `raw/user-ai-analysis.json`), lalu memanggil `npm run render -- --run-id <runId>` untuk membangun dokumen `.md`, `.html`, dan `.pdf`.
- **Mode `api` (Standalone / GitHub Actions CI/CD):**
  - Konfigurasi via `.env` (`AI_PROVIDER=gemini|openai|anthropic|ollama`, default `gemini`).
  - Seluruh data rahasia/kredensial uji disaring (*redacted*) sebelum dikirim ke AI dengan *timeout* 45 detik.
  - AI dipanggil dengan **2 prompt terpisah** (Konteks Security Reviewer → Dokumen 1; Konteks UX & Image Reviewer + *screenshot* → Dokumen 2).
- **Mode `none` (Fallback Deterministik / Offline):**
  - Jika `--ai-mode none`, API key AI kosong, atau terjadi *timeout*, engine otomatis memakai **Fallback Report Builder** agar kedua laporan tetap terbit lengkap.

### Tahap 5 — Pembuatan 2 Dokumen Laporan Terpisah
Semua output teks disanitasi terlebih dahulu (mencegah Stored XSS di file HTML), lalu dihasilkan dua set file independen di `reports/<runId>/`:
- **Dokumen 1 — Keamanan:**
  - `security-report.md`
  - `security-report.html`
  - `security-report.pdf`
- **Dokumen 2 — Pengalaman Pengguna & Performa:**
  - `user-report.md`
  - `user-report.html`
  - `user-report.pdf`
