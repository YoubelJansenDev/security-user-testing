# Product Requirements Document (PRD)

## 01 Product Overview
- **Product Name:** SentinelUX (`security-user-testing`)
- **Tagline:** Engine audit keamanan defensif 28 poin dan simulasi pengalaman pengguna (UX & performa gambar) berbasis AI dengan laporan terpisah (CLI & CI/CD).
- **Description:** SentinelUX adalah perangkat audit aplikasi web murni berbasis CLI dan otomasi CI/CD (tanpa aplikasi Web UI) yang menggabungkan audit keamanan defensif (runtime non-destruktif + SAST opsional) serta pengujian perjalanan pengguna (Playwright E2E, aksesibilitas, performa, dan audit gambar berat). Setelah pengujian selesai, AI menganalisis temuan pada dua konteks terpisah dan menghasilkan dua dokumen laporan independen—khusus Keamanan dan khusus Pengalaman Pengguna—dalam format Markdown, HTML, dan PDF.

## 02 Problem
Tim pengembang sering meluncurkan aplikasi web dengan dua celah utama yang baru disadari setelah rilis:
1. **Celah Keamanan Pra-Peluncuran:** Konfigurasi header keamanan, CORS, cookie sesi, proteksi API/IDOR, kebocoran *secret*, validasi input, hingga kerentanan dependensi sering terlewat karena pemeriksaan dilakukan manual dan tidak seragam.
2. **Hambatan Pengalaman Pengguna & Aset Berat:** Alur dasar seperti *register*, *login*, dan navigasi kerap membingungkan pengguna baru atau memunculkan *console/network error*, sementara gambar berformat berat (PNG/JPEG tak terkompresi, resolusi terlalu besar, atau salah penerapan *lazy loading*) diam-diam memperlambat waktu muat situs.

## 03 Goal
Menyediakan satu repositori audit engine siap pakai (CLI + GitHub Actions workflow) yang mampu menjalankan audit keamanan defensif berbasis **28 Poin Checklist Pra-Peluncuran** sekaligus simulasi interaksi pengguna, audit gambar/media, dan evaluasi UX terhadap target aplikasi web, lalu menghasilkan **dua dokumen laporan terpisah** (`security-report` dan `user-report`) dalam waktu kurang dari 5 menit per target run.

## 04 Target Users
- **Fullstack / Web Developer:** Mengaudit proyek lokal, staging, atau produksi miliknya sendiri sebelum rilis lewat terminal atau CI.
- **QA Engineer & Security Reviewer:** Menjalankan audit keamanan defensif, alur pengguna, aksesibilitas, dan performa aset secara otomatis dan berulang.
- **Tech Lead / Product Owner:** Menerima dua dokumen laporan terpisah yang bersih dan mudah dibaca (laporan teknis keamanan & laporan kenyamanan pengguna/UX).

## 05 Core Features (Version 1)
- **Audit Keamanan Defensif 28 Poin (Hybrid: Runtime + SAST Opsional):**
  - *Runtime Non-Destruktif (via URL & API):* Memeriksa HTTPS & redirect HTTP, HTTP Security Headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`), atribut cookie (`HttpOnly`, `Secure`, `SameSite`) & indikasi CSRF, kebijakan CORS, akses file sensitif (`.env`, `.git`) & directory listing, kebocoran *stack trace*/mode debug pada halaman error, pemindaian pola kebocoran API key di aset frontend, serta uji kontrak proteksi autentikasi (`401`/`403`), indikasi *rate-limiting*, dan validasi input sisi server (`400`/`422`).
  - *Static Analysis & Dependency Audit (opsional jika `--source` diberikan):* Memeriksa algoritma hashing kata sandi (`Argon2id`/`bcrypt` vs `MD5`/`SHA-256`), pola *parameterized query*/ORM & *output encoding* (cegah SQLi/XSS), verifikasi otorisasi tingkat objek (IDOR), perhitungan harga/diskon sisi server, kelengkapan `.gitignore`, pencatatan data sensitif di log, aturan validasi unggah file (*magic bytes*, batas ukuran, UUID), timeout panggilan API eksternal, keberadaan akun uji coba/debug flag, audit dependensi (`npm audit`/setara), serta kelengkapan strategi backup dan monitoring.
- **Simulasi User & Audit UX Otomatis (Playwright E2E):**
  - Menjalankan skenario interaksi pengguna nyata (seperti *register*, *login*, pengisian form, klik navigasi, dan eksplorasi halaman) pada viewport **Desktop** dan **Mobile**.
  - Menangkap *screenshot* WebP terkompresi di setiap langkah, mencatat *console error*, *failed network request*, metrik *Core Web Vitals* (LCP, CLS, TTFB), evaluasi *skeleton screen* / *loading state*, deteksi respons API lambat (kandidat *background job*) atau payload daftar panjang tanpa paginasi, serta pemeriksaan aksesibilitas (`axe-core`).
- **Audit Gambar & Aset Berat (Media Optimization Check):**
  - Mendeteksi format gambar non-modern (PNG/JPEG/BMP/GIF berukuran besar yang seharusnya WebP/AVIF).
  - Mendeteksi ukuran file gambar melebihi batas wajar (default > 200 KB) yang memberatkan waktu muat halaman.
  - Mendeteksi *oversized images* (resolusi asli gambar jauh lebih besar daripada ukuran tampilan di layar).
  - Memverifikasi atribut `loading="lazy"` pada gambar di bawah layar (*below the fold*) serta memastikan gambar utama (*hero image* / *above the fold*) **tidak** memakai `loading="lazy"` agar metrik LCP tidak melambat.
  - Mendeteksi gambar rusak (*broken images*) dan gambar tanpa atribut `alt`.
- **AI Analyzer 3 Mode (`agent` | `api` | `none`) & Dual Report Generator (2 Dokumen Terpisah):**
  - Mendukung 3 mode fleksibel: **`agent`** (dijalankan oleh AI Coding Agent seperti Antigravity tanpa butuh API key eksternal melalui `SKILL.md` & `npm run render`), **`api`** (mandiri/CI lewat `.env` untuk **Gemini**, **OpenAI**, **Anthropic**, atau **Ollama**), serta **`none`** (*deterministic fallback* offline).
  - Menghasilkan **dua dokumen yang benar-benar terpisah** di `reports/<runId>/` dalam format **Markdown (`.md`)**, **HTML (`.html`)**, dan **PDF (`.pdf`)**:
    1. **Security Audit Report (`security-report`):** Ringkasan skor kesiapan, apa yang sudah bagus, daftar kekurangan/risiko dipetakan ke 28 poin checklist, tingkat keparahan, langkah perbaikan, dan poin yang wajib diverifikasi manual.
    2. **User Experience & Performance Report (`user-report`):** Ringkasan kenyamanan pengguna, alur yang sudah mulus, bagian yang membingungkan/kurang jelas bagi user, daftar gambar/aset yang memberatkan website, isu aksesibilitas & performa, serta prioritas perbaikan UX.
- **CLI Runner & GitHub Actions Ready:**
  - Eksekusi penuh atau parsial (`--mode all|security|user`) lewat CLI lokal beserta file konfigurasi JSON (`config/audit.config.example.json`) dan template workflow GitHub Actions (`.github/workflows/sentinel-audit.yml`).

## 06 Out of Scope (Tidak Dibangun di Versi 1)
- **Web Dashboard / Website UI:** Sengaja tidak dibangun pada V1 agar repositori fokus 100% sebagai *audit engine* yang ringan, cepat, dan mudah dijalankan lewat CLI maupun CI/CD (mirip gaya audit teknis Cloudflare/Observatory).
- **Alat Peretasan / Eksploitasi Aktif:** Tidak membuat *exploit payload* berbahaya, injeksi SQL/XSS destruktif, *brute-force* agresif, atau serangan DDoS. Seluruh uji keamanan bersifat defensif dan non-destruktif terhadap target yang diizinkan pemilik.
- Pengujian aplikasi mobile native (iOS/Android) atau aplikasi desktop native.
- Perubahan atau *auto-fix* otomatis langsung ke kode sumber proyek target.

## 07 Success Metrics
- 100% dari 28 poin Checklist Keamanan & Performa Pra-Peluncuran memiliki hasil terklasifikasi jelas (`PASS`, `WARN`, `FAIL`, atau `MANUAL_CHECK`) pada laporan akhir.
- Setiap eksekusi audit berhasil menghasilkan 2 set file laporan terpisah (`security-report` dan `user-report`) yang valid dalam format `.md`, `.html`, dan `.pdf`.
- Waktu penyelesaian 1 siklus audit standar (keamanan runtime + simulasi 5 langkah user + audit gambar + sintesis AI) di bawah 5 menit.
- Kode engine SentinelUX sendiri bebas kebocoran secret, memiliki proteksi SSRF & *path traversal*, sanitasi HTML laporan, dan lulus unit test + `npm audit`.
