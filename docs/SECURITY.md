# Security Policy & Implementation Rules

Dokumen ini menetapkan aturan keamanan untuk **engine SentinelUX sendiri** sekaligus **batasan defensif** saat mengaudit aplikasi target.

## 01 Batasan Audit Defensif & Etika Pengujian
- **Non-Destruktif Saja:** SentinelUX DILARANG mengirimkan *exploit payload* aktif, skrip injeksi SQL/XSS destruktif, serangan *brute-force* massal, atau DDoS ke aplikasi target.
- Pemeriksaan celah kritis (SQLi, XSS, IDOR, *password hashing*, validasi upload, logika harga) dilakukan melalui **analisis kode statis (SAST)**, audit konfigurasi/header HTTP, dan **uji kontrak respons aman** (misalnya memeriksa apakah endpoint privat mengembalikan `401`/`403` tanpa kredensial, dan apakah input melanggar skema ditolak rapi dengan `400`/`422`).
- Hanya jalankan audit terhadap aplikasi web, staging, atau repositori yang Anda miliki atau memiliki izin eksplisit untuk diuji.

## 02 Proteksi SSRF & Path Traversal pada Input Engine
- **SSRF Guard (URL Target):** Engine hanya mengizinkan protokol `http:` dan `https:`. Alamat metadata cloud (`169.254.169.254`, `metadata.google.internal`) selalu diblokir. Alamat loopback/privat (`127.0.0.1`, `localhost`, `10.x.x.x`, `192.168.x.x`) diblokir secara default kecuali pengguna mengaktifkan secara sadar `ALLOW_LOCAL_TARGETS=true` (atau flag CLI `--allow-local`) untuk menguji server development lokalnya sendiri.
- **Path Traversal Guard (SAST `--source`):** Path *source code* target di-resolve secara ketat dengan `path.resolve`, dibaca secara *read-only*, melewati folder besar/sensitif tak relevan (`node_modules`, `.git/objects`), dan tidak pernah mengeksekusi kode dari proyek target (kecuali perintah read-only standar seperti `npm audit --json` jika diizinkan).
- **Isolasi Output Laporan:** Setiap eksekusi menghasilkan `runId` (UUID v4) di bawah `reports/<runId>/` dengan nama file baku (`security-report.{md,html,pdf}` dan `user-report.{md,html,pdf}`).

## 03 Rahasia (Secrets) & Log Redaction
- Seluruh API key AI (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`) WAJIB dibaca hanya dari variabel lingkungan (`.env` / GitHub Secrets), tidak pernah di-*hardcode* di kode atau file config contoh.
- File `.env`, `.env.local`, `.pem`, `.key`, dan folder `reports/` WAJIB terdaftar di `.gitignore`.
- **Log & Report Redaction:** Utilitas redaktor wajib menyaring (*mask/redact*) kata sandi, kredensial login skenario Playwright, header `Authorization`, `Cookie`, `Set-Cookie` (nilai token), dan pola API key sebelum ditulis ke log terminal, dikirim ke AI, maupun dicetak ke file laporan.

## 04 Validasi Input & Pencegahan Stored XSS pada Laporan
- Seluruh argumen CLI dan isi file `audit.config.json` WAJIB divalidasi dengan **Zod** (tipe data, panjang maksimal, batas jumlah langkah skenario, batas jumlah endpoint API).
- **Sanitasi Output HTML (Anti-Stored XSS):** Karena laporan HTML & PDF memuat metadata dari website target (judul halaman, pesan *console error*, nilai header HTTP, URL gambar, cuplikan SAST), seluruh nilai dinamis WAJIB di-*escape* (*output encoding*) sebelum dimasukkan ke template HTML, dan tag berbahaya (`<script>`, event handler `on*`, skema `javascript:`) dilarang keras dirender.

## 05 Batas Waktu (Timeout) & Stabilitas Jaringan
- Seluruh panggilan eksternal WAJIB memiliki *timeout* tegas agar CLI/CI tidak pernah macet (Poin #19):
  - Request HTTP runtime audit: `8 detik` per request.
  - Navigasi & aksi Playwright: `20 detik` per langkah.
  - Panggilan AI API (Gemini/OpenAI/Anthropic/Ollama): `45 detik` dengan *fallback* laporan deterministik jika gagal/timeout.
- Batasi jumlah *redirect* HTTP (maks 5 hop) dan ukuran respons yang dibaca ke memori saat memindai bundel JS frontend.

## 06 Audit Dependensi & Transparansi Laporan (Poin #25 & #28)
- Jalankan `npm audit` pada repositori SentinelUX sendiri sebelum rilis untuk memastikan tidak ada dependensi dengan kerentanan kritis.
- Hapus seluruh akun uji coba asli, token testing, dan kode debug dari repositori sebelum dipublikasikan ke GitHub.
- Laporan akhir wajib transparan: setiap poin dari 28 checklist yang belum bisa diverifikasi otomatis (misalnya jadwal backup database produksi atau uji *restore*) wajib ditandai `MANUAL_CHECK` disertai panduan verifikasi manual bagi pemilik aplikasi.
