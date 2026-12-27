# Agent Instructions (Antigravity)

## 01 Purpose
File ini memberikan konteks dan aturan wajib bagi AI Coding Agent (Antigravity) dalam mengembangkan repositori **SentinelUX (`security-user-testing`)** — sebuah **Security & UX Audit Engine** murni berbasis CLI & GitHub Actions (tanpa aplikasi Web UI/website).

## 02 Before You Start (Wajib Dibaca Sebelum Menulis Kode)
1. Baca `docs/PRD.md` untuk memahami ruang lingkup V1 (Audit Keamanan Defensif 28 Poin, Simulasi User/UX, Audit Gambar Berat, 2 Laporan Terpisah) dan batasan *Out of Scope* (termasuk tidak membangun Web Dashboard).
2. Baca `docs/WORKFLOW.md` untuk memahami alur kerja pipeline dari input hingga output 2 dokumen laporan.
3. Baca `docs/ARCHITECTURE.md` sebelum membuat file baru, mengubah struktur folder `src/`, atau menambah dependensi.
4. Baca `docs/SECURITY.md` sebelum menulis modul auditor, penanganan URL/path, integrasi AI, atau *rendering* laporan HTML/PDF.
5. Baca `docs/DESIGN_SYSTEM.md` hanya saat membuat/mengubah template cetak dokumen laporan HTML/PDF.

## 03 General Rules
- Jangan membangun Web Dashboard, frontend website, atau fitur di luar `docs/PRD.md` V1 tanpa izin pemilik proyek.
- Pastikan laporan **Keamanan (`security-report`)** dan laporan **Pengalaman Pengguna (`user-report`)** selalu dihasilkan sebagai **dua dokumen terpisah** dalam format `.md`, `.html`, dan `.pdf`.
- Jaga kode tetap modular: setiap aturan dari 28 poin checklist berada pada modul terpisah dengan kontrak tipe yang konsisten.
- Jangan menginstal pustaka ganda (gunakan Playwright Chromium yang sama untuk simulasi user E2E dan *render* PDF laporan).
- Jangan meninggalkan kredensial uji sungguhan, akun dummy, atau kode debug.

## 04 Code Guidelines
- Gunakan TypeScript *strict mode* dengan penamaan variabel, fungsi, tipe, dan file yang jelas.
- Pastikan seluruh panggilan jaringan (HTTP audit, Playwright, AI API) memiliki *timeout* tegas dan pembersihan resource (`try/finally`).
- Kompres *screenshot* bukti UX ke format `WebP` agar laporan ringan.
- Sediakan *deterministic fallback* pada generator laporan agar audit tetap menghasilkan 2 dokumen lengkap meskipun API key AI belum diisi atau terjadi *timeout*.

## 05 Security Mandate
- Patuhi seluruh aturan di `docs/SECURITY.md` dan 28 poin Checklist Pra-Peluncuran.
- Seluruh pengujian keamanan di engine bersifat **defensif dan non-destruktif**; dilarang keras menulis *exploit payload* aktif atau skrip peretasan.
- Validasi semua input CLI & file config dengan Zod, terapkan proteksi SSRF pada URL target, proteksi *path traversal* pada `--source`, sanitasi HTML laporan (cegah Stored XSS), dan *redaction* seluruh data sensitif di log maupun laporan.

## 06 Useful Commands
*(Perbarui daftar ini jika skrip di `package.json` berubah setelah inisialisasi proyek)*
- Install dependensi: `npm install`
- Install browser Playwright: `npx playwright install chromium`
- Jalankan audit penuh: `npm run audit -- --url <target-url>`
- Jalankan audit mode AI Agent (tanpa API key): `npm run audit -- --url <target-url> --source <path> --allow-local --ai-mode agent`
- Render ulang laporan setelah analisis AI Agent: `npm run render -- --run-id <uuid>`
- Build TypeScript: `npm run build`
- Jalankan unit & E2E test: `npm run test`
- Audit keamanan paket: `npm audit`

## 07 When Unsure & Documentation Sync
- Periksa `docs/WORKFLOW.md` dan `docs/` terlebih dahulu sebelum mengambil keputusan teknis.
- Jika ragu terhadap perubahan arsitektur atau penambahan dependensi baru, tanyakan kepada pemilik proyek terlebih dahulu.
- Setiap kali struktur folder, opsi CLI, atau cara menjalankan proyek berubah, segera perbarui file terkait di `docs/` dan `README.md`.
