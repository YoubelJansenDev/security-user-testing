---
name: sentinel-ux-audit
description: Run defensive 28-point security auditing and Playwright user/UX/image-weight testing against a user's authorized web application, producing two separate reports (security-report and user-report in .md, .html, and .pdf) without requiring external AI API keys.
---

# SentinelUX Agent Skill (`security-user-testing`)

Gunakan skill ini ketika pengguna meminta Anda memanfaatkan repositori **SentinelUX (`security-user-testing`)** untuk menjalankan **Security Audit (28 Poin Defensif)** dan **User/UX + Image Audit** pada aplikasi web milik pengguna.

## Batasan Keamanan Wajib
1. Seluruh pengujian bersifat **defensif dan non-destruktif** (jangan menulis atau menambahkan *exploit payload* aktif).
2. Hanya audit URL lokal (`localhost`) atau URL staging/produksi yang dimiliki atau diizinkan pengguna.
3. Jangan pernah mencetak kata sandi/token uji sungguhan ke dalam log atau dokumen laporan akhir.

## Langkah Eksekusi untuk AI Coding Agent (Mode `agent` — Tanpa API Key Eksternal)

### Langkah 1: Siapkan Engine
Pastikan dependensi dan Chromium Playwright terpasang di direktori repositori SentinelUX:
```bash
npm install
npx playwright install chromium
```

### Langkah 2: Susun Konfigurasi Target (Opsional namun Disarankan)
Jika pengguna ingin menguji alur spesifik (register, login, form, endpoint API privat), buat file `audit.config.json` sementara berdasarkan `config/audit.config.example.json`:
- Isi `targetUrl` dengan URL aplikasi target.
- Isi `apiEndpoints` dengan endpoint yang ingin dicek auth guard (`401`/`403`), rate-limit header, dan validasi input (`400`/`422`).
- Isi `userScenarios` dengan langkah nyata pengguna (`goto`, `fill`, `click`, `wait`, `assertText`). Tandai input kata sandi dengan `"sensitive": true` agar otomatis ter-*redact*.

### Langkah 3: Jalankan Engine dalam `--ai-mode agent`
- Untuk server lokal + kode sumber lokal (cakupan 28 poin penuh):
  ```bash
  npm run audit -- --url http://localhost:3000 --source /path/ke/aplikasi-target --allow-local --ai-mode agent
  ```
- Atau menggunakan file konfigurasi khusus:
  ```bash
  npm run audit -- --config ./audit.config.json --source /path/ke/aplikasi-target --allow-local --ai-mode agent
  ```
Catat **`<runId>`** (UUID) yang dicetak di terminal.

### Langkah 4: Lakukan Analisis AI Terpisah (Gunakan Kecerdasan & Vision Anda Sendiri)
Engine telah menyimpan seluruh bukti terstruktur (sudah ter-*redact*) di `reports/<runId>/raw/`:
1. **Dokumen 1 (Security):**
   - Baca `reports/<runId>/raw/agent-prompts/security-prompt.md` dan `reports/<runId>/raw/security-findings.json`.
   - Tulis hasil analisis JSON valid (mengikuti skema `AiNarrative` pada prompt, dengan `"generatedBy": "agent"`) ke:
     `reports/<runId>/raw/security-ai-analysis.json`
2. **Dokumen 2 (User, UX & Image):**
   - Baca `reports/<runId>/raw/agent-prompts/user-prompt.md`, `reports/<runId>/raw/user-findings.json`, dan tinjau tangkapan layar WebP di `reports/<runId>/raw/screenshots/`.
   - Tulis hasil analisis JSON valid (dengan `"generatedBy": "agent"`) ke:
     `reports/<runId>/raw/user-ai-analysis.json`

### Langkah 5: Render 2 Dokumen Final Terpisah (`.md`, `.html`, `.pdf`)
Jalankan perintah berikut untuk membungkus analisis Anda menjadi dua dokumen terpisah yang rapi dan ter-sanitasi:
```bash
npm run render -- --run-id <runId>
```

Hasil akhir tersedia di:
- **Dokumen 1 (Keamanan):** `reports/<runId>/security-report.{md,html,pdf}`
- **Dokumen 2 (Pengalaman Pengguna & Gambar):** `reports/<runId>/user-report.{md,html,pdf}`
