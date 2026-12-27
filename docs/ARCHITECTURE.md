# Architecture

## 01 System Overview
SentinelUX dibangun sebagai **Pure Audit Engine (CLI + CI/CD Automation)** tanpa aplikasi Web UI agar fokus penuh pada akurasi audit keamanan 28 poin, simulasi user/gambar, dan kualitas 2 dokumen laporan terpisah:

```text
[CLI Command / GitHub Actions]
              |
              v
     [Audit Orchestrator] ---> [Pre-Flight Guard: Zod, SSRF, Path Traversal]
              |
      +-------+----------------------------------------+
      |                                                |
      v                                                v
[Track 1: Security Audit Engine]          [Track 2: User, UX & Image Engine]
- Runtime Posture (Headers, HTTPS,        - Playwright E2E Flows (Desktop & Mobile)
  CORS, Cookies/CSRF, Exposed Files,      - Image & Media Weight Auditor
  Error/Debug Leak, Secret Scan,          - Core Web Vitals & Slow/Unpaginated API
  API Auth & Input Contract Guards)       - Accessibility Audit (axe-core)
- Opsional SAST & SCA (28 Points)
      |                                                |
      +-----------------------+------------------------+
                              v
                [Multi-Provider AI Analyzer]
                (Gemini default | OpenAI | Anthropic | Ollama | Fallback)
                - Konteks 1: Security Reviewer
                - Konteks 2: UX & Performance Reviewer
                              |
      +-----------------------+------------------------+
      v                                                v
[Security Report Exporter]                [User/UX Report Exporter]
- reports/<runId>/security-report.md      - reports/<runId>/user-report.md
- reports/<runId>/security-report.html    - reports/<runId>/user-report.html
- reports/<runId>/security-report.pdf     - reports/<runId>/user-report.pdf
```

## 02 Tech Stack

| Area | Teknologi / Alat yang Digunakan |
| :--- | :--- |
| Runtime & Bahasa | Node.js 20+, TypeScript (strict mode) |
| CLI & Konfigurasi | Commander.js, Zod (validasi konfigurasi & input), `dotenv` |
| Security Engine | Native `fetch` (dengan timeout & SSRF guard), regex/AST static scanner untuk SAST 28 poin, integrasi `npm audit` (read-only) |
| User, UX & Image Engine | Playwright (Chromium) + `@axe-core/playwright` |
| AI / LLM Integration | 3 Mode (`agent`, `api`, `none`) — `agent` untuk Host AI Agent (Antigravity/Cursor/Claude Code tanpa API key tambahan), `api` via native `fetch` adapter (Gemini default, OpenAI, Anthropic, Ollama), dan `none` fallback deterministik |
| Report Generation | Markdown builder + sanitized HTML template (sesuai `docs/DESIGN_SYSTEM.md`) + Playwright PDF renderer (tanpa pustaka browser ganda) |
| CI/CD Automation | GitHub Actions workflow template (`.github/workflows/sentinel-audit.yml`) |
| Pengujian & Kualitas | Vitest, ESLint, `npm audit` |

## 03 Project Structure
```text
security-user-testing/
├── src/
│   ├── cli/                        # Entry point CLI (`npm run audit`) & formatter ringkasan terminal
│   ├── orchestrator/               # Koordinator pipeline (Pre-flight -> Track 1 & 2 paralel -> AI -> Export)
│   ├── security/                   # Track 1: Auditor Keamanan Defensif 28 Poin
│   │   ├── runtime/                # Headers, HTTPS, CORS, Cookie/CSRF, Exposed Files, Error/Debug, Secrets, API Guards
│   │   ├── sast/                   # Opsional Static Analysis (Hashing, SQLi/XSS, IDOR, Price, Upload, Timeout, Logs, .gitignore)
│   │   ├── sca/                    # Audit dependensi (npm audit / lockfile check)
│   │   └── checklist-28.ts         # Peta & agregator standar 28 poin checklist
│   ├── user-testing/               # Track 2: Simulasi User, UX, Performa & Gambar (Playwright)
│   │   ├── runner.ts               # Eksekutor skenario user (register, login, navigasi Desktop & Mobile)
│   │   ├── image-auditor.ts        # Cek format WebP/AVIF, ukuran KB, oversized resolution, lazy-load vs hero, alt/broken
│   │   ├── perf-auditor.ts         # Core Web Vitals (LCP/CLS/TTFB), skeleton screen, slow API, unpaginated payload
│   │   └── a11y-auditor.ts         # Integrasi @axe-core/playwright
│   ├── ai/                         # Abstraksi multi-provider (Gemini, OpenAI, Anthropic, Ollama), 2 prompt terpisah, fallback
│   ├── reporters/                  # Generator 2 dokumen terpisah (.md, sanitized .html, .pdf via Playwright)
│   ├── types/                      # Tipe data TypeScript (AuditConfig, ChecklistPoint, SecurityResult, UserResult)
│   └── utils/                      # Validasi Zod, SSRF guard, path guard, log redactor, fetch-with-timeout, HTML escaper
├── tests/                          # Unit tests (Vitest) untuk aturan keamanan, image auditor, sanitizer, SSRF guard
├── config/
│   └── audit.config.example.json   # Contoh konfigurasi target URL, API endpoints, & skenario user
├── .github/
│   └── workflows/
│       └── sentinel-audit.yml      # Template GitHub Actions workflow untuk audit otomatis
├── reports/                        # Output laporan terpisah per UUID run (di-ignore Git)
├── docs/                           # PRD.md, WORKFLOW.md, ARCHITECTURE.md, SECURITY.md, DESIGN_SYSTEM.md, screenshots/
├── AGENTS.md                       # Aturan wajib AI Agent
├── README.md                       # Dokumentasi proyek GitHub
├── .env.example                    # Template variabel lingkungan tanpa secret
└── package.json
```

## 04 Data Flow
Lihat rincian visual lengkap pada `docs/WORKFLOW.md`. Secara ringkas:
1. CLI / GitHub Actions memuat argumen dan/atau file konfigurasi JSON lalu memvalidasinya dengan Zod.
2. Pre-Flight Guard memverifikasi URL target (anti-SSRF) dan path *source code* opsional (anti *path traversal*), lalu membuat `runId` (UUID) dan folder `reports/<runId>/`.
3. Orchestrator menjalankan **Track 1 (Security Engine)** dan **Track 2 (Playwright User & Image Engine)** secara paralel (sesuai `--mode all|security|user`).
4. Seluruh data sensitif (kredensial uji, token, header `Authorization`, cookie) di-*redact* sebelum dicatat atau dikirim ke AI.
5. Multi-Provider AI menganalisis Track 1 dan Track 2 dalam **2 sesi prompt terpisah** (dengan *fallback* deterministik jika AI nonaktif/timeout).
6. Reporter melakukan sanitasi HTML dan menulis 2 set dokumen terpisah (`security-report.{md,html,pdf}` dan `user-report.{md,html,pdf}`), lalu mencetak ringkasan & *exit code* CI di terminal.

## 05 Scalability & Maintainability
- **Modular 28-Point Registry:** Setiap aturan checklist di `src/security/` berdiri sendiri dengan kontrak keluaran seragam (`pointNumber`, `id`, `title`, `category`, `status`, `severity`, `summary`, `evidence`, `remediation`), sehingga mudah ditambah dan diuji unit.
- **Tanpa Pustaka Ganda:** Playwright Chromium yang sama digunakan untuk simulasi user E2E sekaligus *rendering* PDF laporan (tanpa install Puppeteer terpisah).
- **Resource Cleanup:** Browser Chromium selalu ditutup di blok `finally` dan setiap permintaan jaringan memiliki batas *timeout* ketat agar proses CLI/CI tidak pernah *hang*.
- **Pluggable AI Adapter:** Mengganti model/provider cukup mengubah `.env` (`AI_PROVIDER`, `AI_MODEL`) tanpa menyentuh kode auditor.
