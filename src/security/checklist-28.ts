import type { ChecklistCategory, ChecklistFinding } from '../types/audit.js';

export interface ChecklistPointDefinition {
  pointNumber: number;
  id: string;
  title: string;
  category: ChecklistCategory;
  defaultRemediation: string;
}

export const CHECKLIST_28_CATALOG: ChecklistPointDefinition[] = [
  {
    pointNumber: 1,
    id: 'SEC-01-PASSWORD-HASH',
    title: 'Hashing Kata Sandi (Argon2id / bcrypt)',
    category: 'auth_session',
    defaultRemediation:
      'Gunakan Argon2id atau bcrypt (cost >= 12) dengan salt otomatis untuk seluruh penyimpanan kata sandi; hindari MD5, SHA-1, atau SHA-256.',
  },
  {
    pointNumber: 2,
    id: 'SEC-02-RATE-LIMIT',
    title: 'Rate-Limiting Login, Reset Kata Sandi & OTP',
    category: 'auth_session',
    defaultRemediation:
      'Terapkan rate limiting (misal maks 5 percobaan gagal/menit per IP atau akun) pada endpoint login, forgot-password, dan OTP, serta kirim header RateLimit standar.',
  },
  {
    pointNumber: 3,
    id: 'SEC-03-COOKIE-CSRF',
    title: 'Keamanan Cookie Sesi (HttpOnly, Secure, SameSite) & Proteksi CSRF',
    category: 'auth_session',
    defaultRemediation:
      'Setel flag HttpOnly, Secure, dan SameSite=Lax/Strict pada seluruh cookie sesi, serta tambahkan proteksi token anti-CSRF pada aksi perubahan data berbasis cookie.',
  },
  {
    pointNumber: 4,
    id: 'SEC-04-NO-TEST-ACCOUNTS',
    title: 'Hapus Akun Uji Coba, Rute Testing & Debug Flag',
    category: 'auth_session',
    defaultRemediation:
      'Hapus seluruh akun dummy (misal admin@test.com), rute debug/pengujian rahasia, dan feature flag pengembangan sebelum rilis publik.',
  },
  {
    pointNumber: 5,
    id: 'SEC-05-IDOR-AUTHZ',
    title: 'Otorisasi Tingkat Objek & Proteksi IDOR',
    category: 'authorization_integrity',
    defaultRemediation:
      'Pastikan setiap endpoint privat memverifikasi token/sesi (401/403) dan memeriksa kepemilikan resource (resource.userId === req.user.id) sebelum membaca atau mengubah data.',
  },
  {
    pointNumber: 6,
    id: 'SEC-06-SERVER-PRICING',
    title: 'Integritas Harga, Diskon & Role di Sisi Server',
    category: 'authorization_integrity',
    defaultRemediation:
      'Jangan mempercayai nominal harga, diskon, total tagihan, atau role yang dikirim dari browser; hitung ulang sepenuhnya di server berdasarkan data database.',
  },
  {
    pointNumber: 7,
    id: 'SEC-07-SERVER-VALIDATION',
    title: 'Validasi Formulir & Input di Sisi Server',
    category: 'authorization_integrity',
    defaultRemediation:
      'Validasi ulang seluruh input API/formulir di sisi server (tipe data, panjang, format, aturan bisnis) memakai skema ketat seperti Zod/Joi/Pydantic dan kembalikan HTTP 400/422.',
  },
  {
    pointNumber: 8,
    id: 'SEC-08-SQLI-XSS',
    title: 'Pencegahan SQL Injection & Cross-Site Scripting (XSS)',
    category: 'authorization_integrity',
    defaultRemediation:
      'Gunakan parameterized queries / prepared statements atau ORM aman untuk seluruh kueri database, serta lakukan output encoding/escaping saat merender input pengguna.',
  },
  {
    pointNumber: 9,
    id: 'SEC-09-SERVER-SECRETS',
    title: 'Simpan API Key & Secret Hanya di Sisi Server',
    category: 'secrets_files',
    defaultRemediation:
      'Pindahkan seluruh secret API key ke variabel lingkungan sisi server dan proxy pemanggilan API pihak ketiga melalui backend agar tidak terbaca di bundle browser.',
  },
  {
    pointNumber: 10,
    id: 'SEC-10-HIDE-ENV-FILES',
    title: 'Sembunyikan File .env & File Rahasia (.gitignore & Web Server)',
    category: 'secrets_files',
    defaultRemediation:
      'Daftarkan .env, .pem, dan .key di .gitignore serta blokir akses publik ke dotfiles (.env, .git) pada konfigurasi web server.',
  },
  {
    pointNumber: 11,
    id: 'SEC-11-LOG-REDACTION',
    title: 'Jangan Mencatat Token, Kata Sandi, atau Data Sensitif di Log',
    category: 'secrets_files',
    defaultRemediation:
      'Terapkan log redaction/masking untuk password, token JWT/sesi, API key, dan data kartu pembayaran sebelum dikirim ke file log atau layanan monitoring.',
  },
  {
    pointNumber: 12,
    id: 'SEC-12-FILE-UPLOAD',
    title: 'Batasi Ukuran & Jenis File Upload (Magic Bytes & UUID)',
    category: 'secrets_files',
    defaultRemediation:
      'Tetapkan batas ukuran maksimal file, allowlist tipe file dengan validasi magic bytes asli, ubah nama file ke UUID acak, dan simpan di object storage terpisah.',
  },
  {
    pointNumber: 13,
    id: 'SEC-13-HTTPS-REDIRECT',
    title: 'Gunakan HTTPS di Seluruh Halaman & Redirect Otomatis dari HTTP',
    category: 'network_infrastructure',
    defaultRemediation:
      'Aktifkan TLS/HTTPS di seluruh halaman dan alihkan (301/308 redirect) seluruh permintaan HTTP ke HTTPS secara otomatis.',
  },
  {
    pointNumber: 14,
    id: 'SEC-14-CORS-POLICY',
    title: 'Kunci Pengaturan CORS Hanya untuk Domain Resmi',
    category: 'network_infrastructure',
    defaultRemediation:
      'Hindari wildcard Access-Control-Allow-Origin: * atau pantulan origin sembarangan pada API terautentikasi; batasi hanya ke domain resmi aplikasi dan tetap terapkan autentikasi server.',
  },
  {
    pointNumber: 15,
    id: 'SEC-15-SECURITY-HEADERS',
    title: 'HTTP Security Headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options)',
    category: 'network_infrastructure',
    defaultRemediation:
      'Tambahkan Content-Security-Policy, Strict-Transport-Security, X-Frame-Options (atau frame-ancestors di CSP), dan X-Content-Type-Options: nosniff pada respons server.',
  },
  {
    pointNumber: 16,
    id: 'SEC-16-DISABLE-DEBUG',
    title: 'Matikan Mode Debug di Lingkungan Produksi',
    category: 'network_infrastructure',
    defaultRemediation:
      'Pastikan APP_DEBUG=false / NODE_ENV=production aktif di produksi agar konfigurasi lingkungan dan struktur kode tidak bocor.',
  },
  {
    pointNumber: 17,
    id: 'SEC-17-HIDE-STACKTRACE',
    title: 'Sembunyikan Stack Trace pada Halaman Error',
    category: 'network_infrastructure',
    defaultRemediation:
      'Tampilkan pesan galat umum yang ramah bagi pengguna saat terjadi error (HTTP 4xx/5xx) dan simpan detail stack trace hanya di log internal server.',
  },
  {
    pointNumber: 18,
    id: 'SEC-18-NO-DIR-LISTING',
    title: 'Matikan Directory Listing pada Web Server',
    category: 'network_infrastructure',
    defaultRemediation:
      'Nonaktifkan directory indexing (autoindex off; di Nginx atau Options -Indexes di Apache) agar isi folder aset dan cadangan tidak dapat dijelajahi publik.',
  },
  {
    pointNumber: 19,
    id: 'SEC-19-EXTERNAL-TIMEOUT',
    title: 'Pasang Timeout (5-10 Detik) pada Panggilan API Eksternal',
    category: 'network_infrastructure',
    defaultRemediation:
      'Pasang batas waktu tunggu (AbortSignal.timeout / timeout option 5-10 detik) pada seluruh panggilan HTTP ke layanan eksternal.',
  },
  {
    pointNumber: 20,
    id: 'UX-20-SKELETON-SCREEN',
    title: 'Gunakan Skeleton Screen Saat Memuat Data',
    category: 'performance_ux',
    defaultRemediation:
      'Tampilkan skeleton UI saat memuat data asinkron untuk mengurangi perceived latency dan mencegah layout shift (CLS).',
  },
  {
    pointNumber: 21,
    id: 'UX-21-MODERN-IMAGES',
    title: 'Format Gambar Modern (WebP/AVIF) & Kompresi Ukuran Gambar',
    category: 'performance_ux',
    defaultRemediation:
      'Konversi gambar besar PNG/JPEG ke WebP atau AVIF, kompres ukuran file (<= 200 KB), dan sesuaikan dimensi gambar dengan ukuran tampilannya.',
  },
  {
    pointNumber: 22,
    id: 'UX-22-LAZY-LOAD-IMAGES',
    title: 'Lazy Loading pada Gambar Below-the-Fold (Kecuali Hero Image)',
    category: 'performance_ux',
    defaultRemediation:
      'Tambahkan loading="lazy" pada gambar di bawah lipatan layar, dan pastikan gambar utama (hero/LCP) di atas layar TIDAK menggunakan loading="lazy".',
  },
  {
    pointNumber: 23,
    id: 'UX-23-PAGINATION',
    title: 'Terapkan Paginasi untuk Daftar Data Panjang',
    category: 'performance_ux',
    defaultRemediation:
      'Batasi data per halaman (20-50 item) menggunakan offset atau cursor pagination; hindari mengembalikan seluruh isi tabel sekaligus.',
  },
  {
    pointNumber: 24,
    id: 'UX-24-BACKGROUND-JOBS',
    title: 'Pindahkan Proses Lambat ke Background Job / Queue',
    category: 'performance_ux',
    defaultRemediation:
      'Pindahkan tugas berat (email massal, generasi PDF besar, olah media) ke antrean background job agar respons HTTP tetap cepat.',
  },
  {
    pointNumber: 25,
    id: 'OPS-25-DEP-AUDIT',
    title: 'Audit Dependensi / Library Pihak Ketiga (npm audit / SCA)',
    category: 'operations_dependencies',
    defaultRemediation:
      'Jalankan npm audit / pip-audit / composer audit secara berkala dan perbarui paket dengan kerentanan kritis/tinggi sebelum rilis.',
  },
  {
    pointNumber: 26,
    id: 'OPS-26-DB-BACKUP',
    title: 'Strategi Backup Database Otomatis & Uji Pemulihan (Restore)',
    category: 'operations_dependencies',
    defaultRemediation:
      'Jadwalkan backup database harian otomatis ke lokasi penyimpanan terpisah dan lakukan uji restore berkala serta dokumentasikan SOP-nya.',
  },
  {
    pointNumber: 27,
    id: 'OPS-27-MONITORING-UPTIME',
    title: 'Monitoring Error & Uptime (Sentry / Health Endpoint)',
    category: 'operations_dependencies',
    defaultRemediation:
      'Pasang error tracking (misal Sentry) dan uptime monitoring terhadap endpoint /health agar tim langsung menerima peringatan saat crash atau down.',
  },
  {
    pointNumber: 28,
    id: 'OPS-28-TRANSPARENT-AUDIT',
    title: 'Uji Seluruh Alur & Laporan Transparan Item Terbuka',
    category: 'operations_dependencies',
    defaultRemediation:
      'Tinjau seluruh item berstatus FAIL, WARN, dan MANUAL_CHECK pada laporan ini sebelum melakukan peluncuran produksi.',
  },
];

export function createManualPlaceholder(pointNumber: number, reason: string): ChecklistFinding {
  const def = CHECKLIST_28_CATALOG.find((item) => item.pointNumber === pointNumber);
  if (!def) {
    throw new Error(`Unknown checklist point number: ${pointNumber}`);
  }
  return {
    pointNumber: def.pointNumber,
    id: def.id,
    title: def.title,
    category: def.category,
    status: 'MANUAL_CHECK',
    severity: 'info',
    source: 'manual',
    summary: reason,
    evidence: [],
    remediation: def.defaultRemediation,
  };
}

export function calculateSecurityScore(findings: ChecklistFinding[]): {
  score: number;
  counts: { pass: number; warn: number; fail: number; manual: number };
} {
  const counts = { pass: 0, warn: 0, fail: 0, manual: 0 };
  let evaluatedPoints = 0;
  let earnedPoints = 0;

  for (const f of findings) {
    if (f.status === 'PASS') {
      counts.pass += 1;
      evaluatedPoints += 1;
      earnedPoints += 1;
    } else if (f.status === 'WARN') {
      counts.warn += 1;
      evaluatedPoints += 1;
      earnedPoints += 0.5;
    } else if (f.status === 'FAIL') {
      counts.fail += 1;
      evaluatedPoints += 1;
    } else {
      counts.manual += 1;
    }
  }

  const score = evaluatedPoints === 0 ? 0 : Math.round((earnedPoints / evaluatedPoints) * 100);
  return { score, counts };
}
