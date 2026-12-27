import fs from 'node:fs';
import path from 'node:path';
import type { ChecklistFinding } from '../../types/audit.js';
import { redactText } from '../../utils/redact.js';
import { CHECKLIST_28_CATALOG } from '../checklist-28.js';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'coverage',
  'reports',
  'vendor',
  '__pycache__',
  '.venv',
]);

const CODE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.php',
  '.go',
  '.java',
  '.rb',
  '.cs',
]);

const MAX_FILES_SCANNED = 1500;
const MAX_FILE_SIZE_BYTES = 512 * 1024;

function getDef(pointNumber: number) {
  const def = CHECKLIST_28_CATALOG.find((item) => item.pointNumber === pointNumber);
  if (!def) throw new Error(`Missing checklist definition #${pointNumber}`);
  return def;
}

interface ScannedFile {
  relPath: string;
  content: string;
  isTestFile: boolean;
}

function collectFiles(rootDir: string): { codeFiles: ScannedFile[]; docFiles: ScannedFile[] } {
  const codeFiles: ScannedFile[] = [];
  const docFiles: ScannedFile[] = [];
  let scannedCount = 0;

  function walk(currentDir: string) {
    if (scannedCount >= MAX_FILES_SCANNED) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (scannedCount >= MAX_FILES_SCANNED) return;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(path.join(currentDir, entry.name));
      } else if (entry.isFile()) {
        const fullPath = path.join(currentDir, entry.name);
        const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
        const ext = path.extname(entry.name).toLowerCase();
        const isDoc = ext === '.md' || entry.name === '.gitignore' || entry.name === '.env.example';

        if (!CODE_EXTENSIONS.has(ext) && !isDoc) continue;

        try {
          const stat = fs.statSync(fullPath);
          if (stat.size > MAX_FILE_SIZE_BYTES) continue;
          const content = fs.readFileSync(fullPath, 'utf-8');
          scannedCount += 1;

          const isTestFile = /(?:^|\/)(?:tests?|__tests__|spec|fixtures)\b|\.(?:test|spec)\./i.test(relPath);
          const item: ScannedFile = { relPath, content, isTestFile };
          if (isDoc) {
            docFiles.push(item);
          } else {
            codeFiles.push(item);
          }
        } catch {
          // Skip unreadable files
        }
      }
    }
  }

  walk(rootDir);
  return { codeFiles, docFiles };
}

function findMatches(
  files: ScannedFile[],
  regex: RegExp,
  options: { skipTests?: boolean; maxHits?: number } = {},
): string[] {
  const hits: string[] = [];
  const maxHits = options.maxHits ?? 10;

  for (const file of files) {
    if (options.skipTests && file.isTestFile) continue;
    const lines = file.content.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx] ?? '';
      if (regex.test(line)) {
        hits.push(`${file.relPath}:${idx + 1} -> ${redactText(line.trim()).slice(0, 140)}`);
        if (hits.length >= maxHits) return hits;
      }
    }
  }
  return hits;
}

/**
 * Read-only static code audit (SAST) mapping source code patterns to the 28-point checklist.
 */
export function runStaticSecurityAudit(sourceDir: string): ChecklistFinding[] {
  const { codeFiles, docFiles } = collectFiles(sourceDir);
  const findings: ChecklistFinding[] = [];

  // Point #1: Password Hashing (Argon2id/bcrypt vs MD5/SHA-1/SHA-256)
  const weakHashHits = findMatches(
    codeFiles,
    /(?:createHash\(\s*['"](?:md5|sha1|sha256)['"]\s*\)|md5\(|sha1\(|hashlib\.(?:md5|sha1|sha256)).*(?:pass|pwd|sandi)/i,
    { skipTests: true },
  );
  const strongHashHits = findMatches(
    codeFiles,
    /\b(?:argon2|bcrypt|bcryptjs|scrypt|pbkdf2)\b/i,
    { skipTests: true, maxHits: 5 },
  );
  const def1 = getDef(1);
  findings.push({
    pointNumber: 1,
    id: def1.id,
    title: def1.title,
    category: def1.category,
    source: 'sast',
    status: weakHashHits.length > 0 ? 'FAIL' : strongHashHits.length > 0 ? 'PASS' : 'MANUAL_CHECK',
    severity: weakHashHits.length > 0 ? 'critical' : 'info',
    summary:
      weakHashHits.length > 0
        ? `Terdeteksi penggunaan hash cepat (MD5/SHA-1/SHA-256) pada konteks kata sandi!`
        : strongHashHits.length > 0
          ? 'Kode menggunakan algoritma hashing kata sandi yang direkomendasikan (Argon2/bcrypt/scrypt).'
          : 'Tidak ditemukan modul hashing kata sandi di source code (lewati jika aplikasi tidak mengelola kata sandi lokal).',
    evidence: weakHashHits.length > 0 ? weakHashHits : strongHashHits,
    remediation: def1.defaultRemediation,
  });

  // Point #2: Rate-limiting middleware in code
  const rateLimitHits = findMatches(
    codeFiles,
    /\b(?:express-rate-limit|rateLimit|RateLimiter|SlowApi|Throttle|@fastify\/rate-limit)\b/i,
    { skipTests: true, maxHits: 5 },
  );
  const def2 = getDef(2);
  findings.push({
    pointNumber: 2,
    id: def2.id,
    title: def2.title,
    category: def2.category,
    source: 'sast',
    status: rateLimitHits.length > 0 ? 'PASS' : 'WARN',
    severity: rateLimitHits.length > 0 ? 'info' : 'medium',
    summary:
      rateLimitHits.length > 0
        ? 'Implementasi middleware rate-limiting ditemukan di kode sumber.'
        : 'Tidak ditemukan pustaka/middleware rate-limiting di kode sumber.',
    evidence: rateLimitHits,
    remediation: def2.defaultRemediation,
  });

  // Point #4: Dummy test credentials or hardcoded debug flags in non-test files
  const dummyAccountHits = findMatches(
    codeFiles,
    /(?:admin@test\.com|test@test\.com|password123|admin123|12345678)/i,
    { skipTests: true },
  );
  const def4 = getDef(4);
  findings.push({
    pointNumber: 4,
    id: def4.id,
    title: def4.title,
    category: def4.category,
    source: 'sast',
    status: dummyAccountHits.length > 0 ? 'WARN' : 'PASS',
    severity: dummyAccountHits.length > 0 ? 'medium' : 'info',
    summary:
      dummyAccountHits.length > 0
        ? `Terdeteksi potensi akun dummy / kata sandi uji coba di kode non-test (${dummyAccountHits.length} temuan).`
        : 'Tidak ditemukan pola akun uji coba/sandi dummy di kode produksi.',
    evidence: dummyAccountHits,
    remediation: def4.defaultRemediation,
  });

  // Point #6: Trusting browser-supplied price/discount/total
  const clientPriceHits = findMatches(
    codeFiles,
    /req\.body\.(?:price|total|totalPrice|totalAmount|discount|amount|role)\b/i,
    { skipTests: true },
  );
  const def6 = getDef(6);
  findings.push({
    pointNumber: 6,
    id: def6.id,
    title: def6.title,
    category: def6.category,
    source: 'sast',
    status: clientPriceHits.length > 0 ? 'WARN' : 'MANUAL_CHECK',
    severity: clientPriceHits.length > 0 ? 'high' : 'info',
    summary:
      clientPriceHits.length > 0
        ? `Terdeteksi pembacaan field sensitif bisnis (price/total/discount/role) langsung dari req.body — pastikan dihitung ulang atau divalidasi di server.`
        : 'Tidak terdeteksi pola pembacaan price/discount/role langsung dari req.body; verifikasi manual tetap disarankan bila ada alur transaksi.',
    evidence: clientPriceHits,
    remediation: def6.defaultRemediation,
  });

  // Point #7: Server-side input validation library presence
  const validationLibHits = findMatches(
    codeFiles,
    /\b(?:zod|joi|yup|express-validator|class-validator|pydantic|valibot|ajv)\b/i,
    { skipTests: true, maxHits: 5 },
  );
  const def7 = getDef(7);
  findings.push({
    pointNumber: 7,
    id: def7.id,
    title: def7.title,
    category: def7.category,
    source: 'sast',
    status: validationLibHits.length > 0 ? 'PASS' : 'WARN',
    severity: validationLibHits.length > 0 ? 'info' : 'medium',
    summary:
      validationLibHits.length > 0
        ? 'Kode menggunakan pustaka validasi skema di sisi server.'
        : 'Tidak terdeteksi pustaka validasi skema standar (Zod/Joi/Pydantic/dll.) di kode sumber.',
    evidence: validationLibHits,
    remediation: def7.defaultRemediation,
  });

  // Point #8: SQL Injection & XSS static risk patterns
  const rawSqlHits = findMatches(
    codeFiles,
    /(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|['"](?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/i,
    { skipTests: true },
  );
  const unsafeHtmlHits = findMatches(
    codeFiles,
    /\b(?:dangerouslySetInnerHTML|innerHTML\s*=|outerHTML\s*=|document\.write\(|v-html)\b/,
    { skipTests: true },
  );
  const def8 = getDef(8);
  const combined8 = [
    ...rawSqlHits.map((h) => `[Potensi Raw SQL] ${h}`),
    ...unsafeHtmlHits.map((h) => `[Potensi XSS Sink] ${h}`),
  ];
  findings.push({
    pointNumber: 8,
    id: def8.id,
    title: def8.title,
    category: def8.category,
    source: 'sast',
    status: rawSqlHits.length > 0 ? 'FAIL' : unsafeHtmlHits.length > 0 ? 'WARN' : 'PASS',
    severity: rawSqlHits.length > 0 ? 'critical' : unsafeHtmlHits.length > 0 ? 'high' : 'info',
    summary:
      combined8.length > 0
        ? `Ditemukan ${rawSqlHits.length} pola konkatenasi SQL mentah dan ${unsafeHtmlHits.length} pola render HTML mentah yang berisiko SQLi/XSS.`
        : 'Tidak ditemukan pola raw SQL string interpolation maupun DOM XSS sink berisiko pada file kode yang dipindai.',
    evidence: combined8,
    remediation: def8.defaultRemediation,
  });

  // Point #9: Hardcoded secrets or NEXT_PUBLIC_/VITE_ secret exposure
  const hardcodedSecretHits = findMatches(
    codeFiles,
    /(?:AIza[0-9A-Za-z\-_]{35}|\bsk-(?:proj-|ant-)?[A-Za-z0-9\-_]{24,}|\bAKIA[0-9A-Z]{16}\b|(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD))/,
    { skipTests: true },
  );
  const def9 = getDef(9);
  findings.push({
    pointNumber: 9,
    id: def9.id,
    title: def9.title,
    category: def9.category,
    source: 'sast',
    status: hardcodedSecretHits.length > 0 ? 'FAIL' : 'PASS',
    severity: hardcodedSecretHits.length > 0 ? 'critical' : 'info',
    summary:
      hardcodedSecretHits.length > 0
        ? `Terdeteksi ${hardcodedSecretHits.length} potensi hardcoded API key / variabel frontend berawalan NEXT_PUBLIC_/VITE_ yang memuat secret!`
        : 'Tidak ditemukan pola hardcoded API key atau secret berawalan NEXT_PUBLIC_/VITE_ di kode sumber.',
    evidence: hardcodedSecretHits,
    remediation: def9.defaultRemediation,
  });

  // Point #10: .gitignore check for .env, .pem, .key
  const gitignoreFile = docFiles.find((f) => f.relPath === '.gitignore');
  const def10 = getDef(10);
  if (!gitignoreFile) {
    findings.push({
      pointNumber: 10,
      id: def10.id,
      title: def10.title,
      category: def10.category,
      source: 'sast',
      status: 'FAIL',
      severity: 'high',
      summary: 'File .gitignore tidak ditemukan pada direktori root source code.',
      evidence: ['File .gitignore tidak ada.'],
      remediation: def10.defaultRemediation,
    });
  } else {
    const hasEnv = /^\.env\b/m.test(gitignoreFile.content);
    const hasPemOrKey = /\*\.pem|\*\.key/m.test(gitignoreFile.content);
    findings.push({
      pointNumber: 10,
      id: def10.id,
      title: def10.title,
      category: def10.category,
      source: 'sast',
      status: hasEnv && hasPemOrKey ? 'PASS' : hasEnv ? 'WARN' : 'FAIL',
      severity: !hasEnv ? 'high' : !hasPemOrKey ? 'low' : 'info',
      summary:
        hasEnv && hasPemOrKey
          ? '.gitignore sudah mengecualikan file .env serta kunci privat (.pem/.key).'
          : !hasEnv
            ? '.gitignore belum menyertakan aturan pengecualian untuk file .env!'
            : '.gitignore sudah mengecualikan .env, disarankan menambahkan *.pem dan *.key juga.',
      evidence: [`.gitignore: .env=${hasEnv}, *.pem/*.key=${hasPemOrKey}`],
      remediation: def10.defaultRemediation,
    });
  }

  // Point #11: Logging sensitive fields
  const sensitiveLogHits = findMatches(
    codeFiles,
    /(?:console\.log|logger\.(?:info|debug|warn|error))\([^)]*\b(?:password|passwd|jwt|accessToken|refreshToken|apiKey|secretKey|authorization)\b/i,
    { skipTests: true },
  );
  const def11 = getDef(11);
  findings.push({
    pointNumber: 11,
    id: def11.id,
    title: def11.title,
    category: def11.category,
    source: 'sast',
    status: sensitiveLogHits.length > 0 ? 'WARN' : 'PASS',
    severity: sensitiveLogHits.length > 0 ? 'high' : 'info',
    summary:
      sensitiveLogHits.length > 0
        ? `Terdeteksi ${sensitiveLogHits.length} baris log yang berpotensi mencetak password, token, atau API key.`
        : 'Tidak terdeteksi pola pencetakan password/token/secret langsung ke logger.',
    evidence: sensitiveLogHits,
    remediation: def11.defaultRemediation,
  });

  // Point #12: File upload handling & magic bytes check
  const uploadHits = findMatches(
    codeFiles,
    /\b(?:multer|formidable|busboy|multipart|req\.file|req\.files)\b/i,
    { skipTests: true, maxHits: 5 },
  );
  const magicByteHits = findMatches(
    codeFiles,
    /\b(?:file-type|fileTypeFromBuffer|magicBytes|magic-bytes|randomUUID)\b/i,
    { skipTests: true, maxHits: 5 },
  );
  const def12 = getDef(12);
  findings.push({
    pointNumber: 12,
    id: def12.id,
    title: def12.title,
    category: def12.category,
    source: 'sast',
    status:
      uploadHits.length === 0
        ? 'MANUAL_CHECK'
        : magicByteHits.length > 0
          ? 'PASS'
          : 'WARN',
    severity: uploadHits.length > 0 && magicByteHits.length === 0 ? 'high' : 'info',
    summary:
      uploadHits.length === 0
        ? 'Tidak ditemukan modul upload file di kode sumber (lewati jika fitur upload tidak ada).'
        : magicByteHits.length > 0
          ? 'Modul upload disertai indikasi validasi biner (magic bytes) / pengacakan UUID.'
          : 'Modul upload file ditemukan, namun belum terdeteksi validasi magic bytes atau penamaan UUID.',
    evidence: [...uploadHits, ...magicByteHits],
    remediation: def12.defaultRemediation,
  });

  // Point #17: Stack trace returned in HTTP response
  const stackRespHits = findMatches(
    codeFiles,
    /res\.(?:json|send|status\([^)]*\)\.(?:json|send))\([^)]*\berr(?:or)?\.stack\b/,
    { skipTests: true },
  );
  if (stackRespHits.length > 0) {
    const def17 = getDef(17);
    findings.push({
      pointNumber: 17,
      id: def17.id,
      title: def17.title,
      category: def17.category,
      source: 'sast',
      status: 'FAIL',
      severity: 'high',
      summary: 'Terdeteksi pengiriman error.stack secara langsung dalam respons HTTP.',
      evidence: stackRespHits,
      remediation: def17.defaultRemediation,
    });
  }

  // Point #19: External HTTP fetch/axios calls without timeout/signal
  const externalCallHits = findMatches(codeFiles, /\b(?:fetch|axios\.(?:get|post|put|delete))\(/, {
    skipTests: true,
    maxHits: 10,
  });
  const timeoutHits = findMatches(
    codeFiles,
    /\b(?:AbortController|AbortSignal\.timeout|timeoutMs|timeout\s*:)\b/,
    { skipTests: true, maxHits: 5 },
  );
  const def19 = getDef(19);
  findings.push({
    pointNumber: 19,
    id: def19.id,
    title: def19.title,
    category: def19.category,
    source: 'sast',
    status:
      externalCallHits.length === 0
        ? 'MANUAL_CHECK'
        : timeoutHits.length > 0
          ? 'PASS'
          : 'WARN',
    severity: externalCallHits.length > 0 && timeoutHits.length === 0 ? 'medium' : 'info',
    summary:
      externalCallHits.length === 0
        ? 'Tidak ditemukan panggilan HTTP eksternal di kode yang dipindai.'
        : timeoutHits.length > 0
          ? 'Panggilan HTTP eksternal disertai pola penanganan timeout / AbortController.'
          : 'Terdeteksi panggilan fetch/axios eksternal namun tidak ditemukan konfigurasi timeout/AbortController.',
    evidence: timeoutHits.length > 0 ? timeoutHits : externalCallHits.slice(0, 5),
    remediation: def19.defaultRemediation,
  });

  // Point #26: Backup strategy mentioned in docs/scripts
  const backupDocHits = findMatches([...docFiles, ...codeFiles], /\b(?:pg_dump|mysqldump|backup|restore)\b/i, {
    maxHits: 5,
  });
  const def26 = getDef(26);
  findings.push({
    pointNumber: 26,
    id: def26.id,
    title: def26.title,
    category: def26.category,
    source: 'sast',
    status: backupDocHits.length > 0 ? 'MANUAL_CHECK' : 'WARN',
    severity: backupDocHits.length > 0 ? 'info' : 'low',
    summary:
      backupDocHits.length > 0
        ? 'Referensi backup/restore ditemukan di dokumentasi/skrip; verifikasi jadwal otomatis & uji pemulihan berkala di produksi.'
        : 'Belum ditemukan dokumentasi strategi backup & uji restore database pada repositori.',
    evidence: backupDocHits,
    remediation: def26.defaultRemediation,
  });

  // Point #27: Monitoring / Sentry integration
  const monitoringHits = findMatches(
    codeFiles,
    /\b(?:@sentry|Sentry\.init|opentelemetry|datadog|prometheus|\/health)\b/i,
    { skipTests: true, maxHits: 5 },
  );
  const def27 = getDef(27);
  findings.push({
    pointNumber: 27,
    id: def27.id,
    title: def27.title,
    category: def27.category,
    source: 'sast',
    status: monitoringHits.length > 0 ? 'PASS' : 'WARN',
    severity: monitoringHits.length > 0 ? 'info' : 'low',
    summary:
      monitoringHits.length > 0
        ? 'Indikasi integrasi monitoring error/uptime ditemukan di kode sumber.'
        : 'Belum terdeteksi integrasi error monitoring (misal Sentry) atau endpoint /health pada kode sumber.',
    evidence: monitoringHits,
    remediation: def27.defaultRemediation,
  });

  return findings;
}
