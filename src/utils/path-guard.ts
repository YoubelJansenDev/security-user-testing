import fs from 'node:fs';
import path from 'node:path';

const UUID_V4_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function assertValidRunId(runId: string): string {
  if (!UUID_V4_REGEX.test(runId)) {
    throw new Error(`Invalid runId format: "${runId}". Expected UUID v4.`);
  }
  return runId;
}

export function resolveSafeSourceDir(rawSourceDir: string, allowedRoot?: string): string {
  if (!rawSourceDir || rawSourceDir.includes('\0')) {
    throw new Error('Path --source tidak valid.');
  }

  const resolved = path.resolve(rawSourceDir);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Direktori --source tidak ditemukan: ${resolved}`);
  }

  const realTarget = fs.realpathSync(resolved);
  const stat = fs.statSync(realTarget);
  if (!stat.isDirectory()) {
    throw new Error(`Path --source harus berupa direktori: ${realTarget}`);
  }

  if (allowedRoot && allowedRoot.trim().length > 0) {
    const realRoot = fs.realpathSync(path.resolve(allowedRoot));
    const relative = path.relative(realRoot, realTarget);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
      throw new Error(
        `Akses --source ditolak: direktori berada di luar ALLOWED_SAST_ROOT (${realRoot}).`,
      );
    }
  }

  return realTarget;
}

export function resolveSafeRunDir(reportsBaseDir: string, runId: string): string {
  const safeId = assertValidRunId(runId);
  const baseResolved = path.resolve(reportsBaseDir);
  const targetDir = path.resolve(baseResolved, safeId);
  const relative = path.relative(baseResolved, targetDir);

  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error('Path traversal terdeteksi pada direktori laporan.');
  }

  return targetDir;
}
