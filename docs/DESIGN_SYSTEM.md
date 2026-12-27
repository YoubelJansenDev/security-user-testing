# Report Visual & Formatting Spec (HTML/PDF Only)

> **Catatan Ruang Lingkup:** SentinelUX tidak memiliki Web Dashboard atau antarmuka website. Dokumen ini hanya mengatur standar tipografi, warna status, dan tata letak **dokumen laporan HTML & PDF** (`security-report` dan `user-report`) agar hasil audit rapi, profesional, dan mudah dibaca layaknya laporan audit teknis (seperti Cloudflare / OWASP Audit Report).

## 01 Visual Identity (Dokumen Laporan)
Ringkas, teknis, presisi, kontras tinggi, siap cetak (A4 PDF).

## 02 Colour Palette (Status & Struktur Laporan)
| Nama | Kode Hex | Kegunaan di Laporan HTML/PDF |
| :--- | :--- | :--- |
| Primary | `#0F172A` | Teks utama, judul laporan, header tabel |
| Accent | `#2563EB` | Aksen judul dokumen, tautan referensi, penanda bagian |
| Secondary | `#475569` | Subjudul, metadata audit (URL target, tanggal, `runId`) |
| Background | `#FAFAFA` | Latar kotak ringkasan & baris tabel selang-seling |
| Surface | `#FFFFFF` | Latar halaman dokumen |
| Border | `#E2E8F0` | Garis pemisah tabel, kotak kode, dan antarbagian |
| Success | `#22C55E` | Badge status `PASS` / temuan sudah baik |
| Warning | `#F59E0B` | Badge status `WARN` / gambar berat / optimasi disarankan |
| Error | `#EF4444` | Badge status `FAIL` / celah keamanan kritis atau tinggi |
| Info / Manual | `#0284C7` | Badge status `MANUAL_CHECK` / catatan verifikasi manual |
| Muted | `#6B7280` | Nomor halaman, footer dokumen, keterangan gambar |

## 03 Typography
- **Font Dokumen:** `Inter`, `system-ui`, `-apple-system`, `sans-serif`
- **Font Monospace (URL, Header HTTP, Path File, Cuplikan Kode):** `JetBrains Mono`, `ui-monospace`, `monospace`
- **H1 (Judul Laporan):** `28px`, Bold (`700`)
- **H2 (Judul Bagian):** `20px`, Semibold (`600`)
- **H3 (Subbagian):** `16px`, Semibold (`600`)
- **Body:** `14px`, Regular (`400`), `line-height: 1.6`
- **Caption / Tabel:** `12px`–`13px`

## 04 Layout & Print Rules (A4 PDF)
- Margin cetak PDF: `16mm` (atas/bawah/kiri/kanan), ukuran kertas `A4`, `printBackground: true`.
- Gunakan `break-inside: avoid` pada kartu temuan, tabel ringkas, dan blok *screenshot* agar tidak terpotong di pergantian halaman PDF.
- Setiap dokumen menampilkan header jelas yang membedakan **SECURITY AUDIT REPORT** vs **USER EXPERIENCE & PERFORMANCE REPORT**, lengkap dengan URL target, timestamp, dan `runId`.
- Gambar *screenshot* yang disematkan pada `user-report.html` wajib terkompresi (`WebP`) dengan batas lebar maksimal 100% halaman.
