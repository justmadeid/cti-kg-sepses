# OpenCTI sebagai graf tertaut SEPSES — contoh implementasi (tahap 1)

Web statis yang menampilkan laporan OpenCTI (konektor AlienVault OTX) sebagai graf RDF bertaut SEPSES, dalam tiga
lapisan, dengan kueri contoh, aturan turunan, dan unduhan data. Dibuat untuk ditunjukkan ke tim SEPSES; **tidak publik**.
Seluruh pemrosesan berjalan di peramban (Oxigraph WASM); Vercel hanya menyajikan berkas statis.

Rancangan dan keputusan: `sepses-web/RANCANGAN.md` di ruang kerja tesis (8 Desember 2026, DEC-019).

## Isi

| Halaman | Isi |
|---|---|
| Graf | Satu graf, tiga lapisan: **1** OpenCTI saja (STONES 0.3.1), **2** + SEPSES (CVE, CWE, CAPEC, CPE, KEV, ATT&CK), **3** + bukti `ev:` (σ, κ, ν, B0–B3) dan kesimpulan aturan. Fokus pada kelompok, CVE, atau laporan; klik simpul untuk rincian dan URL laporan asal |
| Kueri contoh | CQ1–CQ12 dijalankan dua kali (setia di lapisan 2, usulan di lapisan 3) dan CQ12b berawal produk |
| Aturan | A1–A4 (SPARQL CONSTRUCT) beserta hitungannya; bisa dijalankan ulang di peramban |
| Unduh | T-box, `ev:`, `octi:`, SHACL V1–V8, A-box, irisan SEPSES, bukti dan turunan, CSV laporan dan URL, penautan, relasi berbukti |
| Tentang | Arti lapisan, batasan data, peta permintaan diskusi 2 Desember 2026 |

## Data

`public/data/` dibangkitkan dari keluaran EXP-11 di ruang kerja tesis (`experiments/EXP-11-eksperimen-penuh/runs/2026-12-06`),
dibatasi pada 19 laporan sampel. SHA-256 sumber dan berkas ada di `public/data/manifest.json`.

| Graf | Triple | Isi |
|---|---:|---|
| `tbox` | 4.261 | STONES 0.3.1 + `ev:` 0.2 + `octi:` |
| `opencti` | 105.955 | Laporan, objek yang dirujuk `objectRefs`, rujukan eksternal (tanpa indikator) |
| `sepses` | 140.186 | Irisan cuplikan SEPSES 6 Desember 2026 + `owl:sameAs` objek sampel |
| `bukti` | 56.202 | `ev:` untuk relasi dan kemunculan di laporan sampel, penanda `exp:inSample` |
| `turunan` | 33.079 | Hasil aturan A1–A4 (dihitung dengan Oxigraph oleh `scripts/uji_angka.mjs`) |

κ, ν, dan tingkat bukti adalah nilai seluruh korpus (1.691 laporan), sama dengan `sampel.json` EXP-11.

## Uji jawaban-diketahui

`npm run uji` memuat data lewat jalur yang sama dengan peramban (DecompressionStream, graf bernama, klausa `FROM`)
lalu membandingkan 14 angka dengan EXP-11: jumlah laporan dan relasi sampel, CQ7 (48 pasangan, 3 pada B1),
penautan per jenis, aturan A1–A4, dan CQ12b. Hasil 8 Desember 2026: 14 dari 14 cocok.

Catatan: A1 dan A2 tidak bersaring sampel. EXP-11 mencatat 70 dan 56 untuk seluruh korpus; pada 19 laporan sampel
keduanya 35, dihitung ulang langsung dari berkas EXP-11.

## Pyodide

Pemetaan JSON → RDF untuk unggah laporan (tahap 2) akan memakai Pyodide dengan kode pemetaan tesis. Uji kelayakan
8 Desember 2026 (`scripts/pyodide/`): `exp10_petakan_stones.py` dengan rdflib 7.6.0 di Pyodide 0.27 menghasilkan
36.038 triple yang identik dengan CPython untuk satu laporan sampel.

## Menjalankan

```bash
npm install
npm run dev          # http://localhost:5173
npm run siapkan      # bangun ulang public/data dari ruang kerja tesis (../Research-tesis) lalu uji
npm run build        # keluaran di dist/
```

## Vercel

- Hubungkan repositori ini; pengaturan build ada di `vercel.json`.
- Atur `BASIC_AUTH_USER` dan `BASIC_AUTH_PASSWORD` di Environment Variables. `middleware.ts` mengunci seluruh situs,
  termasuk `/data/`; tanpa keduanya semua permintaan ditolak. Middleware ini belum diuji di Vercel.

## Batasan

- Hanya 19 laporan sampel; indikator tidak dimuat.
- Data SEPSES adalah cuplikan 6 Desember 2026; bentuk IRI CPE di SEPSES berubah sejak 27 Oktober 2026.
- Namespace `http://example.org/tesis/` masih sementara.
- Belum ada: unggah laporan, simulasi pembaruan dan perkalian silang, panel validasi SHACL (tahap 2); koneksi langsung ke
  *endpoint* SEPSES, tarik dari OTX, API/MCP (tahap 3).
