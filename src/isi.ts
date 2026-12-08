// Teks tetap: daftar CQ (Bab IV proposal, Tabel CQ) dan peta permintaan diskusi 2 Desember 2026.

export interface CQ { kode: string; berkas: string; tanya: string; perlu: string; setia: boolean }

export const DAFTAR_CQ: CQ[] = [
  { kode: "CQ1", berkas: "cq01", tanya: "Kelompok penyerang mana yang dikaitkan dengan CVE-2025-8088, menurut laporan mana, terbit kapan?", perlu: "Sumber per relasi", setia: true },
  { kode: "CQ2", berkas: "cq02", tanya: "Dari kelompok tersebut, mana yang dimuat lebih dari satu laporan?", perlu: "Koroborasi", setia: true },
  { kode: "CQ3", berkas: "cq03", tanya: "Teknik apa yang dikaitkan dengan CVE-2025-0108, dan apa tingkat buktinya?", perlu: "Tingkat bukti, asal struktural", setia: true },
  { kode: "CQ4", berkas: "cq04", tanya: "CVE mana yang dikaitkan dengan RomCom, dan mana yang hanya berasal dari satu laporan?", perlu: "Koroborasi", setia: true },
  { kode: "CQ5", berkas: "cq05", tanya: "Laporan apa yang mengaitkan CVE-2025-8088 dengan kelompok penyerang sebelum CVE itu masuk KEV?", perlu: "Waktu terbit, KEV", setia: true },
  { kode: "CQ6", berkas: "cq06", tanya: "Untuk produk yang terdampak CVE-2025-8088, ancaman apa yang terlapor dan dengan bukti apa?", perlu: "Sambungan SEPSES", setia: true },
  { kode: "CQ7", berkas: "cq07", tanya: "CVE di KEV bertanda dipakai ransomware yang dikaitkan dengan kelompok penyerang pada tingkat B1 ke atas?", perlu: "Tingkat bukti, KEV", setia: true },
  { kode: "CQ9", berkas: "cq09", tanya: "Laporan sektoral mengaitkan CVE dan kelompok apa, dan mana yang hanya dimuat laporan itu?", perlu: "Koroborasi, asal struktural", setia: true },
  { kode: "CQ10", berkas: "cq10", tanya: "Pola serangan dan produk apa yang terjangkau dari sebuah kelompok penyerang, dan apa tingkat bukti tiap jalurnya?", perlu: "Bukti jalur", setia: true },
  { kode: "CQ11", berkas: "cq11", tanya: "Jalur kelompok–CVE–produk mana yang tautan terlemahnya minimal B1?", perlu: "Bukti jalur", setia: true },
  { kode: "CQ12", berkas: "cq12", tanya: "Untuk produk dari CVE-2023-1389, kelompok penyerang mana yang terjangkau, dipilah menurut tingkat bukti?", perlu: "Bukti jalur", setia: true },
  { kode: "CQ12b", berkas: "cq12b-produk", tanya: "Kelompok penyerang mana yang dilaporkan menargetkan kerentanan pada produk saya, dan seberapa kuat buktinya? (masukan: potongan label CPE)", perlu: "Sambungan SEPSES, tingkat bukti", setia: false },
];

export const ATURAN = [
  { kode: "A1", berkas: "a1-multilaporan", arti: "Relasi kelompok → CVE yang dimuat dua laporan atau lebih diberi status multilaporan" },
  { kode: "A2", berkas: "a2-multidomain", arti: "Relasi kelompok → CVE yang laporannya berasal dari dua domain sumber atau lebih diberi status multidomain" },
  { kode: "A3", berkas: "a3-kandidat-cpe", arti: "Kandidat jangkauan kelompok → produk (CPE) lewat CVE, dari relasi yang dimuat laporan sampel" },
  { kode: "A3", berkas: "a3-kandidat-capec", arti: "Kandidat jangkauan kelompok → pola serangan (CAPEC) lewat CVE dan CWE" },
  { kode: "A4", berkas: "a4-perlu-ditinjau", arti: "Kandidat yang tautan terlemahnya belum memenuhi status ditandai perlu ditinjau" },
];

// Peta permintaan dan pertanyaan pada diskusi SEPSES 2 Desember 2026 ke bagian web ini (tahap 1).
export const PETA = [
  ["A1, A3", "T-box STIX lengkap (STONES), konsisten dan valid", "Tentang › Model; Unduh › T-box"],
  ["A4, A5", "Contoh hasil pemetaan; versi beta untuk integrasi", "Graf lapisan 1; Unduh › A-box"],
  ["A6", "AlienVault sebagai sumber data terstruktur", "Data: 19 laporan dari konektor AlienVault OTX"],
  ["A7", "Tarik berkala dan petakan otomatis", "Tahap 2 (simulasi pembaruan)"],
  ["A8, Q4, Q5", "Asal-usul (provenance) AlienVault OTX", "Rincian laporan (sumber, terbit, URL); pemeriksaan lanjut belum"],
  ["A9", "Laporan asal tetap ada, minimal URL-nya", "Klik simpul laporan; Unduh › Laporan dan URL"],
  ["A10", "Apa yang bisa setelah tertaut, yang tidak bisa di OpenCTI biasa", "Graf lapisan 2–3; Kueri (setia vs usulan); Aturan"],
  ["A11", "Validasi SHACL dan mutu data", "Unduh › bentuk SHACL V1–V8; panel validasi menyusul di tahap 2"],
  ["A12, Q1", "Entitas selain CVE dan MITRE yang dapat ditautkan", "Unduh › Tabel penautan per jenis"],
  ["A13, Q6", "Aplikasi hilir lewat MCP atau API", "Tahap 3"],
  ["Q2, Q3", "Apakah OpenCTI berbentuk KG; adakah ontologi STIX dalam OWL", "Graf lapisan 1 (STIX sebagai RDF dengan STONES)"],
];
