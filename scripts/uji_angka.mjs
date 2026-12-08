// Uji jawaban-diketahui untuk data web (public/data), dengan Oxigraph (mesin yang sama dengan peramban).
// Tahap 1: muat graf ke graf bawaan, jalankan aturan A1-A4, tulis hasilnya ke public/data/turunan.nt.gz.
// Tahap 2 (jalur peramban): muat ulang lewat DecompressionStream ke graf bernama, pilih lapisan 3 dengan FROM
//   seperti src/worker.ts, lalu bandingkan angka dengan sampel.json dan hitungan aturan EXP-11.
// Pemakaian: node scripts/uji_angka.mjs
import fs from "fs";
import zlib from "zlib";
import oxigraph from "oxigraph";

const D = new URL("../public/data/", import.meta.url).pathname;
const kueri = (f) => fs.readFileSync(D + "kueri/" + f, "utf8");
const PRE = kueri("a1-multilaporan.rq").split("\n").filter((b) => b.startsWith("PREFIX")).join("\n") +
  "\nPREFIX exp: <http://example.org/tesis/exp#>\nPREFIX owl: <http://www.w3.org/2002/07/owl#>\n";
const ATURAN = ["a1-multilaporan", "a2-multidomain", "a3-kandidat-cpe", "a3-kandidat-capec", "a4-perlu-ditinjau"];

// ---------------------------------------------------------------- tahap 1: aturan
{
  const st = new oxigraph.Store();
  for (const g of ["tbox", "opencti", "sepses", "bukti"]) {
    st.load(zlib.gunzipSync(fs.readFileSync(D + g + ".nt.gz")).toString("utf8"), { format: "application/n-triples" });
  }
  const turunan = new oxigraph.Store();
  for (const a of ATURAN) {
    const t1 = Date.now();
    const quads = st.query(kueri(a + ".rq"));
    for (const q of quads) { st.add(q); turunan.add(q); }
    console.log("aturan", a, quads.length, "triple", (Date.now() - t1) / 1000, "s");
  }
  fs.writeFileSync(D + "turunan.nt.gz", zlib.gzipSync(
    turunan.dump({ format: "application/n-triples", from_graph_name: oxigraph.defaultGraph() })));
}

// ---------------------------------------------------------------- tahap 2: jalur peramban
const G = (g) => "http://example.org/web/graph/" + g;
const LAPISAN3 = ["tbox", "opencti", "sepses", "bukti", "turunan"];
async function teks(f) {  // sama dengan teks() di src/worker.ts
  const buf = new Uint8Array(fs.readFileSync(D + f));
  const s = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
  return await new Response(s).text();
}
function denganLapisan(q, graf) {  // sama dengan denganLapisan() di src/worker.ts
  const bersih = q.split("\n").filter((b) => !b.trimStart().startsWith("#")).join("\n");
  const m = bersih.match(/\bWHERE\s*\{/i);
  return bersih.slice(0, m.index) + graf.map((g) => `FROM <${G(g)}>`).join(" ") + " " + bersih.slice(m.index);
}
const t0 = Date.now();
const st = new oxigraph.Store();
for (const g of LAPISAN3) {
  st.load(await teks(g + ".nt.gz"), { format: "application/n-triples", to_graph_name: oxigraph.namedNode(G(g)) });
}
console.log("jalur peramban: dimuat", st.size, "triple dalam", (Date.now() - t0) / 1000, "s");
const tanya = (q) => st.query(denganLapisan(PRE + q, LAPISAN3));
const satu = (q) => Number(tanya(q)[0].values().next().value.value);

const harap = JSON.parse(fs.readFileSync(D + "sampel.json", "utf8"));
const hasil = [];
const cek = (nama, dapat, ingin) => hasil.push([nama, dapat, ingin, JSON.stringify(dapat) === JSON.stringify(ingin)]);

cek("laporan sampel", satu("SELECT (COUNT(DISTINCT ?r) AS ?n) WHERE { ?r exp:inSample true }"), harap.laporan_sampel);
const DI = "?o_ ev:occurrenceOf ?rel ; ev:reportedIn ?r_ . ?r_ exp:inSample true .";
cek("relasi entitas sampel", satu(`SELECT (COUNT(DISTINCT ?rel) AS ?n) WHERE { ?rel a ev:EvidencedRelationship . ${DI} }`),
  harap.relasi_entitas_sampel);
const dasar = `?c kev:hasEntry ?e ; dct:identifier ?cve . ?e kev:knownRansomwareCampaignUse "Known" .
  ?rel a ev:EvidencedRelationship ; stones:sourceRef ?a ; stones:targetRef ?c ; stones:relationshipType "targets" ;
  ev:evidenceLevel ?tingkat . ?a a stones:IntrusionSet ; stones:name ?aktor . ${DI}`;
const rows = tanya(`SELECT DISTINCT ?cve ?aktor ?tingkat WHERE { ${dasar} }`)
  .map((m) => [m.get("cve").value, m.get("aktor").value, m.get("tingkat").value.split("#")[1]]);
const pas = new Set(rows.map((r) => r[0] + "|" + r[1]));
const b1 = [...new Set(rows.filter((r) => ["B1", "B2", "B3"].includes(r[2])).map((r) => r[0] + "|" + r[1]))].sort();
cek("CQ7 tanpa saringan", pas.size, harap.cq07.tanpa_saringan);
cek("CQ7 B1", b1.map((x) => x.split("|")), harap.cq07.pasangan_B1);
for (const k of ["IntrusionSet", "Malware", "AttackPattern", "Vulnerability"]) {
  const r = tanya(`SELECT (COUNT(DISTINCT ?x) AS ?n) (COUNT(DISTINCT ?y) AS ?t) WHERE {
    ?r exp:inSample true ; stones:objectRefs ?x . ?x a stones:${k} . OPTIONAL { ?x owl:sameAs ?s . BIND(?x AS ?y) } }`)[0];
  cek("penautan " + k, { dirujuk: Number(r.get("n").value), tertaut: Number(r.get("t").value) }, harap.penautan[k]);
}
const n = (pola) => satu(`SELECT (COUNT(DISTINCT ?s) AS ?n) WHERE { ${pola} }`);
// A1 dan A2 tidak bersaring sampel: EXP-11 mencatat 70 dan 56 untuk seluruh korpus. Pada lingkup 19 laporan
// sampel keduanya 35 (dihitung ulang langsung dari abox-entitas.nt dan bukti-entitas.nt EXP-11, 8 Des 2026).
cek("A1 multilaporan", n("?s ev:status ev:MultiReport"), 35);
cek("A2 multidomain", n("?s ev:status ev:MultiDomain"), 35);
cek("A3 kandidat CPE", n("?s a ev:Candidate ; ev:reaches ?x . ?x a cpe:CPE"), 2718);
cek("A3 kandidat CAPEC", n("?s a ev:Candidate ; ev:reaches ?x . ?x a capec:CAPEC"), 1288);
cek("A4 perlu ditinjau", n("?s ev:reviewRequired ev:MultiReport") + n("?s ev:reviewRequired ev:MultiDomain"), 6408);
// CQ12b (kueri berawal produk) pada sampel: RondoDoX lewat CVE-2023-1389 harus ada dan bertingkat B1
const p12 = st.query(denganLapisan(kueri("cq12b-produk.rq"), LAPISAN3)).map((m) => [m.get("aktor").value, m.get("tingkat").value]);
cek("CQ12b TP-Link: RondoDoX B1", p12.some(([a, t]) => a === "RondoDoX" && t === "B1"), true);

let gagal = 0;
for (const [nama, d, i, ok] of hasil) {
  console.log(ok ? "cocok " : "BEDA  ", nama, JSON.stringify(d), ok ? "" : "harap " + JSON.stringify(i));
  if (!ok) gagal++;
}
console.log(gagal ? `${gagal} beda` : `semua cocok (${hasil.length})`);
process.exit(gagal ? 1 : 0);
