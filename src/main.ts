import cytoscape from "cytoscape";
import "./style.css";
import { DAFTAR_CQ, ATURAN, PETA } from "./isi";
import type { tampilFG } from "./fg";
import { siapkanKosakata } from "./kosakata";
import { buatPemilih, type Butir, type Kelompok } from "./pemilih";

// ---------------------------------------------------------------- worker
const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
let nomor = 0;
const tunggu = new Map<number, [(v: any) => void, (e: any) => void]>();
worker.onmessage = (e) => {
  const { id, ok, hasil, galat } = e.data;
  const [res, rej] = tunggu.get(id)!;
  tunggu.delete(id);
  ok ? res(hasil) : rej(new Error(galat));
};
function panggil<T = any>(op: string, args?: any): Promise<T> {
  const id = ++nomor;
  return new Promise((res, rej) => { tunggu.set(id, [res, rej]); worker.postMessage({ id, op, args }); });
}
type Hasil = { vars: string[]; rows: string[][]; ms: number };
const pilih = (q: string, lapisan: number, tanpa: string[] = []) => panggil<Hasil>("pilih", { q: PRE + q, lapisan, tanpa });

const PRE = `PREFIX stones: <https://cyberterrain.org/ns/stones#>
PREFIX ev: <http://example.org/tesis/ev#>
PREFIX exp: <http://example.org/tesis/exp#>
PREFIX owl: <http://www.w3.org/2002/07/owl#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
PREFIX dct: <http://purl.org/dc/terms/>
PREFIX cve: <http://w3id.org/sepses/vocab/ref/cve#>
PREFIX cwe: <http://w3id.org/sepses/vocab/ref/cwe#>
PREFIX kev: <http://w3id.org/sepses/vocab/ref/kev#>
`;
const DASAR = import.meta.env.BASE_URL;
const kueriTeks = (f: string) => fetch(`${DASAR}data/kueri/${f}.rq`).then((r) => r.text());

// ---------------------------------------------------------------- pembantu
const $ = <T extends HTMLElement = HTMLElement>(s: string) => document.querySelector(s) as T;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const pendek = (iri: string) => iri.replace(/^.*[#/]/, "");
const angka = (n: number) => n.toLocaleString("id-ID");

function unduh(nama: string, isi: string, tipe = "text/plain") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([isi], { type: tipe }));
  a.download = nama;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
function csv(h: Hasil) {
  const sel = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  return [h.vars, ...h.rows].map((r) => r.map(sel).join(",")).join("\n") + "\n";
}
function tabel(h: Hasil, batas = 200) {
  if (!h.rows.length) return `<p class="redup">Tidak ada baris.</p>`;
  const tampil = (v: string) => (v.startsWith("http") ? `<span title="${esc(v)}">${esc(pendek(v))}</span>` : esc(v));
  return `<div class="gulir"><table><thead><tr>${h.vars.map((v) => `<th>${v}</th>`).join("")}</tr></thead><tbody>${h.rows
    .slice(0, batas).map((r) => `<tr>${r.map((c) => `<td>${tampil(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>${
    h.rows.length > batas ? `<p class="redup">${batas} dari ${h.rows.length} baris ditampilkan; unduh CSV untuk semuanya.</p>` : ""}`;
}

// ---------------------------------------------------------------- tab
document.querySelectorAll<HTMLButtonElement>("nav button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach((x) => x.classList.toggle("aktif", x === b));
    document.querySelectorAll("main > section").forEach((s) => s.classList.toggle("tampak", s.id === b.dataset.tab));
    if (b.dataset.tab === "graf") { cy?.resize(); fg?.pas(); }
  }));

// ---------------------------------------------------------------- graf
let cy: cytoscape.Core | undefined;
let fg: ReturnType<typeof tampilFG> | undefined;
let penampil: "cy" | "fg" = (localStorage.getItem("penampil") as "cy" | "fg") || "cy";
let elTerakhir: cytoscape.ElementDefinition[] = [];
let lapisan = 1;
const WARNA: Record<string, string> = {
  IntrusionSet: "#e03131", Malware: "#9c36b5", AttackPattern: "#1c7ed6", Vulnerability: "#f08c00",
  Report: "#495057", Location: "#2f9e44", Identity: "#0c8599", CWE: "#c2255c", Technique: "#1864ab", lain: "#868e96",
};
const NAMA_KELAS: Record<string, string> = {
  IntrusionSet: "Kelompok penyerang", Malware: "Malware", AttackPattern: "Teknik", Vulnerability: "CVE", Report: "Laporan",
  Location: "Lokasi", Identity: "Identitas", CWE: "CWE · SEPSES", "SEPSES ATT&CK": "ATT&CK · SEPSES", lain: "Lainnya",
};
const WARNA_TINGKAT: Record<string, string> = { B0: "#ced4da", B1: "#4dabf7", B2: "#37b24d", B3: "#7048e8" };
const KETERANGAN_LAPISAN: Record<number, string> = {
  1: "Lapisan 1 · STIX dari OpenCTI sebagai RDF (STONES 0.3.1), persis seperti yang dibuat konektor AlienVault.",
  2: "Lapisan 2 · ditambah SEPSES: CVE memakai IRI SEPSES, entitas ATT&CK ditautkan dengan owl:sameAs, ditambah CWE, KEV, dan CPE.",
  3: "Lapisan 3 · ditambah bukti (usulan): warna garis = tingkat B0–B3, tebal garis = κ (jumlah laporan dari 1.691).",
};

function legenda() {
  const tt = (k: string, kotak = false) => `<span class="kel"><span class="tt${kotak ? " kotak" : ""}" style="--w:${WARNA[k]}"></span>${NAMA_KELAS[k]}</span>`;
  const isi = ["IntrusionSet", "Malware", "AttackPattern", "Vulnerability", "Location", "Identity"].map((k) => tt(k));
  if (lapisan >= 2) isi.push(`<span class="pisah"></span>`,
    `<span class="kel"><span class="tt kotak" style="--w:${WARNA.Technique}"></span>ATT&amp;CK · SEPSES</span>`, tt("CWE", true),
    `<span class="kel"><span class="tt" style="--w:#fff;box-shadow:inset 0 0 0 2px ${"#c92a2a"}"></span>KEV</span>`);
  if (lapisan === 3) isi.push(`<span class="pisah"></span>`,
    ...Object.entries(WARNA_TINGKAT).map(([t, w]) => `<span class="kel"><span class="gr" style="--w:${w}"></span>${t}</span>`));
  $("#legenda").innerHTML = isi.join("");
  $("#keterangan-lapisan").textContent = KETERANGAN_LAPISAN[lapisan];
}
const KOSONG = `<div class="kosong"><svg viewBox="0 0 24 24" fill="none" stroke-width="1.5"><circle cx="6" cy="7" r="2.5"/><circle cx="18" cy="9" r="2.5"/><circle cx="11" cy="18" r="2.5"/><path d="M8.4 7.5l7.2 1.2M7.2 9.2l2.7 6.6M16.6 11l-4.1 5"/></svg>
  <div>Klik simpul atau garis<br>untuk melihat rinciannya.</div></div>`;

let pemilihFokus: ReturnType<typeof buatPemilih> | undefined;
async function isiFokus() {
  const entitas = (k: string) =>
    pilih(`SELECT DISTINCT ?x ?n WHERE { ?r exp:inSample true ; stones:objectRefs ?x . ?x a stones:${k} ; stones:name ?n }`, 3);
  const [kel, mal, cve, lap, nRel, nLap, kev] = await Promise.all([
    entitas("IntrusionSet"), entitas("Malware"), entitas("Vulnerability"),
    pilih(`SELECT ?x ?n ?t WHERE { ?x exp:inSample true ; stones:name ?n ; stones:published ?t } ORDER BY DESC(?t)`, 3),
    pilih(`SELECT ?x (COUNT(DISTINCT ?rel) AS ?n) WHERE { ?rel a stones:Relationship .
      { ?rel stones:sourceRef ?x } UNION { ?rel stones:targetRef ?x } } GROUP BY ?x`, 1),
    pilih(`SELECT ?x (COUNT(DISTINCT ?rel) AS ?n) WHERE { ?x exp:inSample true ; stones:objectRefs ?rel . ?rel a stones:Relationship } GROUP BY ?x`, 3),
    pilih(`SELECT DISTINCT ?x WHERE { ?x kev:hasEntry ?e }`, 2),
  ]);
  const hit = new Map<string, number>([...nRel.rows, ...nLap.rows].map(([x, n]) => [x, Number(n)]));
  const diKEV = new Set(kev.rows.map((r) => r[0]));
  const urut = (a: Butir, b: Butir) => (b.n ?? 0) - (a.n ?? 0) || a.nama.localeCompare(b.nama, "id");
  const butir = (h: Hasil): Butir[] => h.rows.map(([x, n]) => ({ iri: x, nama: n, n: hit.get(x) ?? 0, lencana: diKEV.has(x) ? "KEV" : undefined })).sort(urut);
  const kelompok: Kelompok[] = [
    { kunci: "kelompok", judul: "Kelompok penyerang", pendek: "Kelompok", warna: WARNA.IntrusionSet, butir: butir(kel) },
    { kunci: "malware", judul: "Malware", warna: WARNA.Malware, butir: butir(mal) },
    { kunci: "cve", judul: "CVE", warna: WARNA.Vulnerability, butir: butir(cve) },
    { kunci: "laporan", judul: "Laporan sampel", pendek: "Laporan", warna: WARNA.Report,
      butir: lap.rows.map(([x, n, t]) => ({ iri: x, nama: n, sub: new Date(t).toLocaleDateString("id-ID", { day: "numeric", month: "short", year: "numeric" }), n: hit.get(x) ?? 0 })) },
  ];
  const awal = kel.rows.find((r) => r[1] === "RondoDoX")?.[0] ?? kelompok[0].butir[0]?.iri ?? "";
  pemilihFokus = buatPemilih($("#fokus"), kelompok, awal, () => gambar());
}

async function gambar() {
  const f = pemilihFokus?.nilai ?? "";
  if (!f) return;
  const hanyaB1 = $<HTMLInputElement>("#hanyab1").checked && lapisan === 3;
  const jenis = $<HTMLSelectElement>("#jenis").value;
  const batas = Number($<HTMLSelectElement>("#batas").value);
  const laporan = (await pilih(`SELECT ?x WHERE { BIND(1 AS ?x) <${f}> a stones:Report }`, 1)).rows.length > 0;
  const lingkup = laporan
    ? `<${f}> stones:objectRefs ?rel .`
    : `{ ?rel stones:sourceRef <${f}> } UNION { ?rel stones:targetRef <${f}> }`;
  const bukti = lapisan === 3
    ? `OPTIONAL { ?rel ev:evidenceLevel ?lv ; ev:corroboration ?k ; ev:sourceDomainDiversity ?nu }` : "";
  const q = `SELECT ?rel ?s ?t ?jenis ?lv ?k ?nu WHERE { ${lingkup}
    ?rel a stones:Relationship ; stones:sourceRef ?s ; stones:targetRef ?t ; stones:relationshipType ?jenis .
    ${jenis ? `FILTER(?jenis = "${jenis}")` : ""} ${bukti} }`;
  const t0 = performance.now();
  let tepi = (await pilih(q, lapisan)).rows;
  const total = tepi.length;
  const total_b1 = tepi.filter((r) => r[4] && !r[4].endsWith("B0")).length;
  if (hanyaB1) tepi = tepi.filter((r) => r[4] && !r[4].endsWith("B0"));
  const terpotong = tepi.length > batas;
  tepi = tepi.slice(0, batas);

  const simpul = new Set<string>();
  tepi.forEach((r) => { simpul.add(r[1]); simpul.add(r[2]); });
  if (!laporan) simpul.add(f);
  const nilai = [...simpul].map((x) => `<${x}>`).join(" ");
  const info = simpul.size ? (await pilih(`SELECT ?x ?c ?n WHERE { VALUES ?x { ${nilai} }
      OPTIONAL { ?x a ?c0 FILTER(STRSTARTS(STR(?c0), STR(stones:))) } BIND(COALESCE(?c0, "") AS ?c)
      OPTIONAL { ?x stones:name ?n0 } OPTIONAL { ?x dct:identifier ?n1 } BIND(COALESCE(?n0, ?n1, "") AS ?n) }`, lapisan)).rows : [];
  const kelas = new Map<string, string>(), nama = new Map<string, string>();
  info.forEach(([x, c, n]) => { if (c) kelas.set(x, pendek(c)); if (n) nama.set(x, n); });

  const el: cytoscape.ElementDefinition[] = [];
  for (const x of simpul) {
    const c = kelas.get(x) || "lain";
    el.push({ data: { id: x, label: nama.get(x) || pendek(x), warna: WARNA[c] || WARNA.lain, kelas: c, fokus: x === f ? 1 : 0 } });
  }
  tepi.forEach(([rel, s, t, j, lv, k]) => {
    const tk = lv ? pendek(lv) : "";
    el.push({ data: { id: rel, source: s, target: t, label: lapisan === 3 ? `${j} · ${tk} κ=${k}` : j,
      warna: tk ? WARNA_TINGKAT[tk] || "#adb5bd" : "#ced4da", lebar: tk ? 1 + Math.min(Number(k), 6) * 0.8 : 1.2, putus: 0, tingkat: tk, kappa: k, jenis: j } });
  });

  // lapisan 2-3: sambungan SEPSES
  if (lapisan >= 2 && simpul.size) {
    const sep = await pilih(`SELECT ?x ?y ?yl ?jenis WHERE { VALUES ?x { ${nilai} }
        { ?x owl:sameAs ?y . OPTIONAL { ?y dct:title ?yl0 } BIND(COALESCE(?yl0, "") AS ?yl) BIND("sameAs" AS ?jenis) }
        UNION { ?x cve:hasCWE ?y . BIND(STRAFTER(STR(?y), "cwe/") AS ?yl) BIND("hasCWE" AS ?jenis) } }`, lapisan);
    const kev = await pilih(`SELECT ?x ?rw ?tgl (COUNT(DISTINCT ?cpe) AS ?ncpe) WHERE { VALUES ?x { ${nilai} } ?x a cve:CVE .
        OPTIONAL { ?x kev:hasEntry ?e . ?e kev:knownRansomwareCampaignUse ?rw ; kev:dateAdded ?tgl }
        OPTIONAL { ?x cve:hasCPE ?cpe } } GROUP BY ?x ?rw ?tgl`, lapisan);
    for (const [x, y, yl, j] of sep.rows) {
      if (!el.some((e) => e.data.id === y)) el.push({ data: { id: y, label: (j === "sameAs" ? "ATT&CK: " : "") + (yl || pendek(y)),
        warna: j === "sameAs" ? WARNA.Technique : WARNA.CWE, kelas: j === "sameAs" ? "SEPSES ATT&CK" : "CWE", fokus: 0, sepses: 1 } });
      el.push({ data: { id: x + "→" + y, source: x, target: y, label: j, warna: "#adb5bd", lebar: 1, putus: 1 } });
    }
    for (const [x, rw, tgl, n] of kev.rows) {
      const e = el.find((e) => e.data.id === x);
      if (e) { e.data.kev = rw ? 1 : 0; e.data.rw = rw === "Known" ? 1 : 0;  e.data.cpe = n; e.data.kevtgl = tgl; }
    }
  }

  elTerakhir = el;
  tampilkan();

  const ms = Math.round(performance.now() - t0);
  const nama_f = pemilihFokus?.nama ?? "";
  const chip = (n: string | number, t: string) => `<span class="chip"><b>${typeof n === "number" ? angka(n) : n}</b>${t}</span>`;
  $("#ringkas").innerHTML = `<span class="chip judul">${esc(nama_f)}</span>` +
    chip(total, laporan ? "relasi di laporan ini" : "relasi") +
    (lapisan === 3 ? chip(`${angka(total_b1)} (${total ? Math.round((100 * total_b1) / total) : 0}%)`, "B1 ke atas") : "") +
    chip(simpul.size, "simpul") + chip(`${ms} ms`, "") +
    (terpotong ? `<span class="chip peringatan">Ditampilkan ${angka(tepi.length)} relasi; naikkan batas atau saring jenis</span>` : "");
  $("#rinci").innerHTML = KOSONG;
  legenda();
}

// Satu data, dua penampil: Cytoscape (bawaan) atau force-graph (inti react-force-graph-2d).
let giliran = 0;
async function tampilkan() {
  const ini = ++giliran;
  cy?.destroy(); cy = undefined;
  fg?.hancurkan(); fg = undefined;
  $("#kanvas").innerHTML = "";
  document.querySelectorAll<HTMLButtonElement>("#penampil button").forEach((b) => b.classList.toggle("aktif", b.dataset.p === penampil));
  if (penampil === "fg") {
    // dimuat saat dipilih saja, supaya bundel awal tetap kecil
    const { tampilFG } = await import("./fg");
    if (ini === giliran) fg = tampilFG($("#kanvas"), elTerakhir as any, rinci);
  }
  else tampilCy(elTerakhir);
}

function tampilCy(el: cytoscape.ElementDefinition[]) {
  cy = cytoscape({
    container: $("#kanvas"), elements: el, wheelSensitivity: 0.3,
    style: [
      { selector: "node", style: { "background-color": "data(warna)", label: "data(label)", "font-size": 9, color: "#343a40",
        "font-family": "Inter, ui-sans-serif, system-ui, sans-serif", "text-valign": "bottom", "text-margin-y": 4,
        width: 13, height: 13, "border-width": 2, "border-color": "#fff", "text-wrap": "ellipsis", "text-max-width": "120px",
        "text-background-color": "#fff", "text-background-opacity": 0.75, "text-background-padding": "1px", "min-zoomed-font-size": 6 } },
      { selector: "node[fokus = 1]", style: { width: 28, height: 28, "font-size": 12, "font-weight": 600, color: "#111827", "border-width": 4,
        "border-color": "#fff", "underlay-color": "data(warna)", "underlay-opacity": 0.18, "underlay-padding": 6, "underlay-shape": "ellipse" } },
      { selector: "node[sepses = 1]", style: { shape: "round-rectangle", width: 12, height: 12 } },
      { selector: "node[kev = 1]", style: { "border-width": 3, "border-color": "#c92a2a" } },
      { selector: "node[rw = 1]", style: { "border-width": 5, "border-style": "double" } },
      { selector: "edge", style: { width: "data(lebar)", "line-color": "data(warna)", "target-arrow-color": "data(warna)",
        "target-arrow-shape": "triangle", "arrow-scale": 0.55, "curve-style": "bezier", label: "", "font-size": 8, color: "#495057",
        "text-background-color": "#fff", "text-background-opacity": 0.9, "text-background-padding": "2px", opacity: 0.75 } },
      { selector: "edge[putus = 1]", style: { "line-style": "dashed", "line-dash-pattern": [4, 3] } },
      { selector: "node[tampil = 0]", style: { label: "" } },
      { selector: "node.sorot", style: { label: "data(label)", "z-index": 9 } },
      { selector: ".redam", style: { opacity: 0.12 } },
      { selector: "edge:selected, edge.sorot", style: { label: "data(label)", opacity: 1, "z-index": 9 } },
      { selector: "node:selected", style: { "border-color": "#111827", "border-width": 3 } },
    ],
    layout: { name: "cose", animate: false, nodeRepulsion: () => 12000, idealEdgeLength: () => 80, padding: 60 } as any,
  });
  // label: simpul fokus, simpul bersambungan banyak, dan semua bila grafnya kecil; sisanya saat disorot
  const sedikit = cy.nodes().length <= 45;
  cy.nodes().forEach((n) => { n.data("tampil", sedikit || n.data("fokus") === 1 || n.degree(false) >= 3 ? 1 : 0); });
  cy.on("tap", "node", (e) => rinci(e.target.id(), e.target.data()));
  cy.on("tap", "edge", (e) => rinci(e.target.id(), e.target.data()));
  cy.on("mouseover", "node", (e) => {
    const n = e.target.closedNeighborhood();
    cy!.elements().not(n).addClass("redam");
    n.addClass("sorot");
  });
  cy.on("mouseout", "node", () => cy!.elements().removeClass("redam sorot"));
}

async function rinci(iri: string, d: any) {
  const tepi = d.source !== undefined;
  const jenis = tepi ? (iri.includes("→") ? "Tautan SEPSES" : "Relasi") : NAMA_KELAS[d.kelas] || d.kelas;
  const isi: string[] = [`<span class="jenis"><i style="--w:${d.warna}"></i>${esc(jenis)}</span><h3>${esc(tepi && !iri.includes("→") ? d.jenis : d.label || pendek(iri))}</h3>`];
  if (iri.includes("→")) { $("#rinci").innerHTML = isi.join("") + `<p class="redup">Tautan <code>${esc(d.label)}</code> dari entitas OpenCTI ke SEPSES.</p>`; return; }
  isi.push(`<p class="iri">${esc(iri)}</p>`);
  const fakta: string[] = [];
  if (d.tingkat) fakta.push(`<span class="lencana" style="background:${WARNA_TINGKAT[d.tingkat]}22;color:#343a40">${d.tingkat}</span>`, `<span class="lencana">κ = ${esc(String(d.kappa))}</span>`);
  if (d.cpe !== undefined) fakta.push(`<span class="lencana">${angka(Number(d.cpe))} CPE</span>`,
    d.kev ? `<span class="lencana kev">KEV sejak ${esc(String(d.kevtgl).slice(0, 10))}${d.rw ? " · ransomware" : ""}</span>` : `<span class="lencana">tidak di KEV</span>`);
  if (fakta.length) isi.push(`<div class="fakta">${fakta.join("")}</div>`);
  isi.push(`<h4>Properti</h4>`);
  const sifat = await pilih(`SELECT ?p ?o WHERE { <${iri}> ?p ?o } LIMIT 60`, lapisan);
  isi.push(tabel({ ...sifat, vars: ["properti", "nilai"], rows: sifat.rows.map(([p, o]) => [pendek(p), o]) }, 60));
  // A9: laporan asal dan URL-nya
  const url = await pilih(`SELECT ?sumber ?url WHERE { <${iri}> stones:externalReferences ?e . ?e stones:url ?url . OPTIONAL { ?e stones:sourceName ?sumber } }`, 1);
  if (url.rows.length) isi.push(`<h4>Rujukan eksternal</h4><ul>${url.rows.map(([s, u]) => `<li>${esc(s)}: <a href="${esc(u)}" target="_blank" rel="noopener">${esc(u)}</a></li>`).join("")}</ul>`);
  if (lapisan === 3) {
    const kem = await pilih(`SELECT ?judul ?terbit ?sigma ?domain WHERE { ?o ev:occurrenceOf <${iri}> ; ev:reportedIn ?l ; ev:structuralOrigin ?s0 .
      ?l stones:name ?judul ; stones:published ?terbit . OPTIONAL { ?l ev:sourceDomain ?domain } BIND(STRAFTER(STR(?s0), "#") AS ?sigma) } ORDER BY ?terbit`, 3);
    if (kem.rows.length) isi.push(`<h4>Kemunculan di laporan sampel (σ)</h4>` + tabel(kem));
    const st = await pilih(`SELECT ?aturan ?status WHERE { ?p ev:statusOf <${iri}> ; ev:rule ?a ; ev:status ?s . BIND(STRAFTER(STR(?a), "#") AS ?aturan) BIND(STRAFTER(STR(?s), "#") AS ?status) }`, 3);
    if (st.rows.length) isi.push(`<h4>Kesimpulan aturan</h4>` + tabel(st));
  }
  $("#rinci").innerHTML = isi.join("");
}

document.querySelectorAll<HTMLButtonElement>("#lapisan button").forEach((b) =>
  b.addEventListener("click", () => {
    lapisan = Number(b.dataset.l);
    document.querySelectorAll("#lapisan button").forEach((x) => x.classList.toggle("aktif", x === b));
    $("#opsib1").hidden = lapisan !== 3;
    gambar();
  }));
["#jenis", "#batas", "#hanyab1"].forEach((s) => $(s).addEventListener("change", gambar));
document.querySelectorAll<HTMLButtonElement>("#penampil button").forEach((b) =>
  b.addEventListener("click", () => {
    if (b.dataset.p === penampil) return;
    penampil = b.dataset.p as "cy" | "fg";
    localStorage.setItem("penampil", penampil);
    tampilkan();
    $("#rinci").innerHTML = KOSONG;
  }));

// ---------------------------------------------------------------- kueri
function siapkanKueri() {
  $("#daftar-cq").innerHTML = DAFTAR_CQ.map((c, i) => `<div class="kartu">
    <div class="kepala"><span class="kode">${c.kode}</span><span class="tanya">${esc(c.tanya)}</span>
      <span class="aksi"><span class="label">${esc(c.perlu)}</span><button data-i="${i}" class="jalan utama">Jalankan</button></span></div>
    ${c.berkas === "cq12b-produk" ? `<label class="produk">Produk (potongan label CPE) <input id="produk" value="tp-link-archer_ax21"></label>` : ""}
    <div class="badan" id="hasil-${i}"></div></div>`).join("");
  document.querySelectorAll<HTMLButtonElement>(".jalan").forEach((b) => b.addEventListener("click", () => jalankanCQ(Number(b.dataset.i))));
}

async function jalankanCQ(i: number) {
  const c = DAFTAR_CQ[i];
  const kotak = $(`#hasil-${i}`);
  kotak.innerHTML = `<p class="redup">Menjalankan…</p>`;
  const bagian: string[] = [];
  const pasang = async (judul: string, berkas: string, lp: number, catatan: string) => {
    let q = await kueriTeks(berkas);
    if (berkas === "cq12b-produk") q = q.replace(/VALUES \?produk \{ "[^"]*" \}/, `VALUES ?produk { "${$<HTMLInputElement>("#produk").value.toLowerCase().replace(/["\\]/g, "")}" }`);
    try {
      const h = await panggil<Hasil>("pilih", { q, lapisan: lp });
      const id = `u${i}-${berkas}`;
      bagian.push(`<div class="kolom"><h4>${judul} <span class="redup">· ${angka(h.rows.length)} baris · ${h.ms} ms</span></h4>
        <p class="redup">${catatan}</p>${tabel(h, 50)}
        <div class="tombol"><button id="${id}-csv">Unduh CSV</button><button id="${id}-rq">Unduh kueri .rq</button></div>
        <details><summary>Lihat SPARQL</summary><pre>${esc(q)}</pre></details></div>`);
      setTimeout(() => {
        $(`#${CSS.escape(id)}-csv`)?.addEventListener("click", () => unduh(`${berkas}.csv`, csv(h), "text/csv"));
        $(`#${CSS.escape(id)}-rq`)?.addEventListener("click", () => unduh(`${berkas}.rq`, q));
      });
    } catch (e: any) {
      bagian.push(`<div class="kolom"><h4>${judul}</h4><p class="galat">${esc(e.message)}</p></div>`);
    }
  };
  if (c.setia) await pasang("Lapisan 2: OpenCTI + SEPSES (tanpa bukti)", `${c.berkas}-setia`, 2,
    "κ dihitung saat kueri dari laporan yang dimuat (19 laporan sampel).");
  await pasang("Lapisan 3: usulan (bukti tersimpan)", c.setia ? `${c.berkas}-usulan` : c.berkas, 3,
    "κ, ν, dan tingkat bukti tersimpan, dihitung dari seluruh 1.691 laporan.");
  kotak.innerHTML = `<div class="dua">${bagian.join("")}</div>`;
}

// ---------------------------------------------------------------- aturan
async function siapkanAturan() {
  const n = async (pola: string) => (await pilih(`SELECT (COUNT(DISTINCT ?s) AS ?n) WHERE { ${pola} }`, 3)).rows[0][0];
  const hit = {
    "A1 multilaporan": await n("?s ev:status ev:MultiReport"), "A2 multidomain": await n("?s ev:status ev:MultiDomain"),
    "A3 kandidat CPE": await n("?s a ev:Candidate ; ev:reaches ?x . ?x a <http://w3id.org/sepses/vocab/ref/cpe#CPE>"),
    "A3 kandidat CAPEC": await n("?s a ev:Candidate ; ev:reaches ?x . ?x a <http://w3id.org/sepses/vocab/ref/capec#CAPEC>"),
    "A4 perlu ditinjau": String(Number(await n("?s ev:reviewRequired ev:MultiReport")) + Number(await n("?s ev:reviewRequired ev:MultiDomain"))),
  };
  $("#hitung-aturan").innerHTML = Object.entries(hit).map(([k, v]) =>
    `<div><div class="nilai">${angka(Number(v))}</div><div class="nama">${esc(k)}</div></div>`).join("");
  $("#daftar-aturan").innerHTML = ATURAN.map((a, i) => `<div class="kartu"><div class="kepala"><span class="kode">${a.kode}</span>
    <span class="tanya">${esc(a.arti)}</span><span class="aksi"><button class="ulang" data-i="${i}">Jalankan ulang</button></span></div>
    <div class="kaki"><span id="ulang-${i}" class="hasil-ulang"></span>
    <details><summary>Lihat SPARQL CONSTRUCT</summary><pre id="rq-${i}"></pre></details></div></div>`).join("");
  ATURAN.forEach(async (a, i) => ($(`#rq-${i}`).textContent = await kueriTeks(a.berkas)));
  document.querySelectorAll<HTMLButtonElement>(".ulang").forEach((b) => b.addEventListener("click", async () => {
    const i = Number(b.dataset.i);
    const out = $(`#ulang-${i}`);
    b.disabled = true;
    out.className = "hasil-ulang";
    out.textContent = "Menjalankan… (A3 bisa sampai puluhan detik)";
    const r = await panggil("aturan", { q: await kueriTeks(ATURAN[i].berkas) });
    out.className = "hasil-ulang" + (r.triple === r.sama_dengan_tersimpan ? " ok" : "");
    out.textContent = `${r.triple === r.sama_dengan_tersimpan ? "✓ " : ""}${angka(r.triple)} triple dalam ${(r.ms / 1000).toFixed(1)} s; ${angka(r.sama_dengan_tersimpan)} sama dengan hasil tersimpan.`;
    b.disabled = false;
  }));
}

// ---------------------------------------------------------------- unduh
const UNDUH: [string, string, string, () => Promise<[string, string]>][] = [
  ["A1, A3", "T-box gabungan (STONES 0.3.1 + ev: 0.2 + octi:)", "tbox.nt", async () => ["tbox.nt", await panggil("dump", { graf: ["tbox"] })]],
  ["A1, A3", "Kosakata bukti ev: 0.2 (Turtle)", "ev-0.2.ttl", async () => ["ev-0.2.ttl", await (await fetch(`${DASAR}data/ontologi/ev-0.2.ttl`)).text()]],
  ["A1", "Ekstensi OpenCTI octi: (Turtle)", "octi.ttl", async () => ["octi.ttl", await (await fetch(`${DASAR}data/ontologi/octi.ttl`)).text()]],
  ["A11", "Bentuk SHACL V1–V8 (Turtle)", "bentuk-beta.ttl", async () => ["bentuk-beta.ttl", await (await fetch(`${DASAR}data/ontologi/bentuk-beta.ttl`)).text()]],
  ["A4, A5", "A-box OpenCTI 19 laporan sampel (lapisan 1)", "opencti.nt", async () => ["opencti.nt", await panggil("dump", { graf: ["opencti"] })]],
  ["A10, A12", "Irisan SEPSES 6 Des 2026 dan tautan owl:sameAs (lapisan 2)", "sepses.nt", async () => ["sepses.nt", await panggil("dump", { graf: ["sepses"] })]],
  ["A10", "Bukti ev: dan kesimpulan aturan A1–A4 (lapisan 3)", "bukti-turunan.nt", async () => ["bukti-turunan.nt", await panggil("dump", { graf: ["bukti", "turunan"] })]],
  ["A9", "Laporan sampel dan URL asalnya", "laporan-url.csv", async () => ["laporan-url.csv", csv(await pilih(
    `SELECT ?laporan ?judul ?terbit ?sumber ?url WHERE { ?laporan exp:inSample true ; stones:name ?judul ; stones:published ?terbit ;
     stones:externalReferences ?e . ?e stones:url ?url . OPTIONAL { ?e stones:sourceName ?sumber } } ORDER BY ?terbit`, 3))]],
  ["A12, Q1", "Tabel penautan per jenis entitas", "penautan.csv", async () => ["penautan.csv", csv(await pilih(
    `SELECT ?jenis ?objek ?nama ?padanan_sepses WHERE { ?r exp:inSample true ; stones:objectRefs ?objek . ?objek a ?k ; stones:name ?nama .
     FILTER(?k IN (stones:IntrusionSet, stones:Malware, stones:AttackPattern, stones:Vulnerability, stones:Location, stones:Identity))
     BIND(STRAFTER(STR(?k), "#") AS ?jenis)
     OPTIONAL { ?objek owl:sameAs ?s0 } BIND(IF(?k = stones:Vulnerability && STRSTARTS(STR(?objek), "http://w3id.org/sepses/"), ?objek, ?s0) AS ?padanan_sepses) }
     ORDER BY ?jenis ?nama`, 3))]],
  ["A10", "Relasi berbukti pada laporan sampel (σ, κ, ν, tingkat)", "relasi-berbukti.csv", async () => ["relasi-berbukti.csv", csv(await pilih(
    `SELECT DISTINCT ?relasi ?sumber ?jenis ?sasaran ?tingkat ?kappa ?nu WHERE { ?o ev:occurrenceOf ?relasi ; ev:reportedIn ?l . ?l exp:inSample true .
     ?relasi stones:sourceRef ?s ; stones:targetRef ?t ; stones:relationshipType ?jenis ; ev:evidenceLevel ?lv ; ev:corroboration ?kappa ; ev:sourceDomainDiversity ?nu .
     OPTIONAL { ?s stones:name ?sn } OPTIONAL { ?t stones:name ?tn } BIND(COALESCE(?sn, STR(?s)) AS ?sumber) BIND(COALESCE(?tn, STR(?t)) AS ?sasaran)
     BIND(STRAFTER(STR(?lv), "#") AS ?tingkat) } ORDER BY ?tingkat ?sumber`, 3))]],
  ["—", "Manifest data (asal dan SHA-256)", "manifest.json", async () => ["manifest.json", await (await fetch(`${DASAR}data/manifest.json`)).text()]],
];
function siapkanUnduh() {
  $("#daftar-unduh").innerHTML = UNDUH.map(([a, d, b], i) => `<div class="baris-unduh">
    <div class="arahan">${a.split(/,\s*/).map((x) => `<span>${esc(x)}</span>`).join("")}</div>
    <div><div class="data">${esc(d)}</div><div class="berkas">${b}</div></div>
    <button class="ambil" data-i="${i}">Unduh</button></div>`).join("");
  document.querySelectorAll<HTMLButtonElement>(".ambil").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true; b.textContent = "…";
    const [nama, isi] = await UNDUH[Number(b.dataset.i)][3]();
    unduh(nama, isi);
    b.disabled = false; b.textContent = "Unduh";
  }));
}

// ---------------------------------------------------------------- tentang
function siapkanTentang(ukuran: Record<string, number>) {
  $("#peta").innerHTML = `<div class="gulir"><table><thead><tr><th>Arahan</th><th>Permintaan</th><th>Di web ini</th></tr></thead><tbody>${PETA.map(
    (r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  $("#ukuran").innerHTML = Object.entries(ukuran).map(([g, n]) => `<div><div class="nilai">${angka(n)}</div><div class="nama">${g}</div></div>`).join("");
}

// ---------------------------------------------------------------- mulai
(async () => {
  try {
    const t0 = performance.now();
    const { ukuran } = await panggil("muat", { dasar: DASAR });
    const total = Object.values(ukuran as Record<string, number>).reduce((a, b) => a + b, 0);
    $("#status").className = "status";
    $("#status span").textContent = `${angka(total)} triple · ${((performance.now() - t0) / 1000).toFixed(1)} s`;
    $("#status").title = "Seluruh graf dimuat dan dikueri di peramban (Oxigraph WASM)";
    siapkanTentang(ukuran);
    siapkanKueri();
    siapkanUnduh();
    await isiFokus();
    await gambar();
    await siapkanAturan();
    await siapkanKosakata($("#isi-kosakata"), pilih);
  } catch (e: any) {
    $("#status").className = "status galat";
    $("#status span").textContent = "Gagal memuat: " + e.message;
    console.error(e);
  }
})();
