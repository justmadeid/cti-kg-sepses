import cytoscape from "cytoscape";
import "./style.css";
import { DAFTAR_CQ, ATURAN, PETA } from "./isi";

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
    if (b.dataset.tab === "graf") cy?.resize();
  }));

// ---------------------------------------------------------------- graf
let cy: cytoscape.Core | undefined;
let lapisan = 1;
const WARNA: Record<string, string> = {
  IntrusionSet: "#c0392b", Malware: "#8e44ad", AttackPattern: "#2471a3", Vulnerability: "#d68910",
  Report: "#566573", Location: "#1e8449", Identity: "#117a65", CWE: "#a04000", Technique: "#1a5276", lain: "#7f8c8d",
};
const WARNA_TINGKAT: Record<string, string> = { B0: "#b3b6b7", B1: "#2e86c1", B2: "#1e8449", B3: "#7d3c98" };

async function isiFokus() {
  const [kel, cve, lap] = await Promise.all([
    pilih(`SELECT DISTINCT ?x ?n WHERE { ?r exp:inSample true ; stones:objectRefs ?x . ?x a stones:IntrusionSet ; stones:name ?n } ORDER BY ?n`, 3),
    pilih(`SELECT DISTINCT ?x ?n WHERE { ?r exp:inSample true ; stones:objectRefs ?x . ?x a stones:Vulnerability ; stones:name ?n } ORDER BY ?n`, 3),
    pilih(`SELECT ?x ?n ?t WHERE { ?x exp:inSample true ; stones:name ?n ; stones:published ?t } ORDER BY ?t`, 3),
  ]);
  const opsi = (h: Hasil, f: (r: string[]) => string) => h.rows.map((r) => `<option value="${esc(r[0])}">${esc(f(r))}</option>`).join("");
  $("#fokus").innerHTML =
    `<optgroup label="Kelompok penyerang (${kel.rows.length})">${opsi(kel, (r) => r[1])}</optgroup>` +
    `<optgroup label="CVE (${cve.rows.length})">${opsi(cve, (r) => r[1])}</optgroup>` +
    `<optgroup label="Laporan sampel (${lap.rows.length})">${opsi(lap, (r) => r[2].slice(0, 10) + " · " + r[1])}</optgroup>`;
  const rondo = kel.rows.find((r) => r[1] === "RondoDoX");
  if (rondo) $<HTMLSelectElement>("#fokus").value = rondo[0];
}

async function gambar() {
  const f = $<HTMLSelectElement>("#fokus").value;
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
      warna: tk ? WARNA_TINGKAT[tk] || "#999" : "#aab", lebar: tk ? 1 + Math.min(Number(k), 6) : 1.5, putus: 0 } });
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
      el.push({ data: { id: x + "→" + y, source: x, target: y, label: j, warna: "#5d6d7e", lebar: 1, putus: 1 } });
    }
    for (const [x, rw, tgl, n] of kev.rows) {
      const e = el.find((e) => e.data.id === x);
      if (e) { e.data.kev = rw ? 1 : 0; e.data.rw = rw === "Known" ? 1 : 0; e.data.label += rw ? ` [KEV${rw === "Known" ? ", ransomware" : ""}]` : ""; e.data.cpe = n; e.data.kevtgl = tgl; }
    }
  }

  cy?.destroy();
  cy = cytoscape({
    container: $("#kanvas"), elements: el, wheelSensitivity: 0.3,
    style: [
      { selector: "node", style: { "background-color": "data(warna)", label: "data(label)", "font-size": 9, color: "#222",
        "text-valign": "bottom", "text-margin-y": 3, width: 14, height: 14, "text-wrap": "ellipsis", "text-max-width": "140px" } },
      { selector: "node[fokus = 1]", style: { width: 26, height: 26, "font-size": 12, "font-weight": "bold" } },
      { selector: "node[sepses = 1]", style: { shape: "round-rectangle" } },
      { selector: "node[kev = 1]", style: { "border-width": 3, "border-color": "#922b21" } },
      { selector: "node[rw = 1]", style: { "border-width": 5, "border-style": "double" } },
      { selector: "edge", style: { width: "data(lebar)", "line-color": "data(warna)", "target-arrow-color": "data(warna)",
        "target-arrow-shape": "triangle", "arrow-scale": 0.6, "curve-style": "bezier", label: "", "font-size": 7, opacity: 0.8 } },
      { selector: "edge[putus = 1]", style: { "line-style": "dashed" } },
      { selector: "edge:selected, edge.sorot", style: { label: "data(label)", opacity: 1, "z-index": 9 } },
      { selector: "node:selected", style: { "border-width": 3, "border-color": "#000" } },
    ],
    layout: { name: "cose", animate: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 70 } as any,
  });
  cy.on("tap", "node", (e) => rinci(e.target.id(), e.target.data()));
  cy.on("tap", "edge", (e) => rinci(e.target.id(), e.target.data()));
  cy.on("mouseover", "node", (e) => e.target.connectedEdges().addClass("sorot"));
  cy.on("mouseout", "node", (e) => e.target.connectedEdges().removeClass("sorot"));

  const ms = Math.round(performance.now() - t0);
  const nama_f = $<HTMLSelectElement>("#fokus").selectedOptions[0]?.text || "";
  $("#ringkas").innerHTML = `<b>${esc(nama_f)}</b>: ${angka(total)} relasi${laporan ? " dimuat laporan ini" : ""}` +
    (lapisan === 3 ? `, ${angka(total_b1)} di antaranya B1 ke atas (${total ? Math.round((100 * total_b1) / total) : 0}%)` : "") +
    `. Ditampilkan ${angka(tepi.length)} relasi, ${angka(simpul.size)} simpul${terpotong ? " (dipotong; naikkan batas atau saring jenis)" : ""}. ${ms} ms.`;
  $("#rinci").innerHTML = `<p class="redup">Klik simpul atau garis untuk melihat rinciannya.</p>`;
}

async function rinci(iri: string, d: any) {
  const isi: string[] = [`<h3>${esc(d.label || pendek(iri))}</h3>`];
  if (iri.includes("→")) { $("#rinci").innerHTML = isi.join("") + `<p>Tautan ${esc(d.label)} ke SEPSES.</p>`; return; }
  isi.push(`<p class="iri">${esc(iri)}</p>`);
  if (d.cpe !== undefined) isi.push(`<p>SEPSES: ${d.cpe} CPE${d.kev ? `; KEV sejak ${esc(d.kevtgl)}` : "; tidak di KEV"}</p>`);
  const sifat = await pilih(`SELECT ?p ?o WHERE { <${iri}> ?p ?o } LIMIT 60`, lapisan);
  isi.push(tabel({ ...sifat, rows: sifat.rows.map(([p, o]) => [pendek(p), o]) }, 60));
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
    $("#opsib1").style.visibility = lapisan === 3 ? "visible" : "hidden";
    gambar();
  }));
["#fokus", "#jenis", "#batas", "#hanyab1"].forEach((s) => $(s).addEventListener("change", gambar));

// ---------------------------------------------------------------- kueri
function siapkanKueri() {
  $("#daftar-cq").innerHTML = DAFTAR_CQ.map((c, i) => `<div class="kartu">
    <div class="kepala"><b>${c.kode}</b> ${esc(c.tanya)} <span class="label">${esc(c.perlu)}</span></div>
    ${c.berkas === "cq12b-produk" ? `<label>Produk (potongan label CPE): <input id="produk" value="tp-link-archer_ax21"></label>` : ""}
    <button data-i="${i}" class="jalan">Jalankan</button>
    <div class="hasil" id="hasil-${i}"></div></div>`).join("");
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
      bagian.push(`<div class="kolom"><h4>${judul} <span class="redup">· ${h.rows.length} baris · ${h.ms} ms</span></h4>
        <p class="redup">${catatan}</p>${tabel(h, 50)}
        <button id="${id}-csv">Unduh CSV</button> <button id="${id}-rq">Unduh kueri</button>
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
  $("#hitung-aturan").innerHTML = tabel({ vars: ["kesimpulan", "jumlah"], rows: Object.entries(hit), ms: 0 });
  $("#daftar-aturan").innerHTML = ATURAN.map((a, i) => `<div class="kartu"><div class="kepala"><b>${a.kode}</b> ${esc(a.arti)}</div>
    <button class="ulang" data-i="${i}">Jalankan ulang di peramban</button> <span id="ulang-${i}" class="redup"></span>
    <details><summary>Lihat SPARQL CONSTRUCT</summary><pre id="rq-${i}"></pre></details></div>`).join("");
  ATURAN.forEach(async (a, i) => ($(`#rq-${i}`).textContent = await kueriTeks(a.berkas)));
  document.querySelectorAll<HTMLButtonElement>(".ulang").forEach((b) => b.addEventListener("click", async () => {
    const i = Number(b.dataset.i);
    $(`#ulang-${i}`).textContent = "Menjalankan… (A3 bisa sampai puluhan detik)";
    const r = await panggil("aturan", { q: await kueriTeks(ATURAN[i].berkas) });
    $(`#ulang-${i}`).textContent = `${angka(r.triple)} triple dalam ${(r.ms / 1000).toFixed(1)} s; ${angka(r.sama_dengan_tersimpan)} sama dengan hasil tersimpan.`;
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
  $("#daftar-unduh").innerHTML = `<table><thead><tr><th>Arahan</th><th>Data</th><th>Berkas</th><th></th></tr></thead><tbody>${UNDUH.map(
    ([a, d, b], i) => `<tr><td>${a}</td><td>${esc(d)}</td><td><code>${b}</code></td><td><button class="ambil" data-i="${i}">Unduh</button></td></tr>`).join("")}</tbody></table>`;
  document.querySelectorAll<HTMLButtonElement>(".ambil").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true; b.textContent = "…";
    const [nama, isi] = await UNDUH[Number(b.dataset.i)][3]();
    unduh(nama, isi);
    b.disabled = false; b.textContent = "Unduh";
  }));
}

// ---------------------------------------------------------------- tentang
function siapkanTentang(ukuran: Record<string, number>) {
  $("#peta").innerHTML = `<table><thead><tr><th>Arahan</th><th>Permintaan</th><th>Di web ini</th></tr></thead><tbody>${PETA.map(
    (r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
  $("#ukuran").innerHTML = Object.entries(ukuran).map(([g, n]) => `<li><code>${g}</code>: ${angka(n)} triple</li>`).join("");
}

// ---------------------------------------------------------------- mulai
(async () => {
  try {
    const t0 = performance.now();
    const { ukuran } = await panggil("muat", { dasar: DASAR });
    const total = Object.values(ukuran as Record<string, number>).reduce((a, b) => a + b, 0);
    $("#status").textContent = `${angka(total)} triple dimuat di peramban dalam ${((performance.now() - t0) / 1000).toFixed(1)} s`;
    siapkanTentang(ukuran);
    siapkanKueri();
    siapkanUnduh();
    await isiFokus();
    await gambar();
    await siapkanAturan();
  } catch (e: any) {
    $("#status").textContent = "Gagal memuat: " + e.message;
    console.error(e);
  }
})();
