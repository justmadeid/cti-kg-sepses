// Tab Kosakata: menjelaskan kosakata ev: 0.2 (kelas, relasi, σ, tingkat bukti, aturan).
// Semua nama, label, dan penjelasan dibaca dari T-box yang dimuat (ev-0.2.ttl), bukan ditulis ulang di sini,
// supaya halaman ini selalu sama dengan ontologinya. Angka dan contoh dihitung dari 19 laporan sampel.

type Hasil = { vars: string[]; rows: string[][]; ms: number };
type Pilih = (q: string, lapisan: number) => Promise<Hasil>;

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const angka = (n: number) => n.toLocaleString("id-ID");
const PREFIKS: [string, string][] = [
  ["http://example.org/tesis/ev#", "ev:"], ["https://cyberterrain.org/ns/stones#", "stones:"], ["http://www.w3.org/ns/prov#", "prov:"],
  ["http://w3id.org/sepses/vocab/ref/cve#", "cve:"], ["http://w3id.org/sepses/vocab/ref/cwe#", "cwe:"],
  ["http://w3id.org/sepses/vocab/ref/capec#", "capec:"], ["http://w3id.org/sepses/vocab/ref/cpe#", "cpe:"],
  ["http://w3id.org/sepses/vocab/ref/kev#", "kev:"], ["http://www.w3.org/2001/XMLSchema#", "xsd:"],
];
export const pfx = (iri: string) => { for (const [n, p] of PREFIKS) if (iri.startsWith(n)) return p + iri.slice(n.length); return iri; };
const kode = (iri: string) => (iri ? `<code>${esc(pfx(iri))}</code>` : `<span class="redup">—</span>`);

const WARNA_TINGKAT: Record<string, string> = { B0: "#ced4da", B1: "#4dabf7", B2: "#37b24d", B3: "#7048e8" };

// ilustrasi blok (Definisi 3.1): S di kiri, T di kanan, garis = pasangan di E
function gambarBlok(jenis: string) {
  const kiri = jenis === "CompleteAmbiguous" ? [50] : [32, 68];
  const kanan = [22, 50, 78];
  let tepi: [number, number][] = [];
  if (jenis === "CompleteNontrivial" || jenis === "CompleteAmbiguous") kiri.forEach((a) => kanan.forEach((b) => tepi.push([a, b])));
  if (jenis === "Partial") tepi = [[32, 22], [32, 50], [68, 78]];
  const titik = (x: number, y: number, w: string) => `<circle cx="${x}" cy="${y}" r="6" fill="${w}" stroke="#fff" stroke-width="2"/>`;
  if (jenis === "Unanchored") {
    return `<svg viewBox="0 0 160 100" class="blok"><rect x="34" y="8" width="92" height="84" rx="8" class="lap"/>
      <text x="80" y="22" class="lt">laporan r</text>
      <line x1="10" y1="62" x2="150" y2="62" class="e putus"/>
      <circle cx="10" cy="62" r="6" class="luar"/><circle cx="150" cy="62" r="6" class="luar"/>
      <text x="80" y="56" class="lt kecil">relasi dirujuk r</text><text x="80" y="84" class="lt kecil">ujungnya tidak di r</text></svg>`;
  }
  return `<svg viewBox="0 0 160 100" class="blok"><rect x="4" y="4" width="152" height="92" rx="8" class="lap"/>
    ${tepi.map(([a, b]) => `<line x1="45" y1="${a}" x2="115" y2="${b}" class="e"/>`).join("")}
    ${kiri.map((y) => titik(45, y, "#e03131")).join("")}${kanan.map((y) => titik(115, y, "#f08c00")).join("")}
    <text x="45" y="95" class="lt kecil">S</text><text x="115" y="95" class="lt kecil">T</text></svg>`;
}

const SKEMA = `<svg viewBox="0 0 860 300" class="skema" role="img" aria-label="Model inti kosakata ev:">
  <defs><marker id="pa" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="#868e96"/></marker></defs>
  <g class="kt baru"><rect x="300" y="110" width="230" height="70" rx="10"/><text x="415" y="138" class="nm">ev:RelationshipOccurrence</text><text x="415" y="158" class="ds">kemunculan relasi di satu laporan</text></g>
  <g class="kt"><rect x="20" y="110" width="200" height="70" rx="10"/><text x="120" y="138" class="nm">stones:Report</text><text x="120" y="158" class="ds">+ ev:sourceDomain</text></g>
  <g class="kt baru"><rect x="610" y="110" width="230" height="70" rx="10"/><text x="725" y="134" class="nm">ev:EvidencedRelationship</text><text x="725" y="152" class="ds">⊑ stones:Relationship</text><text x="725" y="168" class="ds">κ, ν, tingkat bukti</text></g>
  <g class="kt nilai"><rect x="300" y="230" width="230" height="56" rx="10"/><text x="415" y="254" class="nm">σ · ev:StructuralOrigin</text><text x="415" y="272" class="ds">4 nilai</text></g>
  <g class="kt nilai"><rect x="610" y="230" width="230" height="56" rx="10"/><text x="725" y="254" class="nm">β · ev:EvidenceLevel</text><text x="725" y="272" class="ds">B0 · B1 · B2 · B3</text></g>
  <g class="kt baru"><rect x="610" y="14" width="230" height="56" rx="10"/><text x="725" y="38" class="nm">ev:PairStatus</text><text x="725" y="56" class="ds">kesimpulan aturan A1, A2</text></g>
  <g class="kt baru"><rect x="300" y="14" width="230" height="56" rx="10"/><text x="415" y="38" class="nm">ev:Candidate</text><text x="415" y="56" class="ds">jalur penyerang → CVE → sasaran (A3)</text></g>
  <g class="pn">
    <line x1="300" y1="145" x2="222" y2="145" marker-end="url(#pa)"/><text x="261" y="137">ev:reportedIn</text>
    <line x1="530" y1="145" x2="608" y2="145" marker-end="url(#pa)"/><text x="569" y="137">ev:occurrenceOf</text>
    <line x1="415" y1="180" x2="415" y2="228" marker-end="url(#pa)"/><text x="421" y="208" class="kiri">ev:structuralOrigin</text>
    <line x1="725" y1="180" x2="725" y2="228" marker-end="url(#pa)"/><text x="731" y="208" class="kiri">ev:evidenceLevel</text>
    <line x1="725" y1="70" x2="725" y2="108" marker-end="url(#pa)"/><text x="731" y="93" class="kiri">ev:statusOf</text>
    <polyline points="120,108 120,90 650,90 650,108" class="putus" fill="none" marker-end="url(#pa)"/>
    <text x="250" y="84" class="kiri">stones:objectRefs (bawaan STONES): laporan → relasi</text>
  </g>
</svg>`;

export async function siapkanKosakata(wadah: HTMLElement, pilih: Pilih) {
  const label = (v: string) => `OPTIONAL { ${v} rdfs:label ?li FILTER(LANG(?li) = "id") } OPTIONAL { ${v} rdfs:label ?l0 FILTER(LANG(?l0) = "") }
    OPTIONAL { ${v} rdfs:label ?le FILTER(LANG(?le) = "en") } BIND(COALESCE(?li, ?l0, "") AS ?label) BIND(COALESCE(?le, "") AS ?inggris)`;
  const [kelas, prop, nilai, sigma, tingkat, contohRel, sepses] = await Promise.all([
    pilih(`SELECT ?c ?label ?inggris ?induk ?ket ?def ?stix ?usang WHERE { ?c a owl:Class . FILTER(STRSTARTS(STR(?c), STR(ev:)))
      ${label("?c")} OPTIONAL { ?c rdfs:subClassOf ?induk } OPTIONAL { ?c rdfs:comment ?ket } OPTIONAL { ?c ev:definedIn ?def }
      OPTIONAL { ?c ev:stixCounterpart ?stix } OPTIONAL { ?c owl:deprecated ?u } BIND(COALESCE(STR(?u), "") AS ?usang)
      FILTER NOT EXISTS { ?c owl:oneOf ?o } } ORDER BY ?usang ?c`, 1),
    pilih(`SELECT ?p ?jenis ?label ?inggris ?domain ?range ?ket ?def ?stix ?fungsional WHERE {
      ?p a ?t . FILTER(?t IN (owl:ObjectProperty, owl:DatatypeProperty)) FILTER(STRSTARTS(STR(?p), STR(ev:)))
      BIND(IF(?t = owl:ObjectProperty, "objek", "data") AS ?jenis) ${label("?p")}
      OPTIONAL { ?p rdfs:domain ?domain } OPTIONAL { ?p rdfs:range ?range } OPTIONAL { ?p rdfs:comment ?ket }
      OPTIONAL { ?p ev:definedIn ?def } OPTIONAL { ?p ev:stixCounterpart ?stix }
      BIND(EXISTS { ?p a owl:FunctionalProperty } AS ?fungsional) } ORDER BY ?domain ?p`, 1),
    pilih(`SELECT ?himpunan ?i ?label ?inggris ?ket WHERE { ?himpunan owl:oneOf ?l . ?l rdf:rest*/rdf:first ?i .
      FILTER(STRSTARTS(STR(?himpunan), STR(ev:))) ${label("?i")} OPTIONAL { ?i rdfs:comment ?ket } }`, 1),
    pilih(`SELECT ?s (COUNT(?o) AS ?n) WHERE { ?o ev:structuralOrigin ?s ; ev:reportedIn ?l . ?l exp:inSample true } GROUP BY ?s`, 3),
    pilih(`SELECT ?lv (COUNT(DISTINCT ?r) AS ?n) WHERE { ?o ev:occurrenceOf ?r ; ev:reportedIn ?l . ?l exp:inSample true . ?r ev:evidenceLevel ?lv } GROUP BY ?lv`, 3),
    // contoh nyata: relasi kelompok → CVE pada sampel dengan κ terbesar
    pilih(`SELECT ?r ?sn ?j ?tn ?k ?nu ?lv WHERE { ?o ev:occurrenceOf ?r ; ev:reportedIn ?l . ?l exp:inSample true .
      ?r stones:sourceRef ?s ; stones:targetRef ?t ; stones:relationshipType ?j ; ev:corroboration ?k ; ev:sourceDomainDiversity ?nu ; ev:evidenceLevel ?lv .
      ?s a stones:IntrusionSet ; stones:name ?sn . ?t a stones:Vulnerability ; stones:name ?tn } ORDER BY DESC(?k) ?sn ?tn LIMIT 1`, 3),
    pilih(`SELECT ?x WHERE { ?x rdfs:isDefinedBy ?d . FILTER(STRSTARTS(STR(?x), "http://w3id.org/sepses/")) } ORDER BY ?x`, 1),
  ]);

  const jumlahSigma = new Map(sigma.rows.map(([s, n]) => [pfx(s), Number(n)]));
  const totalSigma = [...jumlahSigma.values()].reduce((a, b) => a + b, 0);
  const jumlahTingkat = new Map(tingkat.rows.map(([s, n]) => [pfx(s), Number(n)]));
  const totalTingkat = [...jumlahTingkat.values()].reduce((a, b) => a + b, 0);
  const anggota = (h: string) => nilai.rows.filter((r) => pfx(r[0]) === h);

  // contoh σ: satu kemunculan nyata per nilai
  const contohSigma = new Map<string, string[]>();
  await Promise.all(anggota("ev:StructuralOrigin").map(async ([, i]) => {
    const h = await pilih(`SELECT ?sn ?j ?tn ?judul WHERE { ?o ev:structuralOrigin <${i}> ; ev:occurrenceOf ?r ; ev:reportedIn ?l .
      ?l exp:inSample true ; stones:name ?judul . ?r stones:sourceRef ?s ; stones:targetRef ?t ; stones:relationshipType ?j .
      ?s stones:name ?sn . ?t stones:name ?tn } ORDER BY ?judul ?sn ?tn LIMIT 1`, 3);
    if (h.rows[0]) contohSigma.set(pfx(i), h.rows[0]);
  }));
  const kemunculan = contohRel.rows[0]
    ? await pilih(`SELECT ?judul ?terbit ?sigma ?domain ?sampel WHERE { ?o ev:occurrenceOf <${contohRel.rows[0][0]}> ; ev:reportedIn ?l ; ev:structuralOrigin ?s0 .
        ?l stones:name ?judul ; stones:published ?terbit . OPTIONAL { ?l ev:sourceDomain ?domain } BIND(STRAFTER(STR(?s0), "#") AS ?sigma)
        BIND(EXISTS { ?l exp:inSample true } AS ?sampel) } ORDER BY ?terbit`, 3)
    : { vars: [], rows: [], ms: 0 };

  const ringkas = [
    [kelas.rows.filter((r) => !r[7]).length, "kelas baru"], [prop.rows.length, "properti (relasi) baru"],
    [anggota("ev:StructuralOrigin").length, "nilai σ"], [anggota("ev:EvidenceLevel").length, "tingkat bukti"],
    [anggota("ev:Rule").length, "aturan turunan"], [sepses.rows.length, "istilah SEPSES dipakai ulang"],
  ];

  const urutSigma = ["ev:CompleteNontrivial", "ev:CompleteAmbiguous", "ev:Partial", "ev:Unanchored"];
  const sigmaKartu = anggota("ev:StructuralOrigin").sort((a, b) => urutSigma.indexOf(pfx(a[1])) - urutSigma.indexOf(pfx(b[1]))).map(([, i, lab, ing, ket]) => {
    const p = pfx(i), n = jumlahSigma.get(p) ?? 0, c = contohSigma.get(p);
    return `<div class="kartu sigma"><div class="sigma-gbr">${gambarBlok(p.slice(3))}</div><div class="sigma-isi">
      <div class="sigma-kepala"><code class="besar">${esc(p)}</code><span class="redup">${esc(lab)}${ing ? ` · <i>${esc(ing)}</i>` : ""}</span></div>
      <p>${esc(ket)}</p>
      <div class="sigma-angka">${n ? `<b>${angka(n)}</b> kemunculan pada sampel (${((100 * n) / totalSigma).toFixed(1).replace(".", ",")}%)`
        : `<span class="redup">Tidak muncul pada 19 laporan sampel.</span>`}</div>
      ${c ? `<div class="contoh">Contoh: <b>${esc(c[0])}</b> <span class="redup">${esc(c[1])}</span> <b>${esc(c[2])}</b><br><span class="redup">di laporan “${esc(c[3])}”</span></div>` : ""}
    </div></div>`;
  }).join("");

  const tingkatBaris = anggota("ev:EvidenceLevel").sort((a, b) => a[2].localeCompare(b[2])).map(([, i, lab, , ket]) => {
    const n = jumlahTingkat.get(pfx(i)) ?? 0;
    return `<tr><td><span class="lencana" style="background:${WARNA_TINGKAT[lab]}33">${esc(lab)}</span></td><td>${esc(ket)}</td>
      <td class="kanan-angka">${n ? `${angka(n)} <span class="redup">(${((100 * n) / totalTingkat).toFixed(1).replace(".", ",")}%)</span>` : `<span class="redup">0</span>`}</td></tr>`;
  }).join("");

  const r0 = contohRel.rows[0];
  const contohBlok = r0 ? `<div class="kartu contoh-rel"><div class="kepala-kecil">Contoh nyata dari data</div>
    <p class="rel"><b>${esc(r0[1])}</b> <span class="lencana">${esc(r0[2])}</span> <b>${esc(r0[3])}</b></p>
    <div class="fakta"><span class="lencana" style="background:${WARNA_TINGKAT[pfx(r0[6]).slice(3)]}33">${esc(pfx(r0[6]))}</span>
      <span class="lencana">κ = ${esc(r0[4])} laporan</span><span class="lencana">ν = ${esc(r0[5])} domain</span></div>
    <p class="redup kecil">Satu relasi STIX (satu simpul ${kode("http://example.org/tesis/ev#EvidencedRelationship")}) dengan ${angka(kemunculan.rows.length)} kemunculan yang dimuat web.
      κ dan ν dihitung dari seluruh 1.691 laporan, sehingga bisa lebih besar daripada jumlah kemunculan di bawah.</p>
    <div class="gulir"><table><thead><tr><th>Laporan</th><th>Terbit</th><th>σ</th><th>Domain sumber</th></tr></thead><tbody>
    ${kemunculan.rows.map(([j, t, s, d, smp]) => `<tr><td>${esc(j)}${smp === "true" ? "" : ` <span class="redup">(luar sampel)</span>`}</td><td>${esc(t.slice(0, 10))}</td><td><code>ev:${esc(s)}</code></td><td>${esc(d || "—")}</td></tr>`).join("")}
    </tbody></table></div></div>` : "";

  const kelasBaris = kelas.rows.map(([c, lab, ing, induk, ket, def, stix, usang]) => `<tr class="${usang ? "usang" : ""}">
    <td>${kode(c)}${usang ? ` <span class="lencana">usang</span>` : ""}</td><td>${esc(lab)}${ing ? `<br><i class="redup">${esc(ing)}</i>` : ""}</td>
    <td>${kode(induk)}</td><td>${esc(ket)}${stix ? `<div class="redup kecil">Padanan STIX: ${esc(stix)}</div>` : ""}</td><td class="redup">${esc(def || "")}</td></tr>`).join("");

  const propBaris = prop.rows.map(([p, jenis, lab, ing, dom, rng, ket, def, stix, fung]) => `<tr>
    <td>${kode(p)}${fung === "true" ? ` <span class="lencana" title="owl:FunctionalProperty: paling banyak satu nilai">fungsional</span>` : ""}</td>
    <td><span class="lencana">${jenis}</span></td><td>${esc(lab)}${ing ? `<br><i class="redup">${esc(ing)}</i>` : ""}</td>
    <td class="arah">${kode(dom)} <span class="redup">→</span> ${kode(rng)}</td>
    <td>${esc(ket || "")}${stix ? `<div class="redup kecil">Padanan STIX: ${esc(stix)}</div>` : ""}${def ? `<div class="redup kecil">${esc(def)}</div>` : ""}</td></tr>`).join("");

  const daftarNilai = (h: string) => anggota(h).sort((a, b) => a[1].localeCompare(b[1])).map(([, i, lab, , ket]) =>
    `<tr><td>${kode(i)}</td><td>${esc(lab)}</td><td>${esc(ket || "")}</td></tr>`).join("");

  wadah.innerHTML = `
    <div class="kepala-hal">
      <h2>Kosakata <code class="judul">ev:</code> 0.2</h2>
      <p>Kosakata relasi berbukti memperluas STONES (STIX 2.1 dalam OWL). STONES sudah memodelkan laporan, objek, dan relasi;
        yang ditambahkan <code>ev:</code> adalah <b>kemunculan</b> relasi di tiap laporan beserta asal strukturalnya (σ), penilaian bukti per
        relasi (κ, ν, tingkat B0–B3), dan <b>kesimpulan turunan</b> yang membawa premisnya. Namespace
        <code>http://example.org/tesis/ev#</code> masih sementara. Semua nama dan penjelasan di halaman ini dibaca langsung dari
        <i>T-box</i> yang dimuat; angka dan contoh dihitung dari 19 laporan sampel.</p>
    </div>
    <div class="ubin">${ringkas.map(([n, t]) => `<div><div class="nilai">${n}</div><div class="nama">${t}</div></div>`).join("")}</div>

    <h3 class="sub-judul">Model inti</h3>
    <div class="dua-kolom">
      <div class="kartu pad">${SKEMA}<p class="redup kecil">Kotak biru: kelas baru <code>ev:</code>. Kotak abu: STONES. Kotak hijau: himpunan nilai.
        Garis putus: rujukan laporan bawaan STONES, yang dibalik arahnya oleh <code>ev:reportedIn</code> untuk satu pasangan (laporan, relasi).</p></div>
      ${contohBlok}
    </div>

    <h3 class="sub-judul">Asal struktural σ</h3>
    <p class="pengantar">Untuk laporan <i>r</i>, jenis objek <i>a</i> dan <i>b</i>, dan jenis relasi <i>p</i>, himpunan <i>S</i> berisi objek
      berjenis <i>a</i> yang dirujuk <i>r</i>, <i>T</i> berisi objek berjenis <i>b</i>, dan <i>E</i> berisi pasangan di <i>S</i>×<i>T</i>
      yang berelasi <i>p</i>. Blok disebut <b>lengkap</b> bila |<i>E</i>| = |<i>S</i>|·|<i>T</i>|. σ sebuah kemunculan adalah jenis blok tempat
      relasinya berada (Definisi 3.1). σ penting karena relasi pada blok lengkap tak-trivial bisa berasal dari perkalian silang yang dibuat
      konektor, bukan dari pernyataan satu per satu di tulisan asal.</p>
    <div class="kisi-sigma">${sigmaKartu}</div>

    <h3 class="sub-judul">Tingkat bukti β</h3>
    <div class="dua-kolom">
      <div class="gulir"><table><thead><tr><th>Tingkat</th><th>Arti</th><th class="kanan-angka">Relasi pada sampel</th></tr></thead><tbody>${tingkatBaris}</tbody></table></div>
      <div class="kartu pad kecil-teks">
        <p><b>κ (koroborasi)</b>: banyaknya laporan di korpus yang menunjuk relasi lewat <code>stones:objectRefs</code>. B0 dan B1 diturunkan dari κ.</p>
        <p><b>ν (keragaman domain sumber)</b>: banyaknya kelompok laporan pemuat yang tidak berbagi domain tulisan asal. Ukuran keragaman, bukan kemandirian sumber.</p>
        <p class="redup">B2 hanya diketahui dari anotasi terhadap tulisan asal dan B3 dari sumber resmi, sehingga keduanya bernilai 0 pada keluaran sistem ini.</p>
      </div>
    </div>

    <h3 class="sub-judul">Kelas baru</h3>
    <div class="gulir tinggi"><table><thead><tr><th>Kelas</th><th>Label</th><th>Induk</th><th>Penjelasan</th><th>Rujukan</th></tr></thead><tbody>${kelasBaris}</tbody></table></div>

    <h3 class="sub-judul">Properti (relasi) baru</h3>
    <div class="gulir tinggi"><table><thead><tr><th>Properti</th><th>Jenis</th><th>Label</th><th>Domain → Range</th><th>Penjelasan</th></tr></thead><tbody>${propBaris}</tbody></table></div>

    <h3 class="sub-judul">Kebijakan dan aturan</h3>
    <div class="dua-kolom">
      <div class="gulir"><table><thead><tr><th>Kebijakan</th><th>Label</th><th>Syarat</th></tr></thead><tbody>${daftarNilai("ev:Policy")}</tbody></table></div>
      <div class="gulir"><table><thead><tr><th>Aturan</th><th>Label</th><th>Isi</th></tr></thead><tbody>${daftarNilai("ev:Rule")}</tbody></table></div>
    </div>
    <p class="redup kecil">Hasil aturan A1–A4 pada data, dan tombol untuk menjalankannya ulang, ada di tab Aturan.</p>

    <h3 class="sub-judul">Istilah SEPSES yang dipakai ulang</h3>
    <p class="pengantar">Istilah ini tidak dibuat ulang: CVE memakai IRI SEPSES yang sama, dan tidak ada aksioma tambahan pada istilah SEPSES.</p>
    <div class="keping">${sepses.rows.map(([x]) => kode(x)).join("")}</div>`;
}
