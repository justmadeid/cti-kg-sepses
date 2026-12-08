// Worker: menyimpan graf di Oxigraph (WASM) dan menjalankan SPARQL, supaya antarmuka tidak macet.
import init, { Store, namedNode, quad } from "oxigraph/web.js";
import wasmUrl from "oxigraph/web_bg.wasm?url";

export const GRAF = ["tbox", "opencti", "sepses", "bukti", "turunan"] as const;
export type Graf = (typeof GRAF)[number];
const G = (g: string) => namedNode("http://example.org/web/graph/" + g);

// Lapisan 1 = K1 (OpenCTI/STONES), 2 = K2b (+SEPSES), 3 = K3 (+bukti dan aturan) pada EXP-11
export const LAPISAN: Record<number, Graf[]> = {
  1: ["tbox", "opencti"],
  2: ["tbox", "opencti", "sepses"],
  3: ["tbox", "opencti", "sepses", "bukti", "turunan"],
};

let store: Store;

async function teks(url: string): Promise<string> {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  const buf = new Uint8Array(await r.arrayBuffer());
  if (buf[0] === 0x1f && buf[1] === 0x8b) {
    const s = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
    return await new Response(s).text();
  }
  return new TextDecoder().decode(buf);
}

// urutan kolom menurut klausa SELECT: "(EKSPRESI AS ?v)" dihitung sebagai ?v
function proyeksi(q: string): string[] {
  const m = q.replace(/#[^\n]*/g, "").match(/SELECT\s+(?:DISTINCT\s+|REDUCED\s+)?([\s\S]*?)\s*WHERE/i);
  if (!m) return [];
  let c = m[1];
  let lama = "";
  while (lama !== c) { lama = c; c = c.replace(/\(([^()]*)\)/g, (_, isi) => { const a = isi.match(/AS\s+\?(\w+)\s*$/i); return a ? " ?" + a[1] + " " : " "; }); }
  return [...c.matchAll(/\?(\w+)/g)].map((x) => x[1]);
}

function grafLapisan(l: number, tanpa: Graf[] = []) {
  return LAPISAN[l].filter((g) => !tanpa.includes(g)).map(G);
}

// Lapisan dipilih dengan klausa FROM (dataset SPARQL standar), disisipkan sebelum WHERE terluar.
// Opsi default_graph pada Store.query tidak berlaku di build peramban Oxigraph 0.5 (diuji 8 Des 2026).
function denganLapisan(q: string, l: number, tanpa: Graf[] = []) {
  const bersih = q.split("\n").filter((b) => !b.trimStart().startsWith("#")).join("\n");
  const m = bersih.match(/\bWHERE\s*\{/i);
  if (!m || m.index === undefined) throw new Error("Kueri tanpa WHERE");
  const from = grafLapisan(l, tanpa).map((g) => `FROM <${g.value}>`).join(" ");
  return bersih.slice(0, m.index) + from + " " + bersih.slice(m.index);
}

function pilih(q: string, l: number, tanpa: Graf[] = []) {
  const t0 = performance.now();
  const res = store.query(denganLapisan(q, l, tanpa)) as Map<string, any>[];
  const vars: string[] = [];
  for (const m of res) for (const k of m.keys()) if (!vars.includes(k)) vars.push(k);
  const urut = proyeksi(q);
  vars.sort((a, b) => (urut.indexOf(a) + 1 || 99) - (urut.indexOf(b) + 1 || 99));
  const rows = res.map((mm) => vars.map((v) => (mm.has(v) ? mm.get(v).value : "")));
  return { vars, rows, ms: Math.round(performance.now() - t0) };
}

const ops: Record<string, (a: any) => any> = {
  async muat({ dasar }: { dasar: string }) {
    await init({ module_or_path: wasmUrl });
    store = new Store();
    const hit: Record<string, number> = {};
    for (const g of GRAF) {
      const t0 = performance.now();
      store.load(await teks(`${dasar}data/${g}.nt.gz`), { format: "application/n-triples", to_graph_name: G(g) });
      hit[g] = Math.round(performance.now() - t0);
    }
    const ukuran: Record<string, number> = {};
    for (const g of GRAF) ukuran[g] = store.match(null, null, null, G(g)).length;
    return { ukuran, ms: hit };
  },
  pilih({ q, lapisan, tanpa }) {
    return pilih(q, lapisan, tanpa);
  },
  // Aturan dijalankan ulang di peramban atas lapisan 3 tanpa graf turunan; hasil dibandingkan dengan yang tersimpan.
  aturan({ q }) {
    const t0 = performance.now();
    const quads = store.query(denganLapisan(q, 3, ["turunan"])) as any[];
    const ms = Math.round(performance.now() - t0);
    let ada = 0;
    for (const x of quads) if (store.has(quad(x.subject, x.predicate, x.object, G("turunan")))) ada++;
    return { triple: quads.length, ms, sama_dengan_tersimpan: ada };
  },
  dump({ graf }: { graf: Graf[] }) {
    return graf.map((g) => store.dump({ format: "application/n-triples", from_graph_name: G(g) })).join("");
  },
};

self.onmessage = async (e: MessageEvent) => {
  const { id, op, args } = e.data;
  try {
    const hasil = await ops[op](args || {});
    (self as any).postMessage({ id, ok: true, hasil });
  } catch (err: any) {
    (self as any).postMessage({ id, ok: false, galat: String(err?.message || err) });
  }
};
