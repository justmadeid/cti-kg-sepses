// Penampil kedua: force-graph (pustaka inti di balik react-force-graph-2d), digambar di <canvas>.
// Menerima elemen yang sama dengan Cytoscape ({ data: {...} }) supaya kedua penampil memakai satu sumber data.
import ForceGraph from "force-graph";

type Data = Record<string, any>;
type Simpul = { id: string; d: Data; x?: number; y?: number };
type Tepi = { source: string | Simpul; target: string | Simpul; d: Data };

const id = (x: string | Simpul) => (typeof x === "string" ? x : x.id);

export function tampilFG(wadah: HTMLElement, el: { data: Data }[], klik: (iri: string, d: Data) => void) {
  const nodes: Simpul[] = el.filter((e) => e.data.source === undefined).map((e) => ({ id: e.data.id, d: e.data }));
  const links: Tepi[] = el.filter((e) => e.data.source !== undefined).map((e) => ({ source: e.data.source, target: e.data.target, d: e.data }));

  // tetangga untuk sorotan
  const tetangga = new Map<string, Set<string>>();
  nodes.forEach((n) => tetangga.set(n.id, new Set([n.id])));
  links.forEach((l) => { tetangga.get(id(l.source))?.add(id(l.target)); tetangga.get(id(l.target))?.add(id(l.source)); });
  const sedikit = nodes.length <= 45;
  let sorot: Set<string> | null = null;
  let terpilih: string | null = null;

  const g = new ForceGraph<Simpul, Tepi>(wadah)
    .width(wadah.clientWidth).height(wadah.clientHeight)
    .backgroundColor("rgba(0,0,0,0)")
    .graphData({ nodes, links })
    .nodeId("id")
    .nodeRelSize(4)
    .nodeVal((n) => (n.d.fokus ? 9 : 1.6))
    .nodeLabel(() => "")
    .autoPauseRedraw(false) // sorotan saat kursor lewat harus tergambar walau simulasi sudah berhenti
    .nodeCanvasObject((n, ctx, skala) => {
      const r = n.d.fokus ? 11 : n.d.sepses ? 4.5 : 5.5;
      const redup = sorot && !sorot.has(n.id);
      ctx.globalAlpha = redup ? 0.12 : 1;
      if (n.d.fokus) { ctx.beginPath(); ctx.arc(n.x!, n.y!, r + 6, 0, 2 * Math.PI); ctx.fillStyle = n.d.warna + "2e"; ctx.fill(); }
      ctx.beginPath();
      if (n.d.sepses) ctx.roundRect(n.x! - r, n.y! - r, 2 * r, 2 * r, 2);
      else ctx.arc(n.x!, n.y!, r, 0, 2 * Math.PI);
      ctx.fillStyle = n.d.warna; ctx.fill();
      ctx.lineWidth = n.d.kev ? (n.d.rw ? 3 : 2) : 1.5;
      ctx.strokeStyle = terpilih === n.id ? "#111827" : n.d.kev ? "#c92a2a" : "#fff";
      ctx.stroke();
      const tampil = sedikit || n.d.fokus || (tetangga.get(n.id)!.size > 5) || skala > 2.5 || (sorot && sorot.has(n.id));
      if (tampil && !redup) {
        const fs = (n.d.fokus ? 13 : 10) / Math.max(skala, 0.8);
        ctx.font = `${n.d.fokus ? 600 : 400} ${fs}px Inter, ui-sans-serif, system-ui, sans-serif`;
        const teks = String(n.d.label).length > 26 ? String(n.d.label).slice(0, 25) + "…" : String(n.d.label);
        const w = ctx.measureText(teks).width;
        const y = n.y! + r + 3 + fs / 2;
        ctx.fillStyle = "rgba(255,255,255,.8)"; ctx.fillRect(n.x! - w / 2 - 1, y - fs / 2 - 1, w + 2, fs + 2);
        ctx.fillStyle = n.d.fokus ? "#111827" : "#343a40"; ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.fillText(teks, n.x!, y);
      }
      ctx.globalAlpha = 1;
    })
    .nodePointerAreaPaint((n, warna, ctx) => {
      ctx.fillStyle = warna; ctx.beginPath(); ctx.arc(n.x!, n.y!, n.d.fokus ? 13 : 7, 0, 2 * Math.PI); ctx.fill();
    })
    .linkColor((l) => (sorot && !(sorot.has(id(l.source)) && sorot.has(id(l.target))) ? "rgba(206,212,218,.15)" : l.d.warna))
    .linkWidth((l) => l.d.lebar * 0.7)
    .linkLineDash((l) => (l.d.putus ? [3, 2] : null))
    .linkLabel((l) => l.d.label)
    .linkDirectionalArrowLength(3.5)
    .linkDirectionalArrowRelPos(1)
    .linkHoverPrecision(6)
    .onNodeHover((n) => { sorot = n ? tetangga.get(n.id)! : null; wadah.style.cursor = n ? "pointer" : ""; })
    .onLinkHover((l) => { wadah.style.cursor = l ? "pointer" : ""; })
    .onNodeClick((n) => { terpilih = n.id; klik(n.id, n.d); })
    .onLinkClick((l) => { terpilih = null; klik(l.d.id, l.d); })
    .cooldownTicks(150)
    .warmupTicks(60)
    .onEngineStop(() => { if (!dipas) { dipas = true; g.zoomToFit(400, 60); } });
  let dipas = false;
  (g.d3Force("charge") as any)?.strength(-140);
  (g.d3Force("link") as any)?.distance(70);

  const ro = new ResizeObserver(() => g.width(wadah.clientWidth).height(wadah.clientHeight));
  ro.observe(wadah);
  return {
    hancurkan() { ro.disconnect(); g._destructor(); wadah.innerHTML = ""; },
    pas() { g.zoomToFit(300, 50); },
  };
}
