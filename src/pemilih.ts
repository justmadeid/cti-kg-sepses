// Pemilih fokus: tombol + panel dengan pencarian, tab kategori, dan navigasi papan ketik.
// Pengganti <select> bawaan yang tidak terbaca ketika pilihannya ratusan (172 CVE).

export type Butir = { iri: string; nama: string; sub?: string; n?: number; lencana?: string };
export type Kelompok = { kunci: string; judul: string; pendek?: string; warna: string; butir: Butir[] };

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const norm = (s: string) => s.toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "");

// Nama kelompok OTX kadang berupa daftar alias dipisah koma: tampilkan yang pertama + jumlah sisanya.
function namaRingkas(nama: string) {
  const bagian = nama.split(/,\s*/).filter(Boolean);
  return bagian.length > 2 ? { utama: bagian[0], tambah: bagian.length - 1 } : { utama: nama, tambah: 0 };
}

function sorot(teks: string, q: string) {
  if (!q) return esc(teks);
  const i = norm(teks).indexOf(q);
  if (i < 0) return esc(teks);
  return esc(teks.slice(0, i)) + `<mark>${esc(teks.slice(i, i + q.length))}</mark>` + esc(teks.slice(i + q.length));
}

export function buatPemilih(wadah: HTMLElement, kelompok: Kelompok[], awal: string, pilih: (b: Butir, k: Kelompok) => void) {
  let kini = awal;
  let tab = "semua";
  let q = "";
  let aktif = 0;
  let tampil: { b: Butir; k: Kelompok }[] = [];

  wadah.classList.add("pemilih");
  wadah.innerHTML = `
    <button type="button" class="pemilih-tombol" aria-haspopup="listbox" aria-expanded="false"></button>
    <div class="pemilih-pop" hidden>
      <div class="pemilih-cari">
        <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="9" cy="9" r="6"/><path d="M13.5 13.5L17 17"/></svg>
        <input type="text" placeholder="Cari kelompok, CVE, atau laporan…" aria-label="Cari fokus" spellcheck="false">
        <kbd>Esc</kbd>
      </div>
      <div class="pemilih-tab"></div>
      <div class="pemilih-daftar" role="listbox"></div>
      <div class="pemilih-kaki"><span><kbd>↑</kbd><kbd>↓</kbd> pindah</span><span><kbd>↵</kbd> pilih</span><span class="jumlah"></span></div>
    </div>`;
  const tombol = wadah.querySelector<HTMLButtonElement>(".pemilih-tombol")!;
  const pop = wadah.querySelector<HTMLDivElement>(".pemilih-pop")!;
  const input = wadah.querySelector<HTMLInputElement>("input")!;
  const daftar = wadah.querySelector<HTMLDivElement>(".pemilih-daftar")!;
  const tabEl = wadah.querySelector<HTMLDivElement>(".pemilih-tab")!;

  const cari = (iri: string) => {
    for (const k of kelompok) { const b = k.butir.find((b) => b.iri === iri); if (b) return { b, k }; }
  };

  function gambarTombol() {
    const p = cari(kini);
    if (!p) { tombol.innerHTML = `<span class="redup">Pilih fokus…</span>`; return; }
    const r = namaRingkas(p.b.nama);
    tombol.title = p.b.nama;
    tombol.innerHTML = `<i style="--w:${p.k.warna}"></i><span class="nama">${esc(r.utama)}</span>${r.tambah ? `<span class="tambah">+${r.tambah}</span>` : ""}
      <span class="kat">${esc(p.k.judul)}</span><svg class="chev" viewBox="0 0 10 6"><path d="M1 1l4 4 4-4"/></svg>`;
  }

  function gambarTab() {
    const hit = (k: Kelompok) => (q ? k.butir.filter((b) => cocok(b)).length : k.butir.length);
    const total = kelompok.reduce((a, k) => a + hit(k), 0);
    tabEl.innerHTML = [`<button data-k="semua" class="${tab === "semua" ? "aktif" : ""}">Semua <b>${total}</b></button>`,
      ...kelompok.map((k) => `<button data-k="${k.kunci}" class="${tab === k.kunci ? "aktif" : ""}"><i style="--w:${k.warna}"></i>${esc(k.pendek ?? k.judul)} <b>${hit(k)}</b></button>`)].join("");
  }

  const cocok = (b: Butir) => !q || norm(b.nama).includes(q) || (b.sub ? norm(b.sub).includes(q) : false);

  // bila yang cocok adalah alias (bukan nama pertama), tampilkan alias itu supaya jelas mengapa butir muncul
  const aliasCocok = (nama: string, utama: string) => {
    if (!q || norm(utama).includes(q)) return "";
    const al = nama.split(/,\s*/).find((x) => norm(x).includes(q));
    return al ? `<span class="sub">alias: ${sorot(al, q)}</span>` : "";
  };

  function gambarDaftar() {
    tampil = [];
    const bagian: string[] = [];
    for (const k of kelompok) {
      if (tab !== "semua" && tab !== k.kunci) continue;
      const isi = k.butir.filter(cocok);
      if (!isi.length) continue;
      bagian.push(`<div class="pemilih-judul">${esc(k.judul)}<span>${isi.length}</span></div>`);
      for (const b of isi) {
        const i = tampil.length;
        tampil.push({ b, k });
        const r = namaRingkas(b.nama);
        bagian.push(`<div class="pemilih-butir${b.iri === kini ? " dipilih" : ""}" role="option" data-i="${i}" title="${esc(b.nama)}">
          <i style="--w:${k.warna}"></i>
          <span class="teks"><span class="nama">${sorot(r.utama, q)}${r.tambah ? ` <span class="tambah">+${r.tambah} alias</span>` : ""}</span>
          ${b.sub ? `<span class="sub">${sorot(b.sub, q)}</span>` : ""}${aliasCocok(b.nama, r.utama)}</span>
          ${b.lencana ? `<span class="lencana-kecil">${esc(b.lencana)}</span>` : ""}
          ${b.n !== undefined ? `<span class="n">${b.n.toLocaleString("id-ID")}</span>` : ""}
          ${b.iri === kini ? `<svg class="cek" viewBox="0 0 16 16"><path d="M3 8.5l3 3 7-7"/></svg>` : ""}
        </div>`);
      }
    }
    daftar.innerHTML = bagian.length ? bagian.join("") : `<div class="pemilih-kosong">Tidak ada yang cocok dengan “${esc(input.value)}”.</div>`;
    wadah.querySelector(".jumlah")!.textContent = `${tampil.length} hasil · angka = jumlah relasi`;
    aktif = Math.max(0, Math.min(aktif, tampil.length - 1));
    tandaiAktif(false);
  }

  function tandaiAktif(gulir = true) {
    daftar.querySelectorAll(".pemilih-butir").forEach((el) => el.classList.toggle("aktif", Number((el as HTMLElement).dataset.i) === aktif));
    if (gulir) daftar.querySelector(`.pemilih-butir[data-i="${aktif}"]`)?.scrollIntoView({ block: "nearest" });
  }

  function buka() {
    pop.hidden = false; tombol.setAttribute("aria-expanded", "true");
    q = ""; input.value = "";
    gambarTab(); gambarDaftar();
    const i = tampil.findIndex((t) => t.b.iri === kini);
    aktif = i < 0 ? 0 : i;
    tandaiAktif();
    input.focus();
  }
  function tutup() { pop.hidden = true; tombol.setAttribute("aria-expanded", "false"); }
  function ambil(i: number) {
    const t = tampil[i];
    if (!t) return;
    kini = t.b.iri; gambarTombol(); tutup(); tombol.focus();
    pilih(t.b, t.k);
  }

  tombol.addEventListener("click", () => (pop.hidden ? buka() : tutup()));
  input.addEventListener("input", () => { q = norm(input.value.trim()); aktif = 0; gambarTab(); gambarDaftar(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { aktif = Math.min(aktif + 1, tampil.length - 1); tandaiAktif(); e.preventDefault(); }
    else if (e.key === "ArrowUp") { aktif = Math.max(aktif - 1, 0); tandaiAktif(); e.preventDefault(); }
    else if (e.key === "Enter") { ambil(aktif); e.preventDefault(); }
    else if (e.key === "Escape") { tutup(); tombol.focus(); }
    else if (e.key === "Tab" && !e.shiftKey) {
      const kunci = ["semua", ...kelompok.map((k) => k.kunci)];
      tab = kunci[(kunci.indexOf(tab) + 1) % kunci.length]; aktif = 0; gambarTab(); gambarDaftar(); e.preventDefault();
    }
  });
  tabEl.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement).closest("button");
    if (!b) return;
    tab = b.dataset.k!; aktif = 0; gambarTab(); gambarDaftar(); input.focus();
  });
  daftar.addEventListener("mousemove", (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>(".pemilih-butir");
    if (el && Number(el.dataset.i) !== aktif) { aktif = Number(el.dataset.i); tandaiAktif(false); }
  });
  daftar.addEventListener("click", (e) => {
    const el = (e.target as HTMLElement).closest<HTMLElement>(".pemilih-butir");
    if (el) ambil(Number(el.dataset.i));
  });
  document.addEventListener("mousedown", (e) => { if (!pop.hidden && !wadah.contains(e.target as Node)) tutup(); });

  gambarTombol();
  return { get nilai() { return kini; }, get nama() { return cari(kini)?.b.nama || ""; } };
}
