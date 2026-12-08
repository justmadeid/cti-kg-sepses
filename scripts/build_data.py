"""Siapkan data web tahap 1 dari keluaran EXP-11 di ruang kerja tesis.

Pemakaian:
  python3 scripts/build_data.py /path/ke/Research-tesis

Graf yang dihasilkan (public/data/*.nt.gz), mengikuti kondisi EXP-11 (exp11_kondisi.py):
  tbox      T-box gabungan (STONES 0.3.1 + ev: 0.2 + octi:)             lapisan 1-3
  opencti   A-box STONES untuk 19 laporan sampel: laporan, objek yang    lapisan 1 (K1)
            dirujuk objectRefs, rujukan eksternalnya. Tanpa indikator.
  sepses    Irisan SEPSES cuplikan 6 Desember 2026 (CVE, CWE, CAPEC,     lapisan 2 (K2b)
            CPE, KEV, ATT&CK) dan tautan owl:sameAs objek sampel
  bukti     ev: untuk relasi di laporan sampel (sigma, kappa, nu,        lapisan 3 (K3)
            tingkat) dan kemunculannya di laporan sampel, plus
            penanda exp:inSample
Nilai kappa, nu, dan tingkat bukti adalah nilai seluruh korpus (1.691 laporan), sama dengan sampel.json EXP-11.
Aturan A1-A4 tidak dihitung di sini: web menjalankannya sebagai SPARQL CONSTRUCT di peramban.
Juga menyalin kueri (aturan, CQ setia dan usulan) dan sampel.json, lalu menulis public/data/manifest.json.
"""
import gzip, hashlib, json, pathlib, shutil, sys

REPO = pathlib.Path(__file__).resolve().parents[1]
OCTI = "http://example.org/tesis/opencti/"


def sha(p):
    return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()


def subj(b):
    return b.split(" ", 1)[0]


def main(tesis):
    tesis = pathlib.Path(tesis)
    run = tesis / "experiments/EXP-11-eksperimen-penuh/runs/2026-12-06"
    out = REPO / "public/data"
    turunan = (out / "turunan.nt.gz").read_bytes() if (out / "turunan.nt.gz").exists() else None
    if out.exists():
        shutil.rmtree(out)
    (out / "kueri").mkdir(parents=True)
    asal = {}

    sampel_nt = (run / "sampel.nt").read_text()
    laporan = [subj(b) for b in sampel_nt.splitlines() if b.strip()]
    lap = set(laporan)

    # objek yang dirujuk laporan sampel
    refs = set()
    with (run / "abox-entitas.nt").open() as f:
        for b in f:
            s, p, o = b.split(" ", 2)
            if s in lap and p.endswith("#objectRefs>"):
                refs.add(o.rsplit(" .", 1)[0].strip())
    S = lap | refs
    awalan = tuple(f"<{OCTI}extref/{x[len(OCTI) + 1:-1]}/" for x in S if x.startswith(f"<{OCTI}"))

    def saring(src, dst, cocok):
        n = 0
        with src.open() as f, gzip.open(dst, "wt") as g:
            for b in f:
                if cocok(b):
                    g.write(b)
                    n += 1
        return n

    hit = {}
    hit["opencti"] = saring(run / "abox-entitas.nt", out / "opencti.nt.gz",
                            lambda b: subj(b) in S or subj(b).startswith(awalan))

    # kemunculan di laporan sampel
    kem = set()
    with (run / "bukti-entitas.nt").open() as f:
        for b in f:
            s, p, o = b.split(" ", 2)
            if p.endswith("#reportedIn>") and o.rsplit(" .", 1)[0].strip() in lap:
                kem.add(s)
    # satu anggota gzip saja: DecompressionStream peramban berhenti setelah anggota pertama
    n_bukti = 0
    with (run / "bukti-entitas.nt").open() as f, gzip.open(out / "bukti.nt.gz", "wt") as g:
        for b in f:
            if subj(b) in S or subj(b) in kem:
                g.write(b)
                n_bukti += 1
        g.write(sampel_nt)
    hit["bukti"] = n_bukti + len(laporan)

    # SEPSES: irisan cuplikan 6 Des seluruhnya, plus tautan untuk objek sampel
    n_tautan = 0
    with gzip.open(out / "sepses.nt.gz", "wt") as g:
        with (run / "sepses.nt").open() as f:
            for b in f:
                g.write(b)
                n_tautan += 1
        with (run / "tautan.nt").open() as f:
            for b in f:
                if subj(b) in S:
                    g.write(b)
                    n_tautan += 1
    hit["sepses"] = n_tautan

    with (run / "tbox.nt").open() as f, gzip.open(out / "tbox.nt.gz", "wt") as g:
        hit["tbox"] = 0
        for b in f:
            g.write(b)
            hit["tbox"] += 1

    for nama in ("abox-entitas.nt", "bukti-entitas.nt", "sepses.nt", "tautan.nt", "tbox.nt", "sampel.nt"):
        asal[nama] = sha(run / nama)

    # kueri
    kq = tesis / "code/queries/exp11"
    daftar = []
    for q in sorted((kq / "aturan").glob("*.rq")):
        shutil.copy2(q, out / "kueri" / q.name)
        asal["aturan/" + q.name] = sha(q)
        daftar.append({"berkas": q.name, "jenis": "aturan"})
    for q in sorted((kq / "cq").glob("*.rq")):
        if q.stem.endswith(("-setia", "-usulan")) or q.stem == "cq12b-produk":
            shutil.copy2(q, out / "kueri" / q.name)
            asal["cq/" + q.name] = sha(q)
            daftar.append({"berkas": q.name, "jenis": "cq"})

    (out / "ontologi").mkdir()
    for rel in ("ontology/beta/ev-0.2.ttl", "ontology/beta/octi.ttl", "ontology/beta/bentuk-beta.ttl"):
        shutil.copy2(tesis / rel, out / "ontologi" / pathlib.Path(rel).name)
        asal[rel] = sha(tesis / rel)

    sj = tesis / "experiments/EXP-11-eksperimen-penuh/runs/2026-12-06-sampel/sampel.json"
    shutil.copy2(sj, out / "sampel.json")
    asal["sampel.json"] = sha(sj)

    if turunan:  # ditulis scripts/uji_angka.mjs; jalankan ulang uji bila data berubah
        (out / "turunan.nt.gz").write_bytes(turunan)
    manifest = {"sumber": "EXP-11, ruang kerja tesis, keluaran 6 Desember 2026", "laporan_sampel": len(laporan),
                "triple": hit, "kueri": daftar, "sha256_sumber": asal,
                "berkas": {p.name: {"byte": p.stat().st_size, "sha256": sha(p)} for p in sorted(out.glob("*.gz"))}}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False))
    print(json.dumps({"triple": hit, "kueri": len(daftar)}, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1])
