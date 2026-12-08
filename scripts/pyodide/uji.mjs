// Uji kelayakan Pyodide (8 Desember 2026): kode pemetaan tesis (exp10_petakan_stones.py, rdflib) dijalankan di
// Pyodide dan di CPython pada satu laporan sampel, lalu hash triple dibandingkan.
// Hasil 8 Des 2026: 36.038 triple, SHA-256 (16 digit) 4e3c9bd1c8baf676 di keduanya; Pyodide 0.27, rdflib 7.6.0;
// muat Pyodide + rdflib 2,2 s, pemetaan 1,4 s (Node 22).
// Pemakaian: npm i pyodide@0.27 (di folder terpisah), lalu
//   node uji.mjs <versi rdflib> <folder kerja> scripts/pyodide/uji_map.py
// Folder kerja berisi code/scripts/exp10_petakan_stones.py, ontology/rujukan/stones-0.3.1/stones-merged.ttl,
// ontology/beta/octi.ttl (disalin dari ruang kerja tesis), dan satu.json (bundel STIX satu laporan).
import { loadPyodide } from "pyodide";
import fs from "fs";
const t0 = Date.now();
const py = await loadPyodide();
await py.loadPackage("micropip");
await py.pyimport("micropip").install(["rdflib==" + process.argv[2]]);
const t1 = Date.now();
py.FS.mkdirTree("/w");
py.mountNodeFS("/w", process.argv[3]);
py.runPython(`import sys; sys.argv=["x","/w"]`);
py.runPython(fs.readFileSync(process.argv[4], "utf8"));
console.log("muat", (t1 - t0) / 1000, "s; petakan", (Date.now() - t1) / 1000, "s");
