// Vercel Routing Middleware: kunci seluruh situs (termasuk berkas data) dengan halaman login.
// Situs ini hanya untuk ditunjukkan ke tim SEPSES. Atur BASIC_AUTH_USER dan BASIC_AUTH_PASSWORD di
// Project Settings › Environment Variables. Tanpa keduanya situs menolak semua permintaan (gagal tertutup).
//
// Alur: GET /login menampilkan formulir; POST /login memeriksa nama dan kata sandi, lalu memasang cookie sesi
// `sesi` = "<kedaluwarsa>.<HMAC-SHA256(kedaluwarsa)>" dengan kunci turunan kata sandi. Mengganti kata sandi di
// Vercel otomatis membatalkan semua sesi lama. /logout menghapus cookie. Permintaan lain tanpa sesi sah:
// halaman dialihkan ke /login, berkas (data, aset) dijawab 401.
import { next } from "@vercel/functions/middleware";

export const config = { matcher: "/:path*" };

const COOKIE = "sesi";
const UMUR = 7 * 24 * 3600; // detik

const enc = new TextEncoder();
const b64url = (buf: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function tanda(teks: string, rahasia: string) {
  const kunci = await crypto.subtle.importKey("raw", enc.encode("sepses-sesi:" + rahasia), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", kunci, enc.encode(teks)));
}

// perbandingan waktu-tetap agar panjang awalan yang cocok tidak bocor lewat waktu jawab
function sama(a: string, b: string) {
  const x = enc.encode(a), y = enc.encode(b);
  let beda = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) beda |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return beda === 0;
}

function bacaCookie(req: Request, nama: string) {
  const c = req.headers.get("cookie") || "";
  const m = c.match(new RegExp(`(?:^|;\\s*)${nama}=([^;]+)`));
  return m ? decodeURIComponent(m[1]) : null;
}

async function sesiSah(req: Request, rahasia: string) {
  const v = bacaCookie(req, COOKIE);
  if (!v) return false;
  const [exp, sig] = v.split(".");
  if (!exp || !sig || !/^\d+$/.test(exp) || Number(exp) < Date.now() / 1000) return false;
  return sama(sig, await tanda(exp, rahasia));
}

// hanya jalur di dalam situs ini (cegah pengalihan terbuka ke situs lain)
const tujuanAman = (t: string | null) => (t && t.startsWith("/") && !t.startsWith("//") && !t.startsWith("/\\") ? t : "/");

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

function halamanLogin(tujuan: string, galat = "", status = 200) {
  const html = `<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>Masuk · OpenCTI sebagai graf tertaut SEPSES</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Crect width='24' height='24' rx='6' fill='%233b5bdb'/%3E%3Cg stroke='white' stroke-width='1.6'%3E%3Cpath d='M7 8l10 2M7 8l5 9M17 10l-5 7'/%3E%3C/g%3E%3Cg fill='white'%3E%3Ccircle cx='7' cy='8' r='2.3'/%3E%3Ccircle cx='17' cy='10' r='2.3'/%3E%3Ccircle cx='12' cy='17' r='2.3'/%3E%3C/g%3E%3C/svg%3E">
<style>
  :root { --aksen:#3b5bdb; --tinta:#111827; --redup:#6b7280; --garis:#d1d5db; font-family:"Inter",ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; -webkit-font-smoothing:antialiased; }
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; padding:24px; color:var(--tinta); font-size:14px;
    background:#f6f7f9 radial-gradient(circle,#e5e7eb 1px,transparent 1px); background-size:22px 22px; }
  main { width:100%; max-width:380px; }
  .kartu { background:#fff; border:1px solid #e5e7eb; border-radius:14px; padding:32px 28px 26px;
    box-shadow:0 12px 32px rgba(16,24,40,.08),0 1px 3px rgba(16,24,40,.06); }
  .logo { width:40px; height:40px; display:block; margin-bottom:18px; }
  h1 { font-size:19px; font-weight:650; letter-spacing:-.015em; margin:0 0 4px; }
  p.sub { margin:0 0 22px; color:var(--redup); line-height:1.5; }
  label { display:block; font-size:12px; font-weight:600; color:#374151; margin:0 0 6px; }
  input { width:100%; height:40px; padding:0 12px; font:inherit; font-size:14px; color:var(--tinta); border:1px solid var(--garis);
    border-radius:8px; outline:none; margin-bottom:14px; background:#fff; transition:border-color .15s, box-shadow .15s; }
  input:focus { border-color:var(--aksen); box-shadow:0 0 0 3px #edf2ff; }
  button { width:100%; height:40px; margin-top:6px; font:inherit; font-size:14px; font-weight:600; color:#fff; background:var(--aksen);
    border:0; border-radius:8px; cursor:pointer; transition:background .15s; }
  button:hover { background:#364fc7; }
  .galat { padding:10px 12px; margin:0 0 16px; font-size:13px; color:#c92a2a; background:#fff5f5; border:1px solid #ffc9c9; border-radius:8px; }
  .kaki { margin-top:16px; text-align:center; font-size:12px; color:#9ca3af; line-height:1.5; }
</style></head>
<body><main>
  <div class="kartu">
    <svg class="logo" viewBox="0 0 24 24" aria-hidden="true"><rect width="24" height="24" rx="6" fill="#3b5bdb"/><g stroke="#fff" stroke-width="1.6" opacity=".8" fill="none"><path d="M7 8l10 2M7 8l5 9M17 10l-5 7"/></g><g fill="#fff"><circle cx="7" cy="8" r="2.3"/><circle cx="17" cy="10" r="2.3"/><circle cx="12" cy="17" r="2.3"/></g></svg>
    <h1>OpenCTI sebagai graf tertaut SEPSES</h1>
    <p class="sub">Contoh implementasi. Masuk untuk melihat graf, kueri, dan data.</p>
    ${galat ? `<div class="galat" role="alert">${esc(galat)}</div>` : ""}
    <form method="post" action="/login">
      <input type="hidden" name="tujuan" value="${esc(tujuan)}">
      <label for="u">Nama pengguna</label>
      <input id="u" name="u" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
      <label for="p">Kata sandi</label>
      <input id="p" name="p" type="password" autocomplete="current-password" required>
      <button type="submit">Masuk</button>
    </form>
  </div>
  <p class="kaki">Akses terbatas. Hubungi pemilik untuk meminta akun.</p>
</main></body></html>`;
  return new Response(html, {
    status,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex, nofollow",
      "x-frame-options": "DENY", "referrer-policy": "same-origin" },
  });
}

const alihkan = (ke: string, cookie?: string) =>
  new Response(null, { status: 303, headers: { location: ke, "cache-control": "no-store", ...(cookie ? { "set-cookie": cookie } : {}) } });

export default async function middleware(req: Request) {
  const user = process.env.BASIC_AUTH_USER;
  const pass = process.env.BASIC_AUTH_PASSWORD;
  if (!user || !pass) return new Response("Akses belum diatur.", { status: 503 });

  const url = new URL(req.url);
  const aman = url.protocol === "https:" ? "; Secure" : "";

  if (url.pathname === "/logout") return alihkan("/login", `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${aman}`);

  if (url.pathname === "/login") {
    if (req.method === "POST") {
      const f = await req.formData().catch(() => null);
      const u = String(f?.get("u") ?? ""), p = String(f?.get("p") ?? "");
      const tujuan = tujuanAman(String(f?.get("tujuan") ?? "/"));
      // bandingkan keduanya selalu (tanpa hubung-pendek) agar waktu jawab tidak membedakan nama yang benar
      const cocokU = sama(u, user), cocokP = sama(p, pass);
      if (cocokU && cocokP) {
        const exp = String(Math.floor(Date.now() / 1000) + UMUR);
        const nilai = `${exp}.${await tanda(exp, pass)}`;
        return alihkan(tujuan, `${COOKIE}=${nilai}; Path=/; Max-Age=${UMUR}; HttpOnly; SameSite=Lax${aman}`);
      }
      await new Promise((r) => setTimeout(r, 700)); // perlambat tebak-tebakan
      return halamanLogin(tujuan, "Nama pengguna atau kata sandi salah.", 401);
    }
    if (await sesiSah(req, pass)) return alihkan(tujuanAman(url.searchParams.get("tujuan")));
    return halamanLogin(tujuanAman(url.searchParams.get("tujuan")));
  }

  if (await sesiSah(req, pass)) return next();

  // tanpa sesi: navigasi halaman → ke formulir login; berkas (data, aset, worker) → 401
  const halaman = req.method === "GET" && (req.headers.get("accept") || "").includes("text/html");
  if (halaman) return alihkan(`/login?tujuan=${encodeURIComponent(url.pathname + url.search)}`);
  return new Response("Perlu login.", { status: 401, headers: { "cache-control": "no-store" } });
}
