// Vercel Routing Middleware: kunci seluruh situs (termasuk berkas data) dengan HTTP Basic Auth.
// Situs ini hanya untuk ditunjukkan ke tim SEPSES. Atur BASIC_AUTH_USER dan BASIC_AUTH_PASSWORD di
// Project Settings › Environment Variables. Tanpa keduanya situs menolak semua permintaan (gagal tertutup).
// Belum diuji di Vercel: periksa setelah deploy pertama bahwa /data/manifest.json juga meminta login.
import { next } from "@vercel/functions/middleware";

export const config = { matcher: "/:path*" };

export default function middleware(req: Request) {
  const user = process.env.BASIC_AUTH_USER;
  const pass = process.env.BASIC_AUTH_PASSWORD;
  if (!user || !pass) return new Response("Akses belum diatur.", { status: 503 });
  const h = req.headers.get("authorization") || "";
  if (h.startsWith("Basic ")) {
    const [u, ...p] = atob(h.slice(6)).split(":");
    if (u === user && p.join(":") === pass) return next();
  }
  return new Response("Perlu login.", { status: 401, headers: { "WWW-Authenticate": 'Basic realm="OpenCTI-SEPSES", charset="UTF-8"' } });
}
