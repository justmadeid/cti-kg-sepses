import { defineConfig } from "vite";

export default defineConfig({
  worker: { format: "es" },
  optimizeDeps: { exclude: ["oxigraph"] },
  build: { target: "es2022" },
});
