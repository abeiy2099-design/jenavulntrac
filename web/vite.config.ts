import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { proxy: { "/api": "http://localhost:8080", "/healthz": "http://localhost:8080" } },
  // assetsInlineLimit 0: never inline assets as data: URIs, so the strict CSP (font-src self) holds
  build: { sourcemap: false, chunkSizeWarningLimit: 600, assetsInlineLimit: 0 },
});
