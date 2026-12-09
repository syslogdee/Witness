import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev proxy: the UI talks to the API on :8080 (or wherever Api:Urls points).
// `npm run dev` serves on :5173 and proxies /graphql, /token, /healthz to the API.
const target = process.env.WITNESS_API ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/graphql": { target, ws: true, changeOrigin: true },
      "/token":   { target, changeOrigin: true },
      "/healthz": { target, changeOrigin: true },
    },
  },
  build: { outDir: "dist", sourcemap: true },
});
