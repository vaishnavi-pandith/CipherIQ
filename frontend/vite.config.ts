/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";

// Dev server proxies API calls to the local FastAPI backend, so the browser stays same-origin.
// In the Docker image (nginx, no proxy), VITE_API_BASE_URL points the client straight at the API.
const API_PROXY_TARGET = process.env.API_PROXY_TARGET ?? "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  // Pre-bundle heavy page deps so the dev server does not re-optimize and reload mid-session.
  optimizeDeps: {
    include: ["cytoscape", "recharts", "@xyflow/react", "@radix-ui/react-dialog", "@radix-ui/react-tabs"],
  },
  preview: {
    port: 4173,
    host: "127.0.0.1",
  },
  server: {
    port: 5173,
    host: "127.0.0.1",
    proxy: {
      "/api": { target: API_PROXY_TARGET, changeOrigin: false },
      "/health": { target: API_PROXY_TARGET, changeOrigin: false },
      // Agent run event stream (docs/specs/events.md); mounted at the root, not under /api/v1.
      "/ws": { target: API_PROXY_TARGET, changeOrigin: false, ws: true },
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
    restoreMocks: true,
    // Node's Request needs absolute URLs; tests always run against the synthetic mock layer.
    env: { VITE_API_BASE_URL: "http://cipheriq.test", VITE_USE_MOCKS: "true" },
  },
});
