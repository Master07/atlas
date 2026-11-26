import { defineConfig } from "vitest/config";
import preact from "@preact/preset-vite";

// Built assets go into the Python package, so `atlas web` serves them with no Node at runtime.
// No inline scripts or styles: the cockpit's CSP has no 'unsafe-inline'.
export default defineConfig({
  plugins: [preact()],
  base: "/",
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8765",
        changeOrigin: true,
        configure(proxy) {
          // The local dev proxy is the API's same-origin boundary. Keep foreign
          // Origins intact so the backend still rejects them.
          const events = proxy as unknown as {
            on(event: "proxyReq", listener: (
              outgoing: {setHeader(name: string, value: string): void},
              request: {headers: {origin?: string}},
            ) => void): void;
          };
          events.on("proxyReq", (outgoing, request) => {
            if (request.headers.origin === "http://127.0.0.1:5173") {
              outgoing.setHeader("Origin", "http://127.0.0.1:8765");
            }
          });
        },
      },
    },
  },
  build: {
    outDir: "../src/atlas/interfaces/web_ui",
    emptyOutDir: true,
    assetsDir: "assets",
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
  },
  test: { environment: "jsdom" },
});
