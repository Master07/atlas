import { defineConfig } from "vitest/config";
import preact from "@preact/preset-vite";

// Built assets go into the Python package, so `atlas web` serves them with no Node at runtime.
// No inline scripts or styles: the cockpit's CSP has no 'unsafe-inline'.
export default defineConfig({
  plugins: [preact()],
  base: "/",
  build: {
    outDir: "../src/atlas/interfaces/web_ui",
    emptyOutDir: true,
    assetsDir: "assets",
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
  },
  test: { environment: "jsdom" },
});
