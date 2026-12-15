import { defineConfig } from "@playwright/test";

// The built app with a simulated API (e2e/mock.ts): no backend, no database.
export default defineConfig({
  testDir: "e2e",
  forbidOnly: true,
  fullyParallel: true,
  reporter: "list",
  use: { baseURL: "http://127.0.0.1:4173", viewport: { width: 1440, height: 900 }, locale: "fr-FR", trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
  webServer: { command: "npx vite build && npx vite preview --host 127.0.0.1 --port 4173 --strictPort", url: "http://127.0.0.1:4173" },
});
