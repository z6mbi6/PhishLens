import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./extension/e2e",
  fullyParallel: false,
  workers: 1,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["line"], ["html", { open: "never" }]] : "list",
  outputDir: "test-results/playwright",
  use: {
    screenshot: "only-on-failure",
    trace: "retain-on-failure"
  }
});
