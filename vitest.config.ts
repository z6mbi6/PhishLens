import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "jsdom",
    include: ["extension/tests/**/*.test.ts", "extension/src/**/*.test.ts"],
    coverage: {
      reporter: ["text", "html"]
    }
  }
});
