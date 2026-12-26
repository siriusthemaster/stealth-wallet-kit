import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: [
      "packages/widget/test/**/*.test.ts",
      "packages/ccip-resolver/test/**/*.test.ts",
      "packages/offline-html/test/**/*.test.ts"
    ],
    environment: "node"
  }
});
