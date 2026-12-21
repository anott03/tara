import cloudflare from "@cloudflare/oxlint-config";
import { defineConfig } from "oxlint";

export default defineConfig({
  extends: [cloudflare],
  env: cloudflare.env,
  ignorePatterns: [
    ...cloudflare.ignorePatterns,
    ".alchemy/**",
    ".artifacts/**",
  ],
  options: {
    // `pnpm check` runs TypeScript separately.
    typeCheck: false,
  },
  overrides: [
    {
      // Pre-existing experiment code that is outside this change; keep the
      // preset strict for new files while these are migrated incrementally.
      files: [
        "src/worker.ts",
        "src/guest.ts",
        "src/websocket.ts",
        "src/workerd-clock.ts",
        "scripts/**",
      ],
      rules: {
        "curly": "off",
        "import/consistent-type-specifier-style": "off",
        "import/no-namespace": "off",
        "no-promise-executor-return": "off",
        "quality/no-array-filter-map": "off",
        "quality/no-chained-type-assertions": "off",
        "typescript/array-type": "off",
        "typescript/no-non-null-assertion": "off",
        "typescript/no-unsafe-argument": "off",
        "typescript/no-unsafe-assignment": "off",
        "typescript/no-unsafe-call": "off",
        "typescript/no-unsafe-member-access": "off",
        "typescript/no-unsafe-type-assertion": "off",
        "typescript/use-unknown-in-catch-callback-variable": "off",
        "unicorn/catch-error-name": "off",
        "unicorn/numeric-separators-style": "off",
        "unicorn/prefer-native-coercion-functions": "off",
      },
    },
    {
      // The Worker and probe scripts intentionally log errors and diagnostics.
      files: ["src/worker.ts", "scripts/**"],
      rules: {
        "no-console": "off",
      },
    },
  ],
});
