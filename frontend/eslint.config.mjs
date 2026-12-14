import { defineConfig, globalIgnores } from "eslint/config";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

// ESLint runs only the React Hooks rules, including the React Compiler rules (refs, purity, immutability,
// set-state-in-effect, …): Oxlint re-implements these with different results (ENGINEERING_MODERNIZATION §3.1),
// so the reference implementation stays. Every other rule (TypeScript, React, jsx-a11y, import) runs in
// Oxlint (.oxlintrc.json), ADR-046.
export default defineConfig([
  globalIgnores([".next/**", "dist/**", "test-results/**", "test-output/**", "playwright-report/**"]),
  { files: ["**/*.{ts,tsx}"], languageOptions: { parser: tseslint.parser } },
  reactHooks.configs.flat.recommended,
]);
