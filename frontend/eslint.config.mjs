import { defineConfig, globalIgnores } from "eslint/config";
import jsxA11y from "eslint-plugin-jsx-a11y";
import react from "eslint-plugin-react";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

// Same rule families eslint-config-next enabled before the Vite migration (ADR-046), minus the
// Next.js-specific @next/next rules: TypeScript, React, React Hooks (incl. React Compiler rules) and the
// jsx-a11y subset.
export default defineConfig([
  globalIgnores([".next/**", "dist/**", "test-results/**", "test-output/**", "playwright-report/**"]),
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx,mjs}"],
    ...react.configs.flat.recommended,
    settings: { react: { version: "detect" } },
    rules: { ...react.configs.flat.recommended.rules, "react/react-in-jsx-scope": "off", "react/prop-types": "off" },
  },
  reactHooks.configs.flat.recommended,
  {
    plugins: { "jsx-a11y": jsxA11y },
    rules: {
      "jsx-a11y/alt-text": "warn",
      "jsx-a11y/aria-props": "warn",
      "jsx-a11y/aria-proptypes": "warn",
      "jsx-a11y/aria-unsupported-elements": "warn",
      "jsx-a11y/role-has-required-aria-props": "warn",
      "jsx-a11y/role-supports-aria-props": "warn",
    },
  },
]);
