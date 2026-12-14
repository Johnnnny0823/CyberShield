// Writes the nginx add_header snippet from security-headers.mjs so the container and `vite preview`
// (E2E) send identical headers. Run at image build time (Dockerfile); usage: node scripts/gen-nginx-headers.mjs <out>
import { writeFileSync } from "node:fs";
import { SECURITY_HEADERS } from "../security-headers.mjs";

const lines = ["# Generated from security-headers.mjs at image build time."];
for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
  if (value.includes('"')) throw new Error(`header ${name} must not contain a double quote`);
  lines.push(`add_header ${name} "${value}" always;`);
}
writeFileSync(process.argv[2], lines.join("\n") + "\n");
