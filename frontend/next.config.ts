import type { NextConfig } from "next";

const API = process.env.CS_API_URL ?? "http://127.0.0.1:8000";

// The Content-Security-Policy header (per-request nonce) is set in src/proxy.ts (K1). Static headers stay here.
const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API}/api/:path*` }];
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
        ],
      },
    ];
  },
};

export default nextConfig;
