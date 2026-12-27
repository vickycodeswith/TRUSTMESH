import type { NextConfig } from "next";

const hubUrl = process.env.TM_HUB_URL || "http://127.0.0.1:8080";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  async rewrites() {
    return [
      {
        source: "/tm/v1/:path*",
        destination: `${hubUrl}/tm/v1/:path*`,
      },
      {
        source: "/a2a/:path*",
        destination: `${hubUrl}/a2a/:path*`,
      },
    ];
  },
  async headers() {
    return [
      {
        source: "/(.*)",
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
