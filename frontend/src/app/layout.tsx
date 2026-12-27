import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "TRUSTMESH — Verifiable Multi-Agent Trust Network",
  description:
    "M0 development foundation for TRUSTMESH (canonical A2A v1.0.1, Go, SQLite, Next.js 15).",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
