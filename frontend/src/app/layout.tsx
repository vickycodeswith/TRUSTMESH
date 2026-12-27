import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "TRUSTMESH — Verifiable Multi-Agent Trust Network",
  description:
    "Canonical A2A v1.0.1 multi-agent trust network and orchestration console.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <header className="border-b border-slate-800/80 bg-slate-950/80 backdrop-blur">
          <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-3">
            <Link href="/" className="flex items-center gap-2 text-sm font-semibold tracking-wide text-white">
              <span className="inline-block h-2 w-2 rounded-full bg-emerald-400" />
              TRUSTMESH
            </Link>
            <nav className="flex items-center gap-4 text-xs font-medium text-slate-300">
              <Link href="/" className="hover:text-white">
                Overview
              </Link>
              <Link href="/workflows" className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 hover:border-sky-500/60 hover:text-white">
                Orchestration
              </Link>
              <Link href="/security" className="rounded border border-rose-500/40 bg-rose-950/30 px-2.5 py-1 text-rose-200 hover:border-rose-400/70 hover:text-white">
                Security &amp; Simulator
              </Link>
            </nav>
          </div>
        </header>
        {children}
      </body>
    </html>
  );
}
