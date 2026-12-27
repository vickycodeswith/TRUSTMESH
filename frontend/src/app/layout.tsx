import type { Metadata } from "next";
import { AuthProvider } from "@/components/auth-context";
import { AppShell } from "@/components/app-shell";
import "./globals.css";

export const metadata: Metadata = {
  title: "TRUSTMESH — Verifiable Multi-Agent Trust Network",
  description:
    "Canonical A2A v1.0.1 multi-agent trust network, orchestration console, and live attack simulator.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <AuthProvider>
          <AppShell>{children}</AppShell>
        </AuthProvider>
      </body>
    </html>
  );
}
