import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";

export const metadata: Metadata = { title: "pqc-vault in Next.js" };

export default async function RootLayout({ children }: { children: ReactNode }) {
  // The policy carries a nonce that changes with every request (proxy.ts), so
  // pages are rendered per request: a page built once would carry a stale one.
  await connection();
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
