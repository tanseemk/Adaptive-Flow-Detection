import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = { title: "Profile Archive — Scientific integrity workbench", description: "Local-first synthetic scientific archive validation and integrity inspection." };
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
