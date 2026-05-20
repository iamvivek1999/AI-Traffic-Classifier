import type { Metadata } from "next";
import { Inter } from "next/font/google";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  weight: ["300", "400", "500", "600", "700", "800"],
  variable: "--font-inter",
  display: "swap",
});

export const metadata: Metadata = {
  title: "AI Traffic Classifier — Real-time Network Threat Detection",
  description:
    "Machine-learning powered network traffic classifier with live monitoring, " +
    "batch prediction, and model performance analytics.",
  keywords: ["network security", "intrusion detection", "AI", "traffic classifier", "IDS"],
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={inter.variable}>
      <body suppressHydrationWarning>{children}</body>
    </html>
  );
}
