import localFont from "next/font/local";

export { GeistSans } from "geist/font/sans";

// Bundled from @fontsource-variable/jetbrains-mono (OFL-1.1); no network at build.
export const JetBrainsMono = localFont({
  src: "../../node_modules/@fontsource-variable/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2",
  variable: "--font-jetbrains",
  weight: "100 800",
  display: "swap",
});
