import type { Metadata } from 'next';
import './globals.css';
import './remediation.css';
// Loaded last on purpose: the console layer spends the sampled tokens and overrides what came before.
import './console.css';
import { Shell } from '@/components/Shell';

export const metadata: Metadata = {
  title: 'SPECTRA Remediate',
  description: 'AI Security — detect, fix, verify',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <head>
        {/* The same three faces the marketing page uses, so the product does not feel like a different company. */}
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="" />
        <link
          href="https://fonts.googleapis.com/css2?family=Saira:wght@200;300;400;600&family=Manrope:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap"
          rel="stylesheet"
        />
      </head>
      <body>
        <Shell>{children}</Shell>
      </body>
    </html>
  );
}
