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
        {/* Critical shell: survives Next HMR /_next CSS chunk 404 so Built chips are not glued to labels. */}
        <style
          dangerouslySetInnerHTML={{
            __html: `
html,body{margin:0;padding:0;background:#101010;color:#f2ebe3;font-family:Manrope,system-ui,sans-serif}
.shell{display:grid;grid-template-columns:240px 1fr;min-height:100vh}
.topbar{display:flex;flex-direction:column;gap:12px;padding:16px 14px;border-right:1px solid #2a2a2a;background:#141414;position:sticky;top:0;height:100vh;overflow:auto}
.nav{display:flex;flex-direction:column;gap:2px}
.nav-group{font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:#8a8278;margin:10px 8px 4px}
.nav a{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;border-radius:6px;color:#cfc6ba;text-decoration:none}
.nav-phase{font-size:9px;letter-spacing:.04em;text-transform:uppercase;padding:2px 6px;border:1px solid #3a4a3c;border-radius:999px;color:#8fbf96;white-space:nowrap;flex-shrink:0}
.main,.content{padding:20px 24px}
@media (max-width:1000px){.shell{grid-template-columns:1fr}.topbar{position:relative;height:auto;border-right:0;border-bottom:1px solid #2a2a2a}}
`,
          }}
        />
      </head>
      <body>
        <Shell>{children}</Shell>
      </body>
    </html>
  );
}
