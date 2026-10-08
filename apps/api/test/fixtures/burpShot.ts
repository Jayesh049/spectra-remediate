/**
 * A screenshot shaped like Burp's request and response panes, drawn at run time (5 Oct 2026).
 *
 * The OCR tests need a picture of a request; a real one from an audit would carry real cookies, so
 * one is drawn here instead from made-up values, with the installed Chrome the e2e tests use.
 */
import { chromium } from 'playwright';

export interface ShotInput {
  request: string[];
  response: string[];
}

const escapeHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function pane(title: string, lines: string[]): string {
  const rows = lines.map((l, i) => `<div><span class="n">${i + 1}</span>${escapeHtml(l)}</div>`).join('');
  return `<section><h2>${title}</h2><div class="tabs">Pretty Raw Hex</div><pre>${rows}</pre></section>`;
}

/** A PNG of the two panes, or null when no Chrome is installed to draw it. */
export async function burpShot(input: ShotInput): Promise<Buffer | null> {
  let browser;
  try {
    browser = await chromium.launch({ channel: 'chrome', headless: true });
  } catch {
    return null;
  }
  try {
    const page = await browser.newPage({ viewport: { width: 1400, height: 420 }, deviceScaleFactor: 1 });
    await page.setContent(`<!doctype html><html><head><style>
      body { margin: 0; font-family: Arial, sans-serif; background: #fff; color: #111; display: flex; gap: 0; }
      section { flex: 1; border: 1px solid #bbb; padding: 8px 10px; }
      h2 { font-size: 15px; margin: 0 0 4px; }
      .tabs { font-size: 12px; color: #555; margin-bottom: 6px; }
      pre { font-family: Consolas, 'Courier New', monospace; font-size: 14px; line-height: 1.45; margin: 0; white-space: pre; }
      .n { display: inline-block; width: 26px; color: #888; }
    </style></head><body>${pane('Request', input.request)}${pane('Response', input.response)}</body></html>`);
    return await page.screenshot({ type: 'png', fullPage: true });
  } finally {
    await browser.close();
  }
}
