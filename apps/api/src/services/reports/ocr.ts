/**
 * Reading the text in a tester's screenshot, on this computer (5 Oct 2026).
 *
 * tesseract.js runs the OCR engine as WebAssembly in a worker thread. The English language data is
 * read from the installed package, checked against the sha256 in data/ocr.lock.json, and handed to
 * the engine as bytes, so the engine never fetches anything and nothing is cached to disk. A
 * screenshot never leaves the machine.
 *
 * What comes back is a suggestion: OCR misreads small fonts, so the console shows the text and the
 * request it seems to contain, and the person confirms or corrects it before it is used.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { REDACTED } from './requestParse';

export interface OcrResult {
  text: string;
  /** The engine's own confidence, 0 to 100. */
  confidence: number;
}

/** The seam the routes depend on, so tests can stand in an engine without the WebAssembly. */
export interface OcrEngine {
  read(image: Buffer): Promise<OcrResult>;
}

export class OcrUnavailable extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OcrUnavailable';
  }
}

export const OCR_TIME_LIMIT_MS = 30_000;

interface OcrLock {
  package: string;
  version: string;
  file: string;
  bytes: number;
  sha256: string;
}

function repoRoot(): string {
  // apps/api/src/services/reports -> repository root
  return path.resolve(__dirname, '../../../../..');
}

/**
 * The folder holding the pinned English data, after checking the file against the lock, or the reason
 * it cannot be used. The engine is pointed at this local folder, so it reads the file from disk and
 * never fetches one.
 */
export function languageDir(root = repoRoot()): string {
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'data', 'ocr.lock.json'), 'utf8')) as OcrLock;
  let packageDir: string;
  try {
    packageDir = path.dirname(require.resolve(`${lock.package}/package.json`));
  } catch {
    throw new OcrUnavailable(`OCR is not installed on this computer: the package ${lock.package} is missing.`);
  }
  const file = path.join(packageDir, lock.file);
  if (!fs.existsSync(file)) throw new OcrUnavailable(`OCR is not installed on this computer: ${lock.package}/${lock.file} is missing.`);
  const sha = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  if (sha !== lock.sha256) throw new OcrUnavailable(`The OCR language data does not match data/ocr.lock.json (sha256 ${sha}), so it is not used.`);
  if (!/^eng\.traineddata\.gz$/.test(path.basename(file))) throw new OcrUnavailable(`data/ocr.lock.json names ${lock.file}; the engine expects eng.traineddata.gz.`);
  return path.dirname(file);
}

type TesseractWorker = { recognize(image: Buffer): Promise<{ data: { text: string; confidence: number } }>; terminate(): Promise<unknown> };

/**
 * One worker, reused, reading one image at a time. A read that runs past the time limit ends the
 * worker; the next read starts a fresh one.
 */
export class TesseractEngine implements OcrEngine {
  private worker: Promise<TesseractWorker> | null = null;
  private queue: Promise<unknown> = Promise.resolve();

  private start(): Promise<TesseractWorker> {
    if (!this.worker) {
      this.worker = (async () => {
        const langPath = languageDir();
        let tesseract: { createWorker: (langs: string, oem?: number, options?: Record<string, unknown>) => Promise<TesseractWorker> };
        try {
          tesseract = require('tesseract.js');
        } catch {
          throw new OcrUnavailable('OCR is not installed on this computer: the package tesseract.js is missing.');
        }
        // OEM 1 is the LSTM engine the data was trained for. A local langPath is read from disk, never
        // fetched; cacheMethod "none" writes nothing.
        return tesseract.createWorker('eng', 1, { langPath, gzip: true, cacheMethod: 'none', logger: () => undefined, errorHandler: () => undefined });
      })();
      this.worker.catch(() => {
        this.worker = null;
      });
    }
    return this.worker;
  }

  read(image: Buffer): Promise<OcrResult> {
    const run = this.queue.then(async () => {
      const worker = await this.start();
      let timer: NodeJS.Timeout | undefined;
      try {
        const result = await Promise.race([
          worker.recognize(image),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error(`Reading the screenshot took longer than ${OCR_TIME_LIMIT_MS / 1000} s and was stopped.`)), OCR_TIME_LIMIT_MS);
          }),
        ]);
        return { text: result.data.text ?? '', confidence: Math.round(Number(result.data.confidence ?? 0) * 100) / 100 };
      } catch (error) {
        await this.stop();
        throw error;
      } finally {
        if (timer) clearTimeout(timer);
      }
    });
    this.queue = run.catch(() => undefined);
    return run;
  }

  async stop(): Promise<void> {
    const worker = this.worker;
    this.worker = null;
    if (worker) await worker.then((w) => w.terminate()).catch(() => undefined);
  }
}

let shared: OcrEngine | null = null;

export function getOcrEngine(): OcrEngine {
  shared ??= new TesseractEngine();
  return shared;
}

/** For tests: put another engine in place of the WebAssembly one. */
export function setOcrEngine(engine: OcrEngine | null): void {
  shared = engine;
}

// ---- what the text seems to say -----------------------------------------------------------------------

export interface OcrReading {
  /** The OCR text with credential values taken out. */
  text: string;
  request: { method: string; path: string } | null;
  host: string | null;
  /** Request headers the screenshot seems to show, values of credentials redacted. */
  requestHeaders: Array<{ name: string; value: string }>;
  response: { status: number; reason: string } | null;
  /** Response headers the screenshot seems to show. */
  responseHeaders: Array<{ name: string; value: string }>;
  /** Telling phrases, such as an ASP.NET error page title. */
  signs: string[];
  /** The request written as raw HTTP, for the person to check, or null when no request line was read. */
  suggestedRequest: string | null;
}

// OCR misreads the H of "HTTP" as W or N in small fonts ("GET / WTTP/1.1"), so those are accepted.
const PROTOCOL = '[HWN]TT?P\\/[12](?:\\.[01])?';
const REQUEST_LINE = new RegExp(`\\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|TRACK)\\s+(\\/\\S*|https?:\\/\\/\\S+)\\s+${PROTOCOL}`);
const STATUS_LINE = new RegExp(`\\b${PROTOCOL}\\s+(\\d{3})\\b\\s*([A-Za-z][A-Za-z -]{0,40})?`);
const HEADER_LINE = /^\s*(?:\d{1,3}\s+)?([A-Za-z][A-Za-z0-9-]{1,60})\s*:\s*(.+?)\s*$/;
const REQUEST_ONLY = new Set(['host', 'user-agent', 'accept', 'accept-encoding', 'accept-language', 'connection', 'cookie', 'authorization', 'postman-token', 'origin', 'referer', 'content-length', 'content-type', 'upgrade-insecure-requests', 'cache-control']);
const RESPONSE_ONLY = new Set(['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'set-cookie', 'date', 'etag', 'last-modified', 'allow', 'strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'x-xss-protection', 'referrer-policy', 'permissions-policy', 'access-control-allow-origin', 'access-control-allow-credentials', 'access-control-allow-methods', 'keep-alive', 'accept-ranges', 'x-permitted-cross-domain-policies']);
const SECRET_HEADER = /^(cookie|set-cookie|authorization|proxy-authorization|postman-token)$|token|secret|passw|session|api[-_]?key/i;
const SIGNS: Array<[RegExp, string]> = [
  [/Server Error in '\/?' Application/i, "ASP.NET error page (Server Error in '/' Application)"],
  [/Runtime Error/i, 'Runtime Error page'],
  [/customErrors/i, 'mentions customErrors'],
  [/Stack Trace/i, 'stack trace shown'],
  [/Method Not Allowed/i, '405 Method Not Allowed'],
  // OCR often reads "IIS" as "115" or "11S" in a small font.
  [/Microsoft-[I1l][I1l][S5]\/?[\d.]*/i, 'Server header names IIS'],
  [/ASP\.NET Version/i, 'ASP.NET version shown'],
];

/**
 * Burp shows the request and the response side by side, each line numbered. OCR reads a row across
 * both panes ("4 Postman-Token: ... 4 Server: ..."), so a row that carries the same line number
 * twice is split into its request half and its response half.
 */
function panes(raw: string): Array<{ text: string; pane: 'request' | 'response' | null }> {
  const out: Array<{ text: string; pane: 'request' | 'response' | null }> = [];
  for (const line of raw.split(/\r?\n/)) {
    // The same number twice; or, when OCR misread one of the numbers, a second number followed by
    // something only a pane line starts with: a header name or a status line.
    const both =
      /^\s*(\d{1,3})\s+(.+?)\s+\1\s+(.+)$/.exec(line) ??
      /^\s*(\d{1,3})\s+(.+?)\s+\d{1,3}\s+((?:[A-Za-z][A-Za-z0-9-]{1,60}\s*:|[HWN]TT?P\/).*)$/.exec(line);
    if (both) {
      out.push({ text: both[2], pane: 'request' }, { text: both[3], pane: 'response' });
    } else {
      out.push({ text: line.replace(/^\s*\d{1,3}\s+(?=\S)/, ''), pane: null });
    }
  }
  return out;
}

/** Pick out the request, the response and the telling phrases from OCR text. */
export function readOcrText(raw: string): OcrReading {
  const requestHeaders: OcrReading['requestHeaders'] = [];
  const responseHeaders: OcrReading['responseHeaders'] = [];
  let request: OcrReading['request'] = null;
  let response: OcrReading['response'] = null;
  const redactedLines: string[] = [];
  const add = (list: OcrReading['requestHeaders'], name: string, value: string) => {
    if (!list.some((h) => h.name.toLowerCase() === name.toLowerCase())) list.push({ name, value });
  };

  for (const { text, pane } of panes(raw)) {
    const req = REQUEST_LINE.exec(text);
    if (req && !request) request = { method: req[1], path: req[2] };
    const status = req ? null : STATUS_LINE.exec(text);
    if (status && !response) response = { status: Number(status[1]), reason: (status[2] ?? '').trim() };

    const header = req || status ? null : HEADER_LINE.exec(text);
    if (!header) {
      redactedLines.push(text);
      continue;
    }
    const name = header[1];
    const lower = name.toLowerCase();
    const secret = SECRET_HEADER.test(lower);
    const value = secret ? REDACTED : header[2];
    // A split row says which pane it came from; otherwise the header's name decides.
    const side = pane ?? (REQUEST_ONLY.has(lower) || secret ? 'request' : RESPONSE_ONLY.has(lower) ? 'response' : null);
    if (side === 'request') add(requestHeaders, name, value);
    else if (side === 'response') add(responseHeaders, name, value);
    redactedLines.push(secret ? text.replace(header[2], REDACTED) : text);
  }

  // OCR sometimes breaks a host name at a dot ("example. test"); a host never holds spaces.
  const hostHeader = requestHeaders.find((h) => h.name.toLowerCase() === 'host');
  if (hostHeader) hostHeader.value = hostHeader.value.replace(/\s*\.\s*/g, '.').replace(/\s+/g, '');
  const host = hostHeader?.value ?? null;
  const signs = SIGNS.filter(([re]) => re.test(raw)).map(([, label]) => label);
  const suggestedRequest = request
    ? [`${request.method} ${request.path} HTTP/1.1`, ...requestHeaders.map((h) => `${h.name}: ${h.value}`)].join('\n')
    : null;
  return { text: redactedLines.join('\n'), request, host, requestHeaders, response, responseHeaders, signs, suggestedRequest };
}
