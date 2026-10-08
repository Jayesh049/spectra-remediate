/**
 * Small, careful edits to an XML configuration file (5 Oct 2026).
 *
 * The fixes for a missing protection add an element or an attribute; they never rewrite what is
 * there. Everything here works on the file's active text: a section inside an XML comment is not a
 * section, so a commented-out <httpProtocol> is never edited and never counted as present. New lines
 * take the file's own line ending and indentation, so a fixed web.config reads like the original.
 */
import type { Edit } from '../types';

/** XML with every comment blanked out, character for character, so offsets and lines stay true. */
export function activeXml(xml: string): string {
  return xml.replace(/<!--[\s\S]*?(?:-->|$)/g, (comment) => comment.replace(/[^\n]/g, ' '));
}

export interface XmlElement {
  name: string;
  /** Offset of "<". */
  start: number;
  /** Offset just after the start tag's ">". */
  openEnd: number;
  /** Offset of the end tag's "<", or openEnd for a self-closing element. */
  closeStart: number;
  /** Offset just after the end tag (or the self-closing tag). */
  end: number;
  selfClosing: boolean;
  /** The start tag's text. */
  tag: string;
}

/**
 * The first active element with this name inside [from, to). Elements of one name do not nest in a
 * configuration file, so the first end tag after the start tag closes it.
 */
export function findElement(xml: string, name: string, from = 0, to = xml.length): XmlElement | null {
  const active = activeXml(xml);
  const escaped = name.replace(/\./g, '\\.');
  const open = new RegExp(`<${escaped}(?=[\\s/>])[^>]*?(\\/?)>`, 'gi');
  open.lastIndex = from;
  const m = open.exec(active);
  if (!m || m.index >= to) return null;
  const openEnd = m.index + m[0].length;
  if (m[1] === '/') {
    return { name, start: m.index, openEnd, closeStart: openEnd, end: openEnd, selfClosing: true, tag: xml.slice(m.index, openEnd) };
  }
  const close = new RegExp(`</${escaped}\\s*>`, 'gi');
  close.lastIndex = openEnd;
  const c = close.exec(active);
  if (!c || c.index > to) return null;
  return { name, start: m.index, openEnd, closeStart: c.index, end: c.index + c[0].length, selfClosing: false, tag: xml.slice(m.index, openEnd) };
}

/** Every active element with this name inside the parent's body. */
export function childElements(xml: string, parent: XmlElement, name: string): XmlElement[] {
  const out: XmlElement[] = [];
  let at = parent.openEnd;
  for (;;) {
    const child = findElement(xml, name, at, parent.closeStart);
    if (!child) return out;
    out.push(child);
    at = child.end;
  }
}

export function attributeOf(tag: string, name: string): string | null {
  const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i').exec(tag);
  return m ? m[1] ?? m[2] : null;
}

export function eolOf(text: string): string {
  return text.includes('\r\n') ? '\r\n' : '\n';
}

/** The file's indentation step: a tab, or the smallest run of spaces that starts an indented line. */
export function indentUnit(text: string): string {
  if (/^\t+</m.test(text)) return '\t';
  let unit = Infinity;
  for (const m of text.matchAll(/^( +)</gm)) unit = Math.min(unit, m[1].length);
  return ' '.repeat(Number.isFinite(unit) ? unit : 2);
}

/** The spaces or tabs before the element's start tag on its line. */
export function indentAt(text: string, offset: number): string {
  const lineStart = text.lastIndexOf('\n', offset - 1) + 1;
  return /^[ \t]*/.exec(text.slice(lineStart, offset))![0];
}

/**
 * Insert `lines` (already indented relative to the parent's children) as the last children of the
 * parent. A self-closing parent is opened ("<a />" becomes "<a>...</a>"); a parent written on one
 * line gets its children on lines of their own.
 */
export function insertChildren(xml: string, parent: XmlElement, lines: readonly string[]): Edit[] {
  const eol = eolOf(xml);
  const unit = indentUnit(xml);
  const outer = indentAt(xml, parent.start);
  const inner = outer + unit;
  const body = lines.map((l) => `${inner}${l}`).join(eol);
  if (parent.selfClosing) {
    const opened = parent.tag.replace(/\s*\/>$/, '>');
    return [{ start: parent.start, end: parent.end, text: `${opened}${eol}${body}${eol}${outer}</${parent.name}>` }];
  }
  const lineStart = xml.lastIndexOf('\n', parent.closeStart - 1) + 1;
  const closeOnOwnLine = /^[ \t]*$/.test(xml.slice(lineStart, parent.closeStart));
  if (closeOnOwnLine) return [{ start: lineStart, end: lineStart, text: `${body}${eol}` }];
  return [{ start: parent.closeStart, end: parent.closeStart, text: `${eol}${body}${eol}${outer}` }];
}

/** Add an attribute to an element's start tag, or change its value when it is there already. */
export function setAttribute(xml: string, element: XmlElement, name: string, value: string): Edit {
  const existing = new RegExp(`(\\s${name}\\s*=\\s*)(?:"([^"]*)"|'([^']*)')`, 'i').exec(element.tag);
  if (existing) {
    const valueStart = element.start + existing.index + existing[1].length + 1;
    const old = existing[2] ?? existing[3] ?? '';
    return { start: valueStart, end: valueStart + old.length, text: value };
  }
  const closing = /\s*\/?>$/.exec(element.tag)!;
  const at = element.start + closing.index;
  return { start: at, end: at, text: ` ${name}="${value}"` };
}

/** Escape a value for an XML attribute in double quotes. */
export function xmlAttr(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/**
 * The innermost of these nested sections that exists, and the markup still needed under it.
 * `path` is outermost first, for example ['configuration', 'system.webServer', 'httpProtocol',
 * 'customHeaders']. The answer says where to insert and which wrapper elements to create.
 */
export function deepestSection(xml: string, path: readonly string[]): { parent: XmlElement; missing: string[] } | null {
  const root = findElement(xml, path[0]);
  if (!root) return null;
  let parent: XmlElement = root;
  for (let i = 1; i < path.length; i += 1) {
    const child: XmlElement | null = parent.selfClosing ? null : findElement(xml, path[i], parent.openEnd, parent.closeStart);
    if (!child) return { parent, missing: path.slice(i) };
    parent = child;
  }
  return { parent, missing: [] };
}

/**
 * Lines for `leaf` wrapped in the missing sections, each nested one step deeper.
 * wrap(['httpProtocol', 'customHeaders'], ['<remove name="X" />'], '  ') gives the five lines of
 * <httpProtocol><customHeaders>...</customHeaders></httpProtocol>.
 */
export function wrap(missing: readonly string[], leaf: readonly string[], unit: string): string[] {
  let lines = [...leaf];
  for (const name of [...missing].reverse()) lines = [`<${name}>`, ...lines.map((l) => `${unit}${l}`), `</${name}>`];
  return lines;
}
