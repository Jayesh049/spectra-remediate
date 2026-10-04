/**
 * Reading MITRE's CWE catalogue (cwec_vX.Y.xml) into plain entries (Remediate search, 4 Oct 2026).
 *
 * The file is streamed through a SAX parser rather than built into a tree: it is 18 MB, and only a
 * few parts of each entry matter here: the name and description, the words people use for it, where
 * it sits in the tree, the languages it applies to, and how to mitigate it. Text that MITRE writes as
 * XHTML (paragraphs, lists) is kept as paragraphs separated by blank lines.
 */
import { SaxesParser, type SaxesTagPlain } from 'saxes';

export type CatalogueKind = 'weakness' | 'category';

export interface Mitigation {
  phases: string[];
  strategy: string | null;
  description: string;
  effectiveness: string | null;
}

export interface Consequence {
  scopes: string[];
  impacts: string[];
}

export interface TaxonomyMapping {
  taxonomy: string;
  entryId: string | null;
  entryName: string | null;
}

export interface CweEntry {
  /** "CWE-89" */
  id: string;
  cweId: number;
  kind: CatalogueKind;
  name: string;
  /** Pillar, Class, Base, Variant or Compound for a weakness; null for a category. */
  abstraction: string | null;
  status: string;
  description: string;
  extendedDescription: string;
  /** MITRE's own alternate terms, such as "SQLi". */
  alternateTerms: string[];
  /** Parents in the research view (CWE-1000), or any parent when that view names none. */
  parents: number[];
  /** For a category: the entries it groups. */
  members: number[];
  languages: string[];
  mitigations: Mitigation[];
  consequences: Consequence[];
  taxonomy: TaxonomyMapping[];
  /** CVE ids MITRE lists as observed examples. */
  observedCves: string[];
  /** Mapping_Notes Usage: Allowed, Allowed-with-Review, Discouraged or Prohibited. */
  usage: string | null;
}

export interface CweCatalogue {
  version: string;
  date: string | null;
  entries: CweEntry[];
}

/** XHTML elements that start a new paragraph or list item in MITRE's descriptions. */
const BLOCK = /^xhtml:(p|div|br|li|ul|ol|table|tr)$/;
const BREAK = '\u0000';

/** Collapse the text of a mixed-content element into paragraphs. */
function paragraphs(raw: string): string {
  return raw
    .split(BREAK)
    .map((part) => part.replace(/\s+/g, ' ').trim())
    .filter(Boolean)
    .join('\n\n');
}

const RESEARCH_VIEW = '1000';

interface Building {
  entry: CweEntry;
  anyParents: number[];
}

export function parseCweXml(xml: string): CweCatalogue {
  const parser = new SaxesParser({ xmlns: false });
  const stack: string[] = [];
  const entries: CweEntry[] = [];
  let version = '';
  let date: string | null = null;

  let current: Building | null = null;
  // The text being collected, and where it goes when its element closes.
  let text: string[] | null = null;
  let mitigation: Mitigation | null = null;
  let consequence: Consequence | null = null;
  let taxonomy: TaxonomyMapping | null = null;

  const under = (...path: string[]) => {
    // True when the innermost elements, after the entry itself, match the given path.
    const at = stack.length - path.length;
    if (at < 1) return false;
    return path.every((name, i) => stack[at + i] === name);
  };
  const startText = () => {
    text = [];
  };
  const takeText = (mixed: boolean): string => {
    const value = (text ?? []).join('');
    text = null;
    return mixed ? paragraphs(value) : value.replace(/\s+/g, ' ').trim();
  };

  parser.on('opentag', (tag: SaxesTagPlain) => {
    const name = tag.name;
    const attr = (key: string) => (tag.attributes[key] as string | undefined) ?? null;
    stack.push(name);

    if (name === 'Weakness_Catalog') {
      version = attr('Version') ?? '';
      date = attr('Date');
      return;
    }
    if ((name === 'Weakness' || name === 'Category') && stack.length === 3) {
      const cweId = Number(attr('ID'));
      current = {
        anyParents: [],
        entry: {
          id: `CWE-${cweId}`,
          cweId,
          kind: name === 'Weakness' ? 'weakness' : 'category',
          name: attr('Name') ?? '',
          abstraction: attr('Abstraction'),
          status: attr('Status') ?? 'Unknown',
          description: '',
          extendedDescription: '',
          alternateTerms: [],
          parents: [],
          members: [],
          languages: [],
          mitigations: [],
          consequences: [],
          taxonomy: [],
          observedCves: [],
          usage: null,
        },
      };
      return;
    }
    if (!current) return;
    const entry = current.entry;

    if (BLOCK.test(name) && text) {
      text.push(BREAK);
      if (name === 'xhtml:li') text.push('- ');
      return;
    }

    // Entry-level text: the description (Summary for a category) and the extended description.
    if (stack.length === 4 && (name === 'Description' || name === 'Summary' || name === 'Extended_Description')) return startText();

    if (name === 'Related_Weakness' && attr('Nature') === 'ChildOf') {
      const parent = Number(attr('CWE_ID'));
      if (Number.isFinite(parent)) {
        current.anyParents.push(parent);
        if (attr('View_ID') === RESEARCH_VIEW) entry.parents.push(parent);
      }
      return;
    }
    if (name === 'Has_Member') {
      const member = Number(attr('CWE_ID'));
      if (Number.isFinite(member)) entry.members.push(member);
      return;
    }
    if (name === 'Language' && under('Applicable_Platforms', 'Language')) {
      const language = attr('Name') ?? attr('Class');
      if (language && !entry.languages.includes(language)) entry.languages.push(language);
      return;
    }
    if (name === 'Term' && under('Alternate_Terms', 'Alternate_Term', 'Term')) return startText();

    if (name === 'Mitigation' && under('Potential_Mitigations', 'Mitigation')) {
      mitigation = { phases: [], strategy: null, description: '', effectiveness: null };
      return;
    }
    if (mitigation && (name === 'Phase' || name === 'Strategy' || name === 'Description' || name === 'Effectiveness') && under('Mitigation', name)) return startText();

    if (name === 'Consequence' && under('Common_Consequences', 'Consequence')) {
      consequence = { scopes: [], impacts: [] };
      return;
    }
    if (consequence && (name === 'Scope' || name === 'Impact') && under('Consequence', name)) return startText();

    if (name === 'Reference' && under('Observed_Examples', 'Observed_Example', 'Reference')) return startText();

    if (name === 'Taxonomy_Mapping' && under('Taxonomy_Mappings', 'Taxonomy_Mapping')) {
      taxonomy = { taxonomy: attr('Taxonomy_Name') ?? '', entryId: null, entryName: null };
      return;
    }
    if (taxonomy && (name === 'Entry_ID' || name === 'Entry_Name') && under('Taxonomy_Mapping', name)) return startText();

    if (name === 'Usage' && under('Mapping_Notes', 'Usage')) return startText();
  });

  parser.on('text', (value: string) => {
    if (text) text.push(value);
  });

  parser.on('closetag', (tag: SaxesTagPlain) => {
    const name = tag.name;
    try {
      if (!current) return;
      const entry = current.entry;

      if ((name === 'Weakness' || name === 'Category') && stack.length === 3) {
        if (!entry.parents.length) entry.parents = [...new Set(current.anyParents)];
        entries.push(entry);
        current = null;
        return;
      }
      if (!text) {
        if (name === 'Mitigation' && mitigation) {
          entry.mitigations.push(mitigation);
          mitigation = null;
        } else if (name === 'Consequence' && consequence) {
          entry.consequences.push(consequence);
          consequence = null;
        } else if (name === 'Taxonomy_Mapping' && taxonomy) {
          entry.taxonomy.push(taxonomy);
          taxonomy = null;
        }
        return;
      }

      if (stack.length === 4 && (name === 'Description' || name === 'Summary')) entry.description = takeText(true);
      else if (stack.length === 4 && name === 'Extended_Description') entry.extendedDescription = takeText(true);
      else if (name === 'Term') {
        const term = takeText(false);
        if (term && !entry.alternateTerms.includes(term)) entry.alternateTerms.push(term);
      } else if (mitigation && name === 'Phase') mitigation.phases.push(takeText(false));
      else if (mitigation && name === 'Strategy') mitigation.strategy = takeText(false) || null;
      else if (mitigation && name === 'Description') mitigation.description = takeText(true);
      else if (mitigation && name === 'Effectiveness') mitigation.effectiveness = takeText(false) || null;
      else if (consequence && name === 'Scope') consequence.scopes.push(takeText(false));
      else if (consequence && name === 'Impact') consequence.impacts.push(takeText(false));
      else if (name === 'Reference') {
        const ref = takeText(false);
        if (/^CVE-\d{4}-\d+$/.test(ref) && !entry.observedCves.includes(ref)) entry.observedCves.push(ref);
      } else if (taxonomy && name === 'Entry_ID') taxonomy.entryId = takeText(false) || null;
      else if (taxonomy && name === 'Entry_Name') taxonomy.entryName = takeText(false) || null;
      else if (name === 'Usage') entry.usage = takeText(false) || null;
    } finally {
      stack.pop();
    }
  });

  parser.write(xml).close();
  if (!version) throw new Error('not a CWE catalogue: no Weakness_Catalog element with a Version');
  entries.sort((a, b) => a.cweId - b.cweId);
  return { version, date, entries };
}
