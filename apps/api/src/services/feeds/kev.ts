/**
 * The CISA Known Exploited Vulnerabilities catalogue (Phase 2, WP-2.3): CVEs with confirmed
 * exploitation in the wild. Being on this list is the strongest threat signal the risk engine has.
 *
 * Only the fields the engine and the reasons use are required; anything else CISA adds is ignored.
 */
import { z } from 'zod';

const DAY = /^\d{4}-\d{2}-\d{2}$/;

const KevEntrySchema = z
  .object({
    cveID: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
    dateAdded: z.string().regex(DAY),
    dueDate: z.string().regex(DAY).optional().nullable(),
    knownRansomwareCampaignUse: z.string().optional().nullable(),
    vendorProject: z.string().optional().nullable(),
    product: z.string().optional().nullable(),
    vulnerabilityName: z.string().optional().nullable(),
  })
  .passthrough();

const KevFileSchema = z
  .object({
    catalogVersion: z.string().optional().nullable(),
    dateReleased: z.string().optional().nullable(),
    vulnerabilities: z.array(z.unknown()),
  })
  .passthrough();

export interface KevRow {
  cve: string;
  dateAdded: string;
  dueDate: string | null;
  ransomware: boolean;
  vendorProject: string | null;
  product: string | null;
  vulnerabilityName: string | null;
}

export interface KevFile {
  catalogVersion: string | null;
  dateReleased: string | null;
  rows: KevRow[];
  /** Entries left out because a required field was missing or malformed. */
  skipped: number;
}

export function parseKev(data: Buffer): KevFile {
  let raw: unknown;
  try {
    raw = JSON.parse(data.toString('utf8'));
  } catch (error) {
    throw new Error(`KEV file is not JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  const file = KevFileSchema.safeParse(raw);
  if (!file.success) throw new Error('KEV file has no vulnerabilities list');

  const rows: KevRow[] = [];
  let skipped = 0;
  for (const item of file.data.vulnerabilities) {
    const entry = KevEntrySchema.safeParse(item);
    if (!entry.success) {
      skipped += 1;
      continue;
    }
    const v = entry.data;
    rows.push({
      cve: v.cveID,
      dateAdded: v.dateAdded,
      dueDate: v.dueDate ?? null,
      ransomware: (v.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known',
      vendorProject: v.vendorProject ?? null,
      product: v.product ?? null,
      vulnerabilityName: v.vulnerabilityName ?? null,
    });
  }
  return { catalogVersion: file.data.catalogVersion ?? null, dateReleased: file.data.dateReleased ?? null, rows, skipped };
}
