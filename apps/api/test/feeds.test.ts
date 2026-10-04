/**
 * T-P2-FED: the exploit-intelligence feeds are read correctly, without touching the network.
 *
 * FED-01 and FED-02 use the starter kit's samples. The rest pins what happens with a file that is not
 * what it should be: no header, a bad row, a gzipped or a plain copy.
 */
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { describe, test } from 'node:test';
import { parseEpss } from '../src/services/feeds/epss';
import { parseKev } from '../src/services/feeds/kev';

const EPSS_TEXT =
  '#model_version:v2026.06.15,score_date:2026-09-19T12:55:00Z\n' +
  'cve,epss,percentile\n' +
  'CVE-2020-14343,0.01234,0.84210\n' +
  'CVE-2021-23337,0.00567,0.71002\n';

const KEV_JSON = JSON.stringify({
  title: 'CISA Catalog of Known Exploited Vulnerabilities',
  catalogVersion: '2026.09.30',
  vulnerabilities: [
    { cveID: 'CVE-2021-44228', vendorProject: 'Apache', product: 'Log4j2', dateAdded: '2021-12-10', dueDate: '2021-12-24', knownRansomwareCampaignUse: 'Known' },
    { cveID: 'CVE-2099-0001', vendorProject: 'Example', product: 'Demo', dateAdded: '2026-09-01', dueDate: '2026-09-22', knownRansomwareCampaignUse: 'Unknown' },
  ],
});

describe('T-P2-FED exploit intelligence feeds', () => {
  test('T-P2-FED-01 EPSS parsing keeps the model and the scoring day', () => {
    const parsed = parseEpss(zlib.gzipSync(Buffer.from(EPSS_TEXT)));
    assert.deepEqual(parsed.rows.map((r) => r.cve), ['CVE-2020-14343', 'CVE-2021-23337']);
    assert.equal(parsed.rows[0].percentile, 0.8421);
    assert.equal(parsed.rows[0].epss, 0.01234);
    assert.equal(parsed.modelVersion, 'v2026.06.15');
    assert.equal(parsed.scoreDate, '2026-09-19');
    assert.equal(parsed.skipped, 0);
  });

  test('T-P2-FED-02 KEV parsing reads the ransomware flag and the due date', () => {
    const parsed = parseKev(Buffer.from(KEV_JSON));
    assert.equal(parsed.rows[0].cve, 'CVE-2021-44228');
    assert.equal(parsed.rows[0].ransomware, true);
    assert.equal(parsed.rows[1].ransomware, false);
    assert.equal(parsed.rows[1].dueDate, '2026-09-22');
    assert.equal(parsed.catalogVersion, '2026.09.30');
  });

  test('a saved, uncompressed EPSS file reads the same as the gzipped one', () => {
    assert.deepEqual(parseEpss(Buffer.from(EPSS_TEXT)), parseEpss(zlib.gzipSync(Buffer.from(EPSS_TEXT))));
  });

  test('an EPSS file without its model header is refused', () => {
    assert.throws(() => parseEpss(Buffer.from('cve,epss,percentile\nCVE-2020-14343,0.01,0.8\n')), /no model_version\/score_date header/);
    assert.throws(() => parseEpss(Buffer.from('#model_version:v1\ncve,epss,percentile\n')), /no model_version\/score_date header/);
  });

  test('bad EPSS rows are counted and left out, never imported', () => {
    const text = EPSS_TEXT + 'not-a-cve,0.1,0.2\nCVE-2022-0001,1.5,0.2\nCVE-2022-0002,,0.2\n\nCVE-2022-0003,0.5,0.99\n';
    const parsed = parseEpss(Buffer.from(text));
    assert.deepEqual(parsed.rows.map((r) => r.cve), ['CVE-2020-14343', 'CVE-2021-23337', 'CVE-2022-0003']);
    assert.equal(parsed.skipped, 3);
  });

  test('a KEV entry missing its CVE id or date is skipped; a missing due date is allowed', () => {
    const parsed = parseKev(
      Buffer.from(
        JSON.stringify({
          vulnerabilities: [
            { cveID: 'CVE-2024-0001', dateAdded: '2024-01-01' },
            { cveID: 'nonsense', dateAdded: '2024-01-01' },
            { cveID: 'CVE-2024-0002' },
          ],
        })
      )
    );
    assert.deepEqual(parsed.rows.map((r) => [r.cve, r.dueDate, r.ransomware]), [['CVE-2024-0001', null, false]]);
    assert.equal(parsed.skipped, 2);
  });

  test('a KEV file that is not the catalogue is refused', () => {
    assert.throws(() => parseKev(Buffer.from('<html>')), /not JSON/);
    assert.throws(() => parseKev(Buffer.from('{"title":"x"}')), /no vulnerabilities list/);
  });
});
