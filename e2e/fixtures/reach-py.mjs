/**
 * Small Python project for Phase 2 Slice C reachability Chrome proof.
 *
 * - PyYAML is imported and `yaml.load` is reachable from a Flask route; the route body includes a
 *   literal `<script>alert(1)</script>` so the hop source view must render it as escaped plain text.
 * - Pillow is listed as a dependency but never imported, so `PIL.ImageMath.eval` stays not_reachable.
 */
import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';

export const REACH_PY_EXPECTED = {
  projectPrefix: 'reach-py-',
  yamlPath: 'app/views.py',
  pillowPackage: 'pillow',
  yamlPackage: 'pyyaml',
  poisonLiteral: '<script>alert(1)</script>',
};

export function reachPyFiles() {
  return {
    // Seed snapshot advisory GHSA-8q59 (CVE-2020-14343) is fixed in 5.4; pin below that.
    'requirements.txt': 'pyyaml==5.3.1\npillow==9.0.0\nflask==2.3.3\n',
    'app/views.py': [
      'import yaml',
      'from flask import Flask, request',
      '',
      'app = Flask(__name__)',
      '',
      '# Marker for the SourceView escape check: ' + REACH_PY_EXPECTED.poisonLiteral,
      '',
      '@app.route("/import", methods=["POST"])',
      'def import_config():',
      '    """Load caller YAML with the vulnerable FullLoader default."""',
      '    return yaml.load(request.data)',
      '',
    ].join('\n'),
    'app/__init__.py': '',
    'README.md': 'Reachability fixture: PyYAML used, Pillow unused.\n',
  };
}

/** Write a ZIP the Upload page can ingest. */
export function writeReachPyZip(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const zipPath = path.join(dir, `reach-py-${Date.now().toString(36)}.zip`);
  const zip = new AdmZip();
  for (const [file, content] of Object.entries(reachPyFiles())) {
    zip.addFile(file, Buffer.from(content, 'utf8'));
  }
  zip.writeZip(zipPath);
  return zipPath;
}
