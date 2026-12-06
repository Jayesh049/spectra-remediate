import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { describe, test } from 'node:test';

describe('discover_routes (Python)', () => {
  test('finds Flask and Express route shapes', () => {
    const script = `
from spectra_analysis.routes import discover_routes
files = {
  "app.py": "from flask import Flask\\napp=Flask(__name__)\\n@app.route('/x', methods=['POST'])\\ndef x():\\n    return 1\\n",
  "server.js": "app.get('/health', (req,res)=>res.end())\\n",
}
rows = discover_routes(files)
assert any(r['framework']=='flask' and r['path']=='/x' and r['method']=='POST' for r in rows), rows
assert any(r['framework']=='express' and r['path']=='/health' for r in rows), rows
print('ok', len(rows))
`;
    const cwd = path.resolve(process.cwd(), '../ml-python');
    const py = path.join(cwd, '.venv', process.platform === 'win32' ? 'Scripts' : 'bin', process.platform === 'win32' ? 'python.exe' : 'python');
    const result = spawnSync(py, ['-c', script], { cwd, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    assert.match(result.stdout, /ok /);
  });
});
