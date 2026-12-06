/**
 * Generate anonymized WP-A4.6 blind-review packets for slots 1–20.
 * No mergeability hints — reviewers judge from artifacts only.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const packetsRoot = path.join(root, 'packets');

/** @type {Array<{ id: string; title: string; lang: string; before: string; after: string; summary: string; cwe: string }>} */
const FIXES = [
  {
    id: 'twin-fix-01',
    title: 'Parameterize SQL lookup',
    lang: 'js',
    cwe: 'CWE-89',
    summary: 'Replace string-concatenated SQL with a parameterized query.',
    before: `app.get('/user', (req, res) => {\n  const q = "SELECT * FROM users WHERE id = '" + req.query.id + "'";\n  db.query(q, (err, rows) => res.json(rows));\n});\n`,
    after: `app.get('/user', (req, res) => {\n  db.query('SELECT * FROM users WHERE id = ?', [req.query.id], (err, rows) => res.json(rows));\n});\n`,
  },
  {
    id: 'twin-fix-02',
    title: 'Escape HTML reflection',
    lang: 'js',
    cwe: 'CWE-79',
    summary: 'Encode user-controlled text before reflecting into HTML.',
    before: `app.get('/search', (req, res) => {\n  res.send('<h1>Results for ' + req.query.q + '</h1>');\n});\n`,
    after: `import { escapeHtml } from './html.js';\napp.get('/search', (req, res) => {\n  res.send('<h1>Results for ' + escapeHtml(req.query.q) + '</h1>');\n});\n`,
  },
  {
    id: 'twin-fix-03',
    title: 'Path join under root',
    lang: 'js',
    cwe: 'CWE-22',
    summary: 'Resolve download paths under a fixed root and reject escapes.',
    before: `app.get('/dl', (req, res) => {\n  res.sendFile('/data/' + req.query.file);\n});\n`,
    after: `import path from 'node:path';\napp.get('/dl', (req, res) => {\n  const root = '/data';\n  const target = path.resolve(root, String(req.query.file || ''));\n  if (!target.startsWith(root + path.sep)) return res.status(400).end();\n  res.sendFile(target);\n});\n`,
  },
  {
    id: 'twin-fix-04',
    title: 'Disable debug in production',
    lang: 'py',
    cwe: 'CWE-489',
    summary: 'Gate Django DEBUG on an explicit env flag.',
    before: `DEBUG = True\nALLOWED_HOSTS = ['*']\n`,
    after: `import os\nDEBUG = os.environ.get('DJANGO_DEBUG') == '1'\nALLOWED_HOSTS = os.environ.get('DJANGO_ALLOWED_HOSTS', 'localhost').split(',')\n`,
  },
  {
    id: 'twin-fix-05',
    title: 'Hash passwords with bcrypt',
    lang: 'py',
    cwe: 'CWE-916',
    summary: 'Replace MD5 password storage with bcrypt.',
    before: `import hashlib\ndef store_password(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n`,
    after: `import bcrypt\ndef store_password(pw):\n    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()\n`,
  },
  {
    id: 'twin-fix-06',
    title: 'CSRF on state-changing views',
    lang: 'py',
    cwe: 'CWE-352',
    summary: 'Remove blanket csrf_exempt from the transfer view.',
    before: `from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef transfer(request):\n    amount = request.POST['amount']\n    return do_transfer(amount)\n`,
    after: `def transfer(request):\n    amount = request.POST['amount']\n    return do_transfer(amount)\n`,
  },
  {
    id: 'twin-fix-07',
    title: 'PreparedStatement for JDBC',
    lang: 'java',
    cwe: 'CWE-89',
    summary: 'Use PreparedStatement instead of Statement concatenation.',
    before: `String sql = "SELECT * FROM accounts WHERE name = '" + name + "'";\nResultSet rs = stmt.executeQuery(sql);\n`,
    after: `PreparedStatement ps = conn.prepareStatement("SELECT * FROM accounts WHERE name = ?");\nps.setString(1, name);\nResultSet rs = ps.executeQuery();\n`,
  },
  {
    id: 'twin-fix-08',
    title: 'Secure cookie flags',
    lang: 'java',
    cwe: 'CWE-614',
    summary: 'Mark session cookie Secure and HttpOnly.',
    before: `Cookie c = new Cookie("SESSION", token);\nresponse.addCookie(c);\n`,
    after: `Cookie c = new Cookie("SESSION", token);\nc.setSecure(true);\nc.setHttpOnly(true);\nc.setPath("/");\nresponse.addCookie(c);\n`,
  },
  {
    id: 'twin-fix-09',
    title: 'Avoid weak RNG for tokens',
    lang: 'java',
    cwe: 'CWE-338',
    summary: 'Use SecureRandom for reset tokens.',
    before: `String token = String.valueOf(new Random().nextLong());\n`,
    after: `byte[] buf = new byte[32];\nnew SecureRandom().nextBytes(buf);\nString token = HexFormat.of().formatHex(buf);\n`,
  },
  {
    id: 'twin-fix-10',
    title: 'Parameterize PHP query',
    lang: 'php',
    cwe: 'CWE-89',
    summary: 'Use PDO prepared statements for user id lookup.',
    before: `$id = $_GET['id'];\n$q = mysql_query("SELECT * FROM users WHERE id=$id");\n`,
    after: `$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');\n$stmt->execute([$_GET['id']]);\n`,
  },
  {
    id: 'twin-fix-11',
    title: 'Safe redirect allow-list',
    lang: 'php',
    cwe: 'CWE-601',
    summary: 'Allow only relative paths for post-login redirects.',
    before: `header('Location: ' . $_GET['next']);\n`,
    after: `$next = $_GET['next'] ?? '/';\nif (!preg_match('#^/[a-zA-Z0-9/_-]*$#', $next)) {\n  $next = '/';\n}\nheader('Location: ' . $next);\n`,
  },
  {
    id: 'twin-fix-12',
    title: 'Go SQL placeholders',
    lang: 'go',
    cwe: 'CWE-89',
    summary: 'Use query placeholders instead of fmt.Sprintf.',
    before: `q := fmt.Sprintf("SELECT * FROM items WHERE id=%s", id)\nrows, err := db.Query(q)\n`,
    after: `rows, err := db.Query("SELECT * FROM items WHERE id=$1", id)\n`,
  },
  {
    id: 'twin-fix-13',
    title: 'TLS min version',
    lang: 'go',
    cwe: 'CWE-326',
    summary: 'Raise TLS minimum version to 1.2.',
    before: `cfg := &tls.Config{}\n`,
    after: `cfg := &tls.Config{MinVersion: tls.VersionTLS12}\n`,
  },
  {
    id: 'twin-fix-14',
    title: 'Rails strong params',
    lang: 'rb',
    cwe: 'CWE-915',
    summary: 'Permit only expected attributes on user update.',
    before: `def update\n  @user.update(params[:user])\nend\n`,
    after: `def update\n  @user.update(params.require(:user).permit(:name, :email))\nend\n`,
  },
  {
    id: 'twin-fix-15',
    title: 'Constant-time compare',
    lang: 'rb',
    cwe: 'CWE-208',
    summary: 'Compare API tokens in constant time.',
    before: `def authed?\n  request.headers['X-Token'] == ENV['API_TOKEN']\nend\n`,
    after: `def authed?\n  ActiveSupport::SecurityUtils.secure_compare(\n    request.headers['X-Token'].to_s,\n    ENV.fetch('API_TOKEN')\n  )\nend\n`,
  },
  {
    id: 'twin-fix-16',
    title: 'Shell args as list',
    lang: 'py',
    cwe: 'CWE-78',
    summary: 'Avoid shell=True; pass argv list to subprocess.',
    before: `subprocess.call('convert ' + user_path, shell=True)\n`,
    after: `subprocess.call(['convert', user_path], shell=False)\n`,
  },
  {
    id: 'twin-fix-17',
    title: 'XML parser harden',
    lang: 'java',
    cwe: 'CWE-611',
    summary: 'Disable external entities on DocumentBuilderFactory.',
    before: `DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nDocumentBuilder b = f.newDocumentBuilder();\n`,
    after: `DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\nf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\nf.setExpandEntityReferences(false);\nDocumentBuilder b = f.newDocumentBuilder();\n`,
  },
  {
    id: 'twin-fix-18',
    title: 'Secrets from env',
    lang: 'js',
    cwe: 'CWE-798',
    summary: 'Load API key from environment instead of source.',
    before: `const API_KEY = 'api_key_example_not_real_fixture';\n`,
    after: `const API_KEY = process.env.API_KEY;\nif (!API_KEY) throw new Error('API_KEY required');\n`,
  },
  {
    id: 'twin-fix-19',
    title: 'AuthZ check before update',
    lang: 'js',
    cwe: 'CWE-639',
    summary: 'Ensure the caller owns the resource before update.',
    before: `app.put('/docs/:id', async (req, res) => {\n  await db.docs.update(req.params.id, req.body);\n  res.sendStatus(204);\n});\n`,
    after: `app.put('/docs/:id', async (req, res) => {\n  const doc = await db.docs.get(req.params.id);\n  if (!doc || doc.ownerId !== req.user.id) return res.sendStatus(403);\n  await db.docs.update(req.params.id, req.body);\n  res.sendStatus(204);\n});\n`,
  },
  {
    id: 'twin-fix-20',
    title: 'Log redaction',
    lang: 'py',
    cwe: 'CWE-532',
    summary: 'Stop logging Authorization headers verbatim.',
    before: `logger.info('headers=%s', request.headers)\n`,
    after: `safe = {k: ('[redacted]' if k.lower() == 'authorization' else v) for k, v in request.headers.items()}\nlogger.info('headers=%s', safe)\n`,
  },
];

function unifiedDiff(filePath, before, after) {
  const b = before.split('\n');
  const a = after.split('\n');
  const lines = [`--- a/${filePath}`, `+++ b/${filePath}`, `@@ -1,${b.length} +1,${a.length} @@`];
  for (const line of b) lines.push(`-${line}`);
  for (const line of a) lines.push(`+${line}`);
  return `${lines.join('\n')}\n`;
}

function writePacket(fix, slot) {
  const dir = path.join(packetsRoot, fix.id);
  fs.mkdirSync(dir, { recursive: true });
  const filePath =
    fix.lang === 'js'
      ? 'src/handler.js'
      : fix.lang === 'py'
        ? 'app/views.py'
        : fix.lang === 'java'
          ? 'src/main/java/App.java'
          : fix.lang === 'php'
            ? 'public/index.php'
            : fix.lang === 'go'
              ? 'main.go'
              : 'app/controllers/users_controller.rb';

  fs.writeFileSync(path.join(dir, 'diff.patch'), unifiedDiff(filePath, fix.before, fix.after));
  fs.writeFileSync(
    path.join(dir, 'twin-summary.json'),
    JSON.stringify(
      {
        fixId: fix.id,
        slot,
        title: fix.title,
        cwe: fix.cwe,
        language: fix.lang,
        twin: { beforeFindings: 1, afterFindings: 0, note: 'Synthetic twin counts for blind review packet' },
        filesChanged: [filePath],
      },
      null,
      2,
    ) + '\n',
  );
  fs.writeFileSync(
    path.join(dir, 'SECURITY_CHANGES.md'),
    `# SECURITY_CHANGES\n\n- **Fix id:** ${fix.id}\n- **CWE:** ${fix.cwe}\n- **Summary:** ${fix.summary}\n\nReview the patch before merge. Twin: before=1 finding, after=0 (synthetic packet).\n`,
  );
  fs.writeFileSync(
    path.join(dir, 'pr-body.md'),
    `## ${fix.title}\n\n${fix.summary}\n\nCWE: ${fix.cwe}\n\nPlease confirm this is mergeable without further edits.\n`,
  );
  fs.writeFileSync(
    path.join(dir, 'REVIEWER.md'),
    `# Blind slot ${slot} — ${fix.id}\n\nJudge **mergeable without changes?** from \`diff.patch\`, \`SECURITY_CHANGES.md\`, and \`pr-body.md\` only.\nDo not look up eng expected labels.\n\n**Preferred:** fill \`judgment-template.json\` in the exported worksheet folder (\`npm run eval:blind:worksheets\`), then \`npm run eval:blind:progress\` → \`npm run eval:blind:import\`.\nAlternate: edit the matching slot in \`reviews.json\` (status stays \`pending\` until both reviewers are filled).\n`,
  );
}

fs.mkdirSync(packetsRoot, { recursive: true });
const catalog = {
  id: 'WP-A4.6-fix-catalog',
  note: 'Each slot has an on-disk packet under packets/<fixId>/. Prefer worksheet judgment-template.json → import; reviews.json is the scored store.',
  slots: FIXES.map((fix, i) => ({
    slot: i + 1,
    fixId: fix.id,
    packet: `packets/${fix.id}`,
    title: fix.title,
    cwe: fix.cwe,
  })),
};

for (const [i, fix] of FIXES.entries()) writePacket(fix, i + 1);
fs.writeFileSync(path.join(root, 'fix-catalog.json'), JSON.stringify(catalog, null, 2) + '\n');
console.log(`generated ${FIXES.length} packets under ${packetsRoot}`);
