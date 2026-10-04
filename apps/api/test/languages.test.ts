/**
 * T-P1B-LANG: the scanner reads Java, Kotlin, C#, Go, PHP and Ruby correctly.
 *
 * Before a rule can say anything about a language, the engine has to read it: where strings start
 * and end, where a statement stops, which function a line belongs to, what an assignment assigns.
 * These tests pin those answers for the forms that trip a simple reader: a C# verbatim string that
 * ends in a backslash, a Kotlin template with quotes inside, a PHP page with code islands, a Ruby
 * heredoc. The rule packs come next; they are only as good as what is tested here.
 */
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';

type Mods = {
  tok: typeof import('../src/services/scan/tokenize');
  structure: typeof import('../src/services/scan/structure');
  taint: typeof import('../src/services/scan/taint');
  fp: typeof import('../src/services/scan/fingerprint');
  sast: typeof import('../src/services/scan/sast');
};
let m: Mods;

type Lang = 'java' | 'kotlin' | 'csharp' | 'go' | 'php' | 'ruby';

before(async () => {
  m = {
    tok: await import('../src/services/scan/tokenize'),
    structure: await import('../src/services/scan/structure'),
    taint: await import('../src/services/scan/taint'),
    fp: await import('../src/services/scan/fingerprint'),
    sast: await import('../src/services/scan/sast'),
  };
});

/** The meaningful tokens as `type:value`, for compact assertions. */
function tokens(source: string, language: Lang, fragment = false): string[] {
  return m.tok.meaningfulTokens(m.tok.tokenize(source, language, { fragment })).map((t) => `${t.type}:${t.value}`);
}

function strings(source: string, language: Lang): string[] {
  return m.tok.meaningfulTokens(m.tok.tokenize(source, language)).filter((t) => t.type === 'string').map((t) => t.value);
}

/** Statement texts with whitespace collapsed. */
function statements(source: string, language: Lang): string[] {
  return m.taint.statementsOf(source, language).map((s) => s.text.replace(/\s+/g, ' '));
}

function statementAt(source: string, language: Lang, needle: string) {
  const found = m.taint.statementsOf(source, language).find((s) => s.text.includes(needle));
  assert.ok(found, `no statement contains ${needle}`);
  return found!;
}

function qualifiedAt(source: string, language: Lang, needle: string): string {
  return m.fp.qualifiedName(source, language, source.indexOf(needle));
}

function fingerprintAt(source: string, language: Lang, needle: string) {
  const before = source.slice(0, source.indexOf(needle));
  const line = before.split('\n').length;
  const col = before.length - before.lastIndexOf('\n');
  return m.fp.fingerprintParts(source, language, { path: 'f', startLine: line, startCol: col });
}

describe('T-P1B-LANG the tokeniser reads each language', () => {
  test('files are recognised by extension', () => {
    const cases: Array<[string, string | null]> = [
      ['src/main/java/App.java', 'java'],
      ['app/Main.kt', 'kotlin'],
      ['build.gradle.kts', 'kotlin'],
      ['Api/Controllers/UsersController.cs', 'csharp'],
      ['cmd/server/main.go', 'go'],
      ['public/index.php', 'php'],
      ['app/controllers/users_controller.rb', 'ruby'],
      ['lib/tasks/db.rake', 'ruby'],
      ['Views/Home/Index.cshtml', null],
      ['app/views/users/show.html.erb', null],
    ];
    for (const [path, language] of cases) assert.equal(m.tok.languageOfPath(path), language, path);
  });

  test('C#: verbatim, interpolated and raw strings, and preprocessor lines', () => {
    const source = [
      'var dir = @"C:\\temp\\";',
      'var q = $"SELECT {Quote(")")} FROM t";',
      'var r = $@"a ""b"" {c}";',
      'var raw = """',
      '  {"json": true}',
      '  """;',
      '#region helpers',
      'int x = 1;',
    ].join('\n');
    assert.deepEqual(strings(source, 'csharp'), [
      '@"C:\\temp\\"',
      '$"SELECT {Quote(")")} FROM t"',
      '$@"a ""b"" {c}"',
      '"""\n  {"json": true}\n  """',
    ]);
    assert.ok(!tokens(source, 'csharp').includes('identifier:region'), '#region is a directive, not code');
  });

  test('Kotlin and Java: templates with quotes inside, raw strings, text blocks', () => {
    assert.deepEqual(strings('val q = "id = ${req.getParameter("id")} and $name"', 'kotlin'), [
      '"id = ${req.getParameter("id")} and $name"',
    ]);
    assert.deepEqual(strings('val t = """raw "quoted" ${x}"""', 'kotlin'), ['"""raw "quoted" ${x}"""']);
    assert.deepEqual(strings('String s = """\n  a "block"\n""";', 'java'), ['"""\n  a "block"\n"""']);
    assert.deepEqual(tokens('Foo.class; List::of; x -> y', 'java'), [
      'identifier:Foo', 'punct:.', 'identifier:class', 'punct:;',
      'identifier:List', 'punct:::', 'identifier:of', 'punct:;',
      'identifier:x', 'punct:->', 'identifier:y',
    ]);
  });

  test('Go: raw strings span lines and keep their quotes', () => {
    assert.deepEqual(strings('q := `SELECT "a"\nFROM t`; c := \'x\'', 'go'), ['`SELECT "a"\nFROM t`', "'x'"]);
  });

  test('PHP: page text is not code, and heredocs, tags and comments end where PHP says', () => {
    const source = '<h1>Title</h1><?php $q = "a {$row[\'id\']}"; ?><p><?= $name ?></p><?php $s = <<<SQL\nSELECT $x\nSQL;\n// note ?> tail';
    assert.deepEqual(tokens(source, 'php'), [
      'identifier:$q', 'punct:=', 'string:"a {$row[\'id\']}"', 'punct:;', 'punct:?>',
      'punct:<?=', 'identifier:$name', 'punct:?>',
      'identifier:$s', 'punct:=', 'string:<<<SQL\nSELECT $x\nSQL', 'punct:;',
      'punct:?>', // a line comment stops at ?>, and what follows is page text again
    ]);
    // A piece of code on its own (an argument, an expression) is read as code.
    assert.deepEqual(tokens('$a . $b', 'php', true), ['identifier:$a', 'punct:.', 'identifier:$b']);
  });

  test('Ruby: heredocs, percent literals, symbols, regular expressions and hash keys', () => {
    const source = [
      'sql = <<~SQL',
      "  SELECT * FROM users WHERE name = '#{name}'",
      'SQL',
      'words = %w[a b]',
      'half = total / 2',
      'pattern = /a"b/i',
      'opts = { if: 1, class: :x }',
      'x.empty?',
      '=begin',
      'ignored "',
      '=end',
      'done = true',
    ].join('\n');
    const toks = tokens(source, 'ruby');
    assert.ok(toks.includes('string:<<~SQL'));
    assert.ok(toks.includes("string:\n  SELECT * FROM users WHERE name = '#{name}'\nSQL"));
    assert.ok(toks.includes('string:%w[a b]'));
    assert.ok(toks.includes('punct:/'), 'division stays division');
    assert.ok(toks.includes('string:/a"b/i'), 'a regular expression is one literal');
    assert.ok(toks.includes('identifier:if') && toks.includes('identifier:class'), 'hash keys are not keywords');
    assert.ok(toks.includes('string::x'), 'a symbol is a literal');
    assert.ok(toks.includes('identifier:empty?'));
    assert.ok(toks.includes('identifier:done'), '=begin ... =end is a comment and reading resumes after it');
  });
});

describe('T-P1B-LANG statements and scopes', () => {
  const JAVA = `package com.acme;

@RestController
public class UserController {
    @GetMapping("/users")
    public List<User> search(@RequestParam String name) throws SQLException {
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        try {
            ResultSet rs = st.executeQuery(sql);
        } catch (SQLException e) {
            log.error("failed", e);
        }
        int[] ids = {1, 2, 3};
    }

    public void other() {
        String sql = "SELECT 1";
    }
}`;

  test('Java: one statement per semicolon, with the right line numbers', () => {
    const query = statementAt(JAVA, 'java', 'executeQuery');
    assert.equal(query.line, 9);
    assert.equal(statementAt(JAVA, 'java', 'int[] ids').text, 'int[] ids = {1, 2, 3};', 'an array initialiser stays in its statement');
  });

  test('Java: a statement inside try sees the method around it, and sibling methods stay apart', () => {
    const declared = statementAt(JAVA, 'java', "String sql = \"SELECT * FROM users");
    const query = statementAt(JAVA, 'java', 'executeQuery');
    const other = statementAt(JAVA, 'java', 'String sql = "SELECT 1"');
    assert.notEqual(query.scope, declared.scope, 'the try block is its own scope');
    assert.ok(query.enclosing?.includes(declared.scope), 'but it can see the method scope');
    assert.ok(!other.enclosing?.includes(declared.scope) && other.scope !== declared.scope, 'another method cannot');
  });

  test('C#: an object initialiser is part of its statement, a method brace on its own line opens a body', () => {
    const source = `public class UsersController : ControllerBase
{
    public IActionResult Get(string id)
    {
        var cmd = new SqlCommand("SELECT " + id, conn) { CommandTimeout = 5 };
        var anon = new { Id = id };
        return Ok(cmd);
    }
}`;
    assert.deepEqual(statements(source, 'csharp'), [
      'public class UsersController : ControllerBase {',
      'public IActionResult Get(string id) {',
      'var cmd = new SqlCommand("SELECT " + id, conn) { CommandTimeout = 5 };',
      'var anon = new { Id = id };',
      'return Ok(cmd);',
    ]);
  });

  test('Go: line breaks end statements, composite literals and if headers do not', () => {
    const source = `func (s *Server) handle(w http.ResponseWriter, r *http.Request, data map[string]interface{}) {
	name := r.URL.Query().Get("name")
	u := User{
		Name: name,
	}
	if err := db.QueryRow("SELECT 1").Scan(&x); err != nil {
		return
	}
	query := fmt.Sprintf("SELECT %s",
		name)
}`;
    assert.deepEqual(statements(source, 'go'), [
      'func (s *Server) handle(w http.ResponseWriter, r *http.Request, data map[string]interface{}) {',
      'name := r.URL.Query().Get("name")',
      'u := User{ Name: name, }',
      'if err := db.QueryRow("SELECT 1").Scan(&x); err != nil {',
      'return',
      'query := fmt.Sprintf("SELECT %s", name)',
    ]);
  });

  test('Kotlin: a line ending in an operator, or a next line starting with a dot, carries on', () => {
    const source = `fun search(call: ApplicationCall) {
    val sql = "SELECT * FROM users WHERE name = '" +
        name + "'"
    val rows = db
        .query(sql)
    counter++
    return rows
}`;
    assert.deepEqual(statements(source, 'kotlin'), [
      'fun search(call: ApplicationCall) {',
      `val sql = "SELECT * FROM users WHERE name = '" + name + "'"`,
      'val rows = db .query(sql)',
      'counter++',
      'return rows',
    ]);
  });

  test('PHP: page text is left out, and a closing tag ends a statement', () => {
    const source = '<p>Hello</p>\n<?php\n$name = $_GET["n"];\n$sql = "SELECT " . $name\n?>\n<b><?= $name ?></b>';
    assert.deepEqual(statements(source, 'php'), ['$name = $_GET["n"];', '$sql = "SELECT " . $name', '<?= $name']);
  });

  test('Ruby: def and do open scopes that end at end; a trailing if does not open anything', () => {
    const source = `class UsersController < ApplicationController
  def show
    name = params[:name]
    sql = <<~SQL
      SELECT * FROM users WHERE name = '#{name}'
    SQL
    @users = User.find_by_sql(sql) if name
    items.each do |item|
      puts item
    end
    x = if ok then 1 else 2 end
  end

  def full_name = "#{first} #{last}"

  def create
    save
  end
end`;
    const show = statementAt(source, 'ruby', 'name = params');
    const heredoc = statementAt(source, 'ruby', 'sql = <<~SQL');
    const inBlock = statementAt(source, 'ruby', 'puts item');
    const create = statementAt(source, 'ruby', 'save');
    assert.match(heredoc.text, /WHERE name = '#\{name\}'/, 'the heredoc body belongs to its assignment');
    assert.equal(statementAt(source, 'ruby', '@users').scope, show.scope, 'a trailing if opens no block');
    assert.ok(inBlock.enclosing?.includes(show.scope), 'a do block sees the method around it');
    assert.equal(statementAt(source, 'ruby', 'x = if ok').scope, show.scope, 'an if expression closes on the same line');
    assert.notEqual(create.scope, show.scope, 'the endless def did not swallow the next method');
    assert.equal(create.enclosing?.[0], show.enclosing?.[0], 'both methods sit in the class');
  });
});

describe('T-P1B-LANG assignments, references and built strings', () => {
  /** A PHP snippet needs its opening tag, as it would in a file. */
  const inFile = (code: string, language: Lang) => (language === 'php' ? `<?php ${code}` : code);
  const assigned = (code: string, language: Lang) => {
    const statement = m.taint.statementsOf(inFile(code, language), language)[0];
    return m.structure.parseAssignment(statement, language)?.names ?? null;
  };

  test('what each language assigns to', () => {
    const cases: Array<[Lang, string, string[] | null]> = [
      ['java', 'String sql = "a" + b;', ['sql']],
      ['java', 'final Map<String, List<String>> m = new HashMap<>();', ['m']],
      ['java', 'String[] parts = s.split(",");', ['parts']],
      ['java', 'this.sql = x;', []],
      ['java', 'args[2] = param;', ['args']],
      ['java', 'sql += param;', ['sql']],
      ['java', 'if (a == b) { }', null],
      ['csharp', 'var (user, err) = Load(id);', ['user', 'err']],
      ['csharp', 'string? name = Request.Query["name"];', ['name']],
      ['kotlin', 'val (a, b) = pair', ['a', 'b']],
      ['kotlin', 'var name: String? = call.parameters["n"]', ['name']],
      ['go', 'rows, err := db.Query(q)', ['rows', 'err']],
      ['go', 'var q string = "a" + b', ['q']],
      ['go', '_, err = f()', ['err']],
      ['php', '$sql .= $_GET["x"];', ['$sql']],
      ['php', 'list($a, $b) = explode(",", $s);', ['$a', '$b']],
      ['php', '$rows[] = $row;', ['$rows']],
      ['php', '$this->db = $db;', []],
      ['php', 'if ($a === $b) {}', null],
      ['ruby', '@user ||= User.find(params[:id])', ['@user']],
      ['ruby', 'a, b = pair', ['a', 'b']],
      ['ruby', 'name =~ /x/', null],
    ];
    for (const [language, code, names] of cases) assert.deepEqual(assigned(code, language), names, `${language}: ${code}`);
  });

  test('the variables an expression reads, including inside interpolated strings', () => {
    const cases: Array<[Lang, string, string[]]> = [
      ['java', '"SELECT " + name + obj.field + helper(x)', ['name', 'obj', 'x']],
      ['kotlin', '"SELECT ${user.id} and $name"', ['user', 'name']],
      ['csharp', '$"SELECT {id:N0} FROM {table}"', ['id', 'table']],
      ['php', '"SELECT $name {$row[\'x\']}" . $tail', ['$name', '$row', '$tail']],
      ['ruby', 'where(name: params[:n], id: "#{uid}")', ['params', 'uid']],
      // A package name reads like a variable; no variable is ever called fmt, so it costs nothing.
      ['go', 'fmt.Sprintf("%s", r.FormValue("a"))', ['fmt', 'r']],
    ];
    for (const [language, expression, names] of cases) {
      assert.deepEqual(m.structure.referencedNames(expression, language), names, `${language}: ${expression}`);
    }
  });

  test('a value built from text: joined, formatted or interpolated', () => {
    const cases: Array<[Lang, string, boolean]> = [
      ['java', '"a" + b', true],
      ['java', 'String.format("%s", b)', true],
      ['java', 'b', false],
      ['kotlin', '"a $b"', true],
      ['kotlin', '"plain"', false],
      ['csharp', '$"a {b}"', true],
      ['csharp', '@"a {b}"', false],
      ['go', 'fmt.Sprintf("%s", b)', true],
      ['go', 'i++', false],
      ['php', '"a" . $b', true],
      ['php', "'a $b'", false],
      ['php', '$a->b', false],
      ['ruby', '"a #{b}"', true],
      ['ruby', "'a #{b}'", false],
    ];
    for (const [language, expression, built] of cases) assert.equal(m.structure.isBuilt(expression, language), built, `${language}: ${expression}`);
  });

  test('a value stored without assigning: builders, lists, appends', () => {
    const mutated = (code: string, language: Lang) =>
      m.structure.mutation(m.taint.statementsOf(inFile(code, language), language)[0], language);
    assert.deepEqual(mutated('sb.append("SELECT ").append(param).append("\'");', 'java'), {
      name: 'sb',
      value: '"SELECT ", param, "\'"',
      builds: true,
    });
    assert.deepEqual(mutated('cmd.add(param);', 'java'), { name: 'cmd', value: 'param', builds: false });
    assert.equal(mutated('cmd.Parameters.Add(p);', 'csharp'), null, 'binding a parameter does not put data in the command text');
    assert.equal(mutated('sql << params[:x]', 'ruby')?.name, 'sql');
    assert.equal(mutated('b.WriteString(name)', 'go')?.builds, true);
  });

  test('call arguments are split by tokens, so quotes and brackets inside strings do not confuse them', () => {
    const args = (language: Lang, code: string) => m.structure.callAt(code, 0, language, code.length)?.args;
    assert.deepEqual(args('csharp', 'db.Execute(@"C:\\x\\", $"a {f(")")} b", x)'), ['@"C:\\x\\"', '$"a {f(")")} b"', 'x']);
    assert.deepEqual(args('kotlin', 'st.executeQuery("${req.getParameter("a)")}", other)'), ['"${req.getParameter("a)")}"', 'other']);
    assert.deepEqual(args('php', '$db->query("a {$x[\')\']}", $b)'), ['"a {$x[\')\']}"', '$b']);
    assert.deepEqual(args('java', 'new ProcessBuilder(cmd, "-c")'), ['cmd', '"-c"']);
    assert.deepEqual(args('ruby', 'system "ls #{dir}", exception: true'), ['"ls #{dir}"', 'exception: true'], 'a call without brackets');
  });
});

describe('T-P1B-LANG finding identity in each language', () => {
  test('the enclosing function is named the way a person would name it', () => {
    const cases: Array<[Lang, string, string, string]> = [
      ['java', 'public class Users {\n  public void search(String q) throws Exception {\n    run(q);\n  }\n}', 'run(q)', 'Users.search'],
      ['java', 'class A {\n  void f() {\n    new Thread(new Runnable() {\n      public void run() {\n        go();\n      }\n    });\n  }\n}', 'go()', 'A.f.<anonymous Runnable>.run'],
      ['csharp', 'namespace N\n{\n  public class UsersController\n  {\n    [HttpGet]\n    public async Task<IActionResult> Get(string id)\n    {\n      Run(id);\n    }\n  }\n}', 'Run(id)', 'UsersController.Get'],
      ['kotlin', 'class Api {\n  fun search(q: String): String {\n    return run(q)\n  }\n}', 'run(q)', 'Api.search'],
      ['kotlin', 'fun Application.routes() {\n  routing {\n    get("/users/{id}") {\n      run()\n    }\n  }\n}', 'run()', 'routes.<callback routing()>.<callback get("/users/{id}")>'],
      ['go', 'func (s *Server) handle(w http.ResponseWriter, r *http.Request) {\n\trun()\n}', 'run()', 'Server.handle'],
      ['go', 'func main() {\n\thttp.HandleFunc("/users", func(w http.ResponseWriter, r *http.Request) {\n\t\trun()\n\t})\n}', 'run()', 'main.<callback V.HandleFunc("/users")>'],
      ['php', '<?php\nclass UserController {\n  public function show(Request $r): JsonResponse\n  {\n    run();\n  }\n}', 'run()', 'UserController.show'],
      ['php', "<?php\nRoute::get('/users/{id}', function ($id) use ($db) {\n  run();\n});", 'run()', "<callback V::get('/users/{id}')>"],
      ['ruby', 'module Admin\n  class UsersController < Base\n    def show\n      run\n    end\n  end\nend', 'run', 'Admin.UsersController.show'],
      ['ruby', "get '/users/:id' do\n  run\nend", 'run', "<callback get('/users/:id')>"],
    ];
    for (const [language, source, needle, name] of cases) assert.equal(qualifiedAt(source, language, needle), name, `${language}: ${name}`);
  });

  test('a finding keeps its identity when code moves and variables are renamed', () => {
    const java = 'public class A {\n  public void f(String a) {\n    stmt.executeQuery("SELECT " + a);\n  }\n}';
    const javaEdited = 'import x.Y;\n\n\npublic class A {\n  // a comment\n  public void f(String renamed) {\n    stmt.executeQuery(\n      "SELECT " + renamed);\n  }\n}';
    assert.deepEqual(fingerprintAt(java, 'java', 'stmt.'), { qualifiedName: 'A.f', normalised: 'V.executeQuery(L+V)' });
    assert.deepEqual(fingerprintAt(javaEdited, 'java', 'stmt.'), fingerprintAt(java, 'java', 'stmt.'));

    const php = '<?php\nclass U {\n  function show($id) {\n    $db->query("SELECT " . $id);\n  }\n}';
    const phpEdited = '<?php\n\nclass U {\n  function show($userId) {\n    $conn->query("SELECT " . $userId);\n  }\n}';
    assert.deepEqual(fingerprintAt(php, 'php', '$db'), { qualifiedName: 'U.show', normalised: 'V->query(L.V)' });
    assert.deepEqual(fingerprintAt(phpEdited, 'php', '$conn'), fingerprintAt(php, 'php', '$db'));

    const ruby = 'class U\n  def show\n    User.where("id = #{params[:id]}")\n  end\nend';
    assert.deepEqual(fingerprintAt(ruby, 'ruby', 'User'), { qualifiedName: 'U.show', normalised: 'V.where(L)' });

    const go = 'func (s *S) h(w http.ResponseWriter, r *http.Request) {\n\tdb.Query("SELECT " + r.FormValue("a"))\n}';
    assert.deepEqual(fingerprintAt(go, 'go', 'db.'), { qualifiedName: 'S.h', normalised: 'V.Query(L+V.FormValue(L))' });
  });

  test('a different dangerous call is a different finding', () => {
    const one = 'class A {\n  void f() {\n    stmt.executeQuery("SELECT " + a);\n  }\n}';
    const two = 'class A {\n  void f() {\n    stmt.executeUpdate("SELECT " + a);\n  }\n}';
    assert.notDeepEqual(fingerprintAt(one, 'java', 'stmt.'), fingerprintAt(two, 'java', 'stmt.'));
  });
});

describe('T-P1B-LANG coverage stays honest until the rules arrive', () => {
  test('a language the tokeniser reads but no rule covers is not counted as analysed', async () => {
    const { rulesFor } = await import('../src/services/scan/rules/catalog');
    const samples: Record<Lang, [string, string]> = {
      java: ['src/App.java', 'class App { void f() { run(); } }'],
      kotlin: ['src/App.kt', 'fun main() { run() }'],
      csharp: ['src/App.cs', 'class App { void F() { Run(); } }'],
      go: ['main.go', 'package main\nfunc main() {}'],
      php: ['index.php', '<?php run();'],
      ruby: ['app.rb', 'run'],
    };
    const covered = (Object.keys(samples) as Lang[]).filter((language) => rulesFor(language).length);
    const files = Object.fromEntries(Object.values(samples));
    const result = m.sast.scanFiles(files);
    assert.equal(result.stats.files, covered.length, `analysed: ${covered.join(', ')}`);
  });
});

describe('T-P1B-TAINT following data in the Phase 1b languages', () => {
  /** Is `name` tainted at the statement containing `needle`? */
  const taintedAt = (source: string, language: Lang, needle: string, name: string) => {
    const statements = m.taint.statementsOf(source, language);
    const state = m.taint.trackTaint(statements, language);
    const at = statements.find((s) => s.text.includes(needle))!;
    return m.taint.isTainted(name, at, state, language).tainted;
  };

  test('a reassignment inside a block updates the variable where it was declared', () => {
    const java = `class A {
  void f(javax.servlet.http.HttpServletRequest request) {
    String param = "";
    if (ready) {
      param = request.getHeader("X-User");
    }
    use(param);
  }
  void g() {
    use(param);
  }
}`;
    assert.equal(taintedAt(java, 'java', 'use(param)', 'param'), true, 'visible after the if block');
    const other = m.taint.statementsOf(java, 'java').filter((s) => s.text.includes('use(param)'))[1];
    const state = m.taint.trackTaint(m.taint.statementsOf(java, 'java'), 'java');
    assert.equal(m.taint.isTainted('param', other, state, 'java').tainted, false, 'but not in another method');
  });

  test('a one-line if assigns to the variable outside it, it does not declare a new one', () => {
    const java = `class A {
  void f(javax.servlet.http.HttpServletRequest request) {
    String param = "";
    String[] values = request.getParameterValues("id");
    if (values != null) param = values[0];
    use(param);
  }
}`;
    assert.equal(taintedAt(java, 'java', 'use(param)', 'param'), true);
  });

  test('a variable declared as a number cannot carry the request, whatever it was computed from', () => {
    const java = `class A {
  void f(javax.servlet.http.HttpServletRequest request) {
    String sql = "SELECT COUNT(*) FROM t WHERE name = '" + request.getParameter("name") + "'";
    Long total = jdbc.queryForObject(sql, Long.class);
    String first = jdbc.queryForObject(sql, String.class);
    use(total, first);
  }
}`;
    assert.equal(taintedAt(java, 'java', 'use(total', 'total'), false);
    assert.equal(taintedAt(java, 'java', 'use(total', 'first'), true);
  });

  test('an encoder inside a helper clears the sink it is for, and only that one', () => {
    const java = `class A {
  void f(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {
    String bar = new Helper().clean(request.getParameter("q"));
    response.getWriter().print(bar);
    statement.executeQuery("SELECT * FROM t WHERE q = '" + bar + "'");
  }
  private class Helper {
    public String clean(String param) {
      String bar = org.springframework.web.util.HtmlUtils.htmlEscape(param);
      return bar;
    }
  }
}`;
    const rules = m.sast.scanFile('A.java', java).map((f) => f.ruleId);
    assert.ok(!rules.includes('aise.java.xss.tainted-response'), 'HTML-escaped for the page');
    assert.ok(rules.includes('aise.java.sqli.tainted-sql-string'), 'HTML escaping does nothing for SQL');
  });

  test('a value sanitised inside a block is safe there, not before it', () => {
    const java = `class A {
  void f(javax.servlet.http.HttpServletRequest request) {
    String id = request.getParameter("id");
    if (strict) {
      int n = Integer.parseInt(id);
      use(n);
    }
    use(id);
  }
}`;
    assert.equal(taintedAt(java, 'java', 'use(n)', 'n'), false);
    assert.equal(taintedAt(java, 'java', 'use(id)', 'id'), true);
  });

  test('parameters bound from the request are sources, numbers and framework objects are not', () => {
    const java = `@RestController
class Api {
  @GetMapping("/a")
  public String a(@RequestParam String q, @RequestParam int page, String plain, HttpServletRequest request, Model model) {
    use(q, page, plain, request, model);
  }
  public String helper(String notBound) {
    use(notBound);
  }
}`;
    const at = 'use(q, page';
    assert.equal(taintedAt(java, 'java', at, 'q'), true, '@RequestParam String');
    assert.equal(taintedAt(java, 'java', at, 'page'), false, 'an int cannot carry an injection');
    assert.equal(taintedAt(java, 'java', at, 'plain'), true, 'a mapping method binds plain parameters too');
    assert.equal(taintedAt(java, 'java', at, 'request'), false, 'the request object is read through its getters');
    assert.equal(taintedAt(java, 'java', 'use(notBound)', 'notBound'), false, 'a method without a mapping is not an entry point');

    const csharp = `[ApiController]
public class UsersController : ControllerBase
{
    public IActionResult Get(string name, int id, [FromServices] Db db)
    {
        Use(name, id, db);
    }
}`;
    assert.equal(taintedAt(csharp, 'csharp', 'Use(', 'name'), true, 'an action parameter is bound from the request');
    assert.equal(taintedAt(csharp, 'csharp', 'Use(', 'id'), false);
    assert.equal(taintedAt(csharp, 'csharp', 'Use(', 'db'), false, 'injected services are not input');

    const php = `<?php
class UserController extends Controller {
    public function show(Request $request, string $slug, int $id) {
        use($slug, $id, $request);
    }
}
Route::get('/users/{name}', function ($name) {
    use($name);
});`;
    assert.equal(taintedAt(php, 'php', 'use($slug', '$slug'), true);
    assert.equal(taintedAt(php, 'php', 'use($slug', '$id'), false);
    assert.equal(taintedAt(php, 'php', 'use($slug', '$request'), false);
    assert.equal(taintedAt(php, 'php', 'use($name)', '$name'), true, 'a route closure parameter comes from the URL');
  });

  test('loop variables hold what the collection held', () => {
    const cases: Array<[Lang, string, string, string]> = [
      ['java', 'class A {\n  void f(HttpServletRequest request) {\n    for (Cookie c : request.getCookies()) {\n      use(c);\n    }\n  }\n}', 'use(c)', 'c'],
      ['csharp', 'class A {\n  void F(string[] items) {\n    var parts = Request.Query["ids"];\n    foreach (var p in parts) {\n      Use(p);\n    }\n  }\n}', 'Use(p)', 'p'],
      ['php', '<?php\nforeach ($_GET as $key => $value) {\n  use($value);\n}', 'use($value)', '$value'],
      ['go', 'func h(w http.ResponseWriter, r *http.Request) {\n\tfor _, v := range r.URL.Query()["id"] {\n\t\tuse(v)\n\t}\n}', 'use(v)', 'v'],
      ['ruby', 'def show\n  params[:ids].each do |id|\n    use(id)\n  end\nend', 'use(id)', 'id'],
    ];
    // Only languages whose sources are defined can be asserted; the rest arrive with their rule packs.
    for (const [language, source, needle, name] of cases) {
      if (!m.taint.SOURCES[m.tok.familyOf(language)].length) continue;
      assert.equal(taintedAt(source, language, needle, name), true, `${language}: ${name}`);
    }
  });

  test('declarations are told apart from reassignments', () => {
    const declares = (code: string, language: Lang) =>
      m.structure.parseAssignment(m.taint.statementsOf(language === 'php' ? `<?php ${code}` : code, language)[0], language)?.declares;
    assert.equal(declares('String sql = "a";', 'java'), true);
    assert.equal(declares('sql = "a";', 'java'), false);
    assert.equal(declares('sql += "a";', 'java'), false);
    assert.equal(declares('val x = 1', 'kotlin'), true);
    assert.equal(declares('x = 1', 'kotlin'), false);
    assert.equal(declares('x := 1', 'go'), true);
    assert.equal(declares('x = 1', 'go'), false);
    assert.equal(declares('$x = 1;', 'php'), false, 'PHP has no declarations');
  });
});
