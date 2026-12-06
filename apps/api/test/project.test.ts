/**
 * T-P1B-XFILE: following untrusted data across files, packages and function values.
 *
 * A handler reads the request in one file and hands it to a function in another that does the
 * dangerous thing. Each file on its own looks clean, so these tests scan small projects as a whole
 * and check three things: the sink in the other file is reported, the trace starts where the data
 * came in, and nothing is reported when the data only looks like it might get there (a standard
 * library call that shares a name with ours, a safe branch that reuses a variable name).
 */
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';

let sast: typeof import('../src/services/scan/sast');

before(async () => {
  sast = await import('../src/services/scan/sast');
});

function scan(files: Record<string, string>) {
  return sast.scanFiles(files).findings.map((f) => ({
    at: `${f.location.path}:${f.location.startLine}`,
    rule: f.ruleId,
    trace: f.trace.map((step) => `${step.path}:${step.line}`),
  }));
}

describe('T-P1B-XFILE calls into other files and packages', () => {
  test('Go: a package function reached from a handler reports the sink, traced from the handler', () => {
    const findings = scan({
      'server/router.go': [
        'package server',
        '',
        'import (',
        '\t"net/http"',
        '\t"example.com/app/store"',
        ')',
        '',
        'func products(w http.ResponseWriter, r *http.Request) {',
        '\tstore.GetProducts(r.FormValue("category"))',
        '}',
      ].join('\n'),
      'store/sql.go': [
        'package store',
        '',
        'import "database/sql"',
        '',
        'var db *sql.DB',
        '',
        'func GetProducts(category string) {',
        '\tdb.Query("SELECT * FROM products WHERE category = \'" + category + "\'")',
        '}',
      ].join('\n'),
    });
    const sqli = findings.find((f) => f.rule === 'aise.go.sqli.tainted-sql-string');
    assert.ok(sqli, JSON.stringify(findings));
    assert.equal(sqli.at, 'store/sql.go:8');
    assert.equal(sqli.trace[0], 'server/router.go:9', 'the trace starts at the call that carried the request');
  });

  test('Go: os.Open is the standard library, not our own Open, even when the name is unique', () => {
    const findings = scan({
      'files/open.go': ['package files', '', 'import "os"', '', 'func Open(name string) (*os.File, error) {', '\treturn os.Open(name)', '}'].join('\n'),
      'files/open_test.go': [
        'package files_test',
        '',
        'import (',
        '\t"io/ioutil"',
        '\t"example.com/app/files"',
        ')',
        '',
        'func check() {',
        '\tf, _ := ioutil.TempFile("", "x")',
        '\tfiles.Open(f.Name())',
        '}',
      ].join('\n'),
    });
    assert.deepEqual(findings, []);
  });

  test('Ruby: a class method reached from a controller, then a helper in the same class', () => {
    const findings = scan({
      'app/controllers/uploads_controller.rb': [
        'class UploadsController < ApplicationController',
        '  def upload',
        '    file = params[:upload]',
        '    Benefits.save(file)',
        '  end',
        'end',
      ].join('\n'),
      'app/models/benefits.rb': [
        'class Benefits < ApplicationRecord',
        '  def self.save(file)',
        '    full = "/data/#{file.original_filename}"',
        '    make_backup(full)',
        '  end',
        '',
        '  def self.make_backup(full)',
        '    if File.exist?(full)',
        '      system("cp #{full} /data/bak#{Time.now.to_i}")',
        '    end',
        '  end',
        'end',
      ].join('\n'),
    });
    const at = findings.map((f) => `${f.at} ${f.rule}`);
    // `.to_i` makes the timestamp safe, not the path next to it in the same string.
    assert.ok(at.includes('app/models/benefits.rb:9 aise.ruby.cmdi.tainted-command'), at.join('\n'));
    // Asking whether a file exists reads nothing and writes nothing.
    assert.ok(!at.some((f) => f.startsWith('app/models/benefits.rb:8')), at.join('\n'));
  });

  test('Ruby: Rails scope stabby lambda resolves for bare select SQLi (railsgoat e2 shape)', () => {
    const findings = scan({
      'app/controllers/admin_controller.rb': [
        'class AdminController < ApplicationController',
        '  def analytics',
        '    if params[:field].nil?',
        '      fields = "*"',
        '    else',
        '      fields = custom_fields.join(",")',
        '    end',
        '    @analytics = Analytics.hits_by_ip(params[:ip], fields)',
        '  end',
        '',
        '  def custom_fields',
        '    params.require(:field).keys',
        '  end',
        'end',
      ].join('\n'),
      'app/models/analytics.rb': [
        'class Analytics < ApplicationRecord',
        '  scope :hits_by_ip, ->(ip, col = "*") {',
        '    select("#{col}").where(ip_address: ip).order("id DESC")',
        '  }',
        'end',
      ].join('\n'),
    });
    const sqli = findings.find((f) => f.rule === 'aise.ruby.sqli.tainted-sql-string');
    assert.ok(sqli, JSON.stringify(findings));
    assert.equal(sqli.at, 'app/models/analytics.rb:3');
    assert.equal(sqli.trace[0], 'app/controllers/admin_controller.rb:8');
  });
});

describe('T-P2-XFILE JavaScript cross-file taint (Phase 2 MVP)', () => {
  test('NodeGoat e4 shape: route seeds DAO $where through getByUserIdAndThreshold', () => {
    const findings = scan({
      'app/routes/allocations.js': [
        'const AllocationsDAO = require("../data/allocations-dao").AllocationsDAO;',
        '',
        'function AllocationsHandler(db) {',
        '  const allocationsDAO = new AllocationsDAO(db);',
        '  this.displayAllocations = (req, res, next) => {',
        '    const { userId } = req.params;',
        '    const { threshold } = req.query;',
        '    allocationsDAO.getByUserIdAndThreshold(userId, threshold, (err, allocations) => {',
        '      if (err) return next(err);',
        '      res.render("allocations", { allocations });',
        '    });',
        '  };',
        '}',
        '',
        'module.exports = AllocationsHandler;',
      ].join('\n'),
      'app/data/allocations-dao.js': [
        'const AllocationsDAO = function(db){',
        '  const allocationsCol = db.collection("allocations");',
        '  this.getByUserIdAndThreshold = (userId, threshold, callback) => {',
        '    const parsedUserId = parseInt(userId);',
        '    const searchCriteria = () => {',
        '      if (threshold) {',
        '        return {',
        "          $where: `this.userId == ${parsedUserId} && this.stocks > '${threshold}'`",
        '        };',
        '      }',
        '      return { userId: parsedUserId };',
        '    };',
        '    allocationsCol.find(searchCriteria()).toArray(callback);',
        '  };',
        '};',
        'module.exports.AllocationsDAO = AllocationsDAO;',
      ].join('\n'),
    });
    const nosqli = findings.find((f) => f.rule === 'aise.javascript.nosqli.where-expression');
    assert.ok(nosqli, JSON.stringify(findings));
    assert.equal(nosqli.at, 'app/data/allocations-dao.js:8');
    assert.equal(nosqli.trace[0], 'app/routes/allocations.js:8', 'the trace starts at the call that carried the request');
  });
});

describe('T-P2-XFILE JavaScript return-taint (Phase 2 MVP)', () => {
  test('caller is tainted when a helper returns request data', () => {
    const findings = scan({
      'lib/input.js': [
        'function readName(req) {',
        '  return req.query.name;',
        '}',
        'module.exports = { readName };',
      ].join('\n'),
      'routes/greet.js': [
        'const { readName } = require("../lib/input");',
        'const { exec } = require("child_process");',
        '',
        'module.exports = function greet(req, res) {',
        '  const name = readName(req);',
        '  exec("echo " + name);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'routes/greet.js:6');
  });
});

describe('T-P2-XFILE JavaScript class methods (Phase 2 MVP)', () => {
  test('untrusted arg into a class method reaches the sink in that method', () => {
    const findings = scan({
      'services/runner.js': [
        'const { exec } = require("child_process");',
        '',
        'class Runner {',
        '  run(cmd) {',
        '    exec(cmd);',
        '  }',
        '}',
        'module.exports = { Runner };',
      ].join('\n'),
      'routes/job.js': [
        'const { Runner } = require("../services/runner");',
        '',
        'module.exports = function job(req, res) {',
        '  const runner = new Runner();',
        '  runner.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'services/runner.js:5');
    assert.equal(cmdi.trace[0], 'routes/job.js:5', 'the trace starts at the call that carried the request');
  });

  test('FunctionRef.owner disambiguates same-file class methods via qualifier', () => {
    const findings = scan({
      'routes/job.js': [
        'const { exec } = require("child_process");',
        '',
        'class Safe {',
        '  static run(cmd) {',
        '    return cmd.length;',
        '  }',
        '}',
        '',
        'class Danger {',
        '  static run(cmd) {',
        '    exec(cmd);',
        '  }',
        '}',
        '',
        'module.exports = function job(req, res) {',
        '  Danger.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'routes/job.js:11');
  });
});

describe('T-P2-XFILE JavaScript object-shape taint (Phase 2 MVP)', () => {
  test('whole req.body into find() still fires operator-injection across files', () => {
    const findings = scan({
      'data/users.js': [
        'function findUser(filter) {',
        '  return db.collection("users").find(filter).toArray();',
        '}',
        'module.exports = { findUser };',
      ].join('\n'),
      'routes/login.js': [
        'const { findUser } = require("../data/users");',
        '',
        'module.exports = function login(req, res) {',
        '  findUser(req.body);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const nosqli = findings.find((f) => f.rule === 'aise.javascript.nosqli.tainted-filter');
    assert.ok(nosqli, JSON.stringify(findings));
    assert.equal(nosqli.at, 'data/users.js:2');
  });
});

describe('T-P2-XFILE JavaScript require-graph (Phase 2 MVP)', () => {
  test('require picks the module with the sink when two files share a name', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
    assert.ok(!findings.some((f) => f.at.startsWith('lib/safe.js')), 'safe module must not be chosen');
  });
});

describe('T-P2-XFILE JavaScript exports property arrows (Phase 2 MVP)', () => {
  test('exports.run = (cmd) => indexes and follows require', () => {
    const findings = scan({
      'lib/safe.js': [
        'exports.run = (cmd) => {',
        '  return cmd.length;',
        '};',
      ].join('\n'),
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => {',
        '  exec(cmd);',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('exports.run = (cmd) => expr indexes expression-body arrow', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('module.exports.run = (cmd) => expr indexes expression-body property', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('module.exports = { get run() { return (cmd) => expr } } indexes getter callable', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = {',
        '  get run() {',
        '    return (cmd) => exec(cmd);',
        '  },',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:4');
  });

  test('get run() { return function(cmd){…} } indexes returned function', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = {',
        '  get run() {',
        '    return function(cmd) { exec(cmd); };',
        '  },',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:4');
  });

  test('Promise.resolve(require).then((run) => run(cmd)) binds then param', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'module.exports = function route(req, res) {',
        '  Promise.resolve(require("../lib/danger")).then((run) => run(req.query.cmd));',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const run = await Promise.resolve(require) binds default export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'module.exports = async function route(req, res) {',
        '  const run = await Promise.resolve(require("../lib/danger"));',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('require("./danger")().run invokes factory export method', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = () => ({',
        '  run(cmd) { exec(cmd); },',
        '});',
      ].join('\n'),
      'routes/job.js': [
        'module.exports = function route(req, res) {',
        '  require("../lib/danger")().run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('const api = make(); api.run follows factory require', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = () => ({',
        '  run(cmd) { exec(cmd); },',
        '});',
      ].join('\n'),
      'routes/job.js': [
        'const make = require("../lib/danger");',
        'const api = make();',
        '',
        'module.exports = function route(req, res) {',
        '  api.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('class field run = (cmd) => expr indexes with owner', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'class X {',
        '  run = (cmd) => exec(cmd);',
        '}',
        'module.exports = { X };',
      ].join('\n'),
      'routes/job.js': [
        'const { X } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  new X().run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('get run() { return _run } follows same-file arrow binding', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'let _run = (cmd) => exec(cmd);',
        'module.exports = {',
        '  get run() { return _run; },',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('export = function run works with import x = require', () => {
    const findings = scan({
      'lib/danger.ts': [
        'import { exec } from "child_process";',
        'export = function run(cmd: string) { exec(cmd); };',
      ].join('\n'),
      'routes/job.ts': [
        'import run = require("../lib/danger");',
        '',
        'export default function route(req: any, res: any) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.ts:2');
  });

  test('require("./danger")(cmd) invokes the module default export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'module.exports = function route(req, res) {',
        '  require("../lib/danger")(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('exports["run"] = (cmd) => indexes bracket property export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports["run"] = (cmd) => {',
        '  exec(cmd);',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('module.exports = { ["run"]: (cmd) => expr } indexes computed property', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = { ["run"]: (cmd) => exec(cmd) };',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('module.exports = function run is callable via require()', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = function run(cmd) {',
        '  exec(cmd);',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const run = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('module.exports = (cmd) => expr is callable via require()', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const run = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const { run: job } = require renames the export locally', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => {',
        '  exec(cmd);',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run: job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('module.exports = { job: require(x).run } renames member forward', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': ['module.exports = { job: require("./core").run };'].join('\n'),
      'routes/job.js': [
        'const { job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('exports.job = require(x).run renames member forward', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': ['exports.job = require("./core").run;'].join('\n'),
      'routes/job.js': [
        'const { job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('exports.job = core.run follows require-bound member', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': [
        'const core = require("./core");',
        'exports.job = core.run;',
      ].join('\n'),
      'routes/job.js': [
        'const { job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('const { run: job } = require; exports.job = job re-exports rename', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': [
        'const { run: job } = require("./core");',
        'exports.job = job;',
      ].join('\n'),
      'routes/job.js': [
        'const { job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('exports["job"] = require(x).run bracket member forward', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': ['exports["job"] = require("./core").run;'].join('\n'),
      'routes/job.js': [
        'const { job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('module.exports = { ["job"]: require(x).run } computed forward', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': ['module.exports = { ["job"]: require("./core").run };'].join('\n'),
      'routes/job.js': [
        'const { job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('api["run"](cmd) bracket member call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api["run"](req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('Reflect.get(api, "run")(cmd) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  Reflect.get(api, "run")(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('exports.job = require(x) forwards whole-module default as named', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'module.exports = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': ['exports.job = require("./core");'].join('\n'),
      'routes/job.js': [
        'const { job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('module.exports = { job: require(x) } forwards whole-module default', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'module.exports = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': ['module.exports = { job: require("./core") };'].join('\n'),
      'routes/job.js': [
        'const { job } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('run.call(null, cmd) reaches the export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run.call(null, req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('api?.run?.(cmd) optional call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api?.run?.(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const k = "run"; api[k](cmd) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        'const k = "run";',
        '',
        'module.exports = function route(req, res) {',
        '  api[k](req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('api?.["run"]?.(cmd) optional bracket call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api?.["run"]?.(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('run.apply(null, [cmd]) reaches the export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run.apply(null, [req.query.cmd]);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('module.exports = { run: (cmd) => expr } indexes expression-body object property', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = { run: (cmd) => exec(cmd) };',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('module.exports = { run: (cmd) => } indexes inline object-literal export', () => {
    const findings = scan({
      'lib/safe.js': [
        'module.exports = {',
        '  run: (cmd) => {',
        '    return cmd.length;',
        '  },',
        '};',
      ].join('\n'),
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = {',
        '  run: (cmd) => {',
        '    exec(cmd);',
        '  },',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:4');
  });

  test('module.exports = { run: function (cmd) } indexes inline function property', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = {',
        '  run: function (cmd) {',
        '    exec(cmd);',
        '  },',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:4');
  });
});

describe('T-P2-XFILE JavaScript dynamic require (Phase 2 MVP)', () => {
  test('require(mod) follows a same-file string constant', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'routes/job.js': [
        "const mod = '../lib/danger';",
        'const { run } = require(mod);',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
    assert.ok(!findings.some((f) => f.at.startsWith('lib/safe.js')), 'safe module must not be chosen');
  });

  test('await import("./danger") binds like require', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'export { run };',
      ].join('\n'),
      'routes/job.js': [
        'async function job(req, res) {',
        '  const { run } = await import("../lib/danger");',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '}',
        'export default job;',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('require("./lib/" + name) joins string consts', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'routes/job.js': [
        "const name = 'danger';",
        'const { run } = require("../lib/" + name);',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });
});

describe('T-P2-XFILE JavaScript re-exports (Phase 2 MVP)', () => {
  test('barrel export { run } from follows to the sink module', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/index.js': ['export { run } from "./danger";'].join('\n'),
      'routes/job.js': [
        'import { run } from "../lib";',
        '',
        'export default function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
    assert.ok(!findings.some((f) => f.at.startsWith('lib/safe.js')), 'safe module must not be chosen');
  });

  test('import run from follows export default (cmd) => expr', () => {
    const findings = scan({
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'export default (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        "import run from '../lib/danger';",
        '',
        'export default function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('import handler from "./danger" follows export default function', () => {
    const findings = scan({
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'export default function run(cmd) {',
        '  exec(cmd);',
        '}',
      ].join('\n'),
      'routes/job.js': [
        "import handler from '../lib/danger';",
        '',
        'export default function job(req, res) {',
        '  handler(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('import handler from follows export { run as default }', () => {
    const findings = scan({
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'export { run as default };',
      ].join('\n'),
      'routes/job.js': [
        "import handler from '../lib/danger';",
        '',
        'export default function job(req, res) {',
        '  handler(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('export { run as job } from "./danger" rename re-export follows to the sink', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/index.js': ['export { run as job } from "./danger";'].join('\n'),
      'routes/job.js': [
        'import { job } from "../lib";',
        '',
        'export default function route(req, res) {',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
    assert.ok(!findings.some((f) => f.at.startsWith('lib/safe.js')), 'safe module must not be chosen');
  });

  test('barrel export { run as job } then import { job as task } chains both renames', () => {
    const findings = scan({
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/index.js': ['export { run as job } from "./danger";'].join('\n'),
      'routes/job.js': [
        'import { job as task } from "../lib";',
        '',
        'export default function route(req, res) {',
        '  task(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('export * from "./danger" star re-export follows to the sink', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/index.js': ['export * from "./danger";'].join('\n'),
      'routes/job.js': [
        'import { run } from "../lib";',
        '',
        'export default function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
    assert.ok(!findings.some((f) => f.at.startsWith('lib/safe.js')), 'safe module must not be chosen');
  });

  test('two-hop barrel chain follows to the sink module', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/danger.js': [
        'import { exec } from "child_process";',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'export { run };',
      ].join('\n'),
      'lib/mid.js': ['export { run } from "./danger";'].join('\n'),
      'lib/index.js': ['export { run } from "./mid";'].join('\n'),
      'routes/job.js': [
        'import { run } from "../lib";',
        '',
        'export default function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('module.exports = require("./danger") star re-export follows to the sink', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'lib/index.js': ['module.exports = require("./danger");'].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('module.exports = { ...require("./danger") } spread barrel follows to the sink', () => {
    const findings = scan({
      'lib/safe.js': [
        'function run(cmd) {',
        '  return cmd.length;',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'function run(cmd) {',
        '  exec(cmd);',
        '}',
        'module.exports = { run };',
      ].join('\n'),
      'lib/index.js': ['module.exports = { ...require("./danger") };'].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib");',
        '',
        'module.exports = function job(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
    assert.ok(!findings.some((f) => f.at.startsWith('lib/safe.js')), 'safe module must not be chosen');
  });
});

describe('T-P2-XFILE Python cross-file taint (Phase 2 MVP)', () => {
  test('pygoat e11 shape: route seeds helper Popen through run_nmap', () => {
    const findings = scan({
      'introduction/views.py': [
        'from flask import request',
        'from introduction.util import command_out',
        '',
        '@app.route("/mitre/17/lab/api", methods=["POST"])',
        'def mitre_lab_17_api():',
        '    ip = request.form.get("ip")',
        '    command = "nmap " + ip',
        '    res, err = command_out(command)',
        '    return res',
      ].join('\n'),
      'introduction/util.py': [
        'import subprocess',
        '',
        'def command_out(command):',
        '    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)',
        '    return process.communicate()',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/util.py:4');
    assert.equal(cmdi.trace[0], 'introduction/views.py:8', 'the trace starts at the call that carried the request');
  });

  test('from introduction.util import * binds command_out to the util module', () => {
    const findings = scan({
      'introduction/safe.py': [
        'def command_out(command):',
        '    return len(command)',
      ].join('\n'),
      'introduction/util.py': [
        'import subprocess',
        '',
        'def command_out(command):',
        '    subprocess.Popen(command, shell=True)',
        'def _private(command):',
        '    pass',
      ].join('\n'),
      'introduction/views.py': [
        'from flask import request',
        'from introduction.util import *',
        '',
        '@app.route("/x")',
        'def view():',
        '    command_out(request.form.get("cmd"))',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/util.py:4');
    assert.ok(!findings.some((f) => f.at.startsWith('introduction/safe.py')), 'safe module must not be chosen');
  });

  test('from introduction.util import * respects __all__', () => {
    const findings = scan({
      'introduction/safe.py': [
        'def command_out(command):',
        '    return len(command)',
      ].join('\n'),
      'introduction/util.py': [
        '__all__ = ["command_out"]',
        'import subprocess',
        '',
        'def command_out(command):',
        '    subprocess.Popen(command, shell=True)',
        'def other(command):',
        '    return command',
      ].join('\n'),
      'introduction/views.py': [
        'from flask import request',
        'from introduction.util import *',
        '',
        '@app.route("/x")',
        'def view():',
        '    command_out(request.form.get("cmd"))',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/util.py:5');
  });

  test('from introduction import util; util.command_out prefers the util module', () => {
    const findings = scan({
      'introduction/safe.py': [
        'def command_out(command):',
        '    return len(command)',
      ].join('\n'),
      'introduction/util.py': [
        'import subprocess',
        '',
        'def command_out(command):',
        '    subprocess.Popen(command, shell=True)',
      ].join('\n'),
      'introduction/views.py': [
        'from flask import request',
        'from introduction import util',
        '',
        '@app.route("/x")',
        'def view():',
        '    util.command_out(request.form.get("cmd"))',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/util.py:4');
    assert.ok(!findings.some((f) => f.at.startsWith('introduction/safe.py')), 'safe module must not be chosen');
  });

  test('import introduction; introduction.util.command_out prefers the util module', () => {
    const findings = scan({
      'introduction/safe.py': [
        'def command_out(command):',
        '    return len(command)',
      ].join('\n'),
      'introduction/util.py': [
        'import subprocess',
        '',
        'def command_out(command):',
        '    subprocess.Popen(command, shell=True)',
      ].join('\n'),
      'introduction/views.py': [
        'from flask import request',
        'import introduction',
        '',
        '@app.route("/x")',
        'def view():',
        '    introduction.util.command_out(request.form.get("cmd"))',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/util.py:4');
    assert.ok(!findings.some((f) => f.at.startsWith('introduction/safe.py')), 'safe module must not be chosen');
  });

  test('const exp = module.exports; exp.run = indexes export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'const exp = module.exports;',
        'exp.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('@property returning lambda is invoked as H().run(cmd)', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'class H:',
        '  @property',
        '  def run(self):',
        '    return lambda cmd: subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import H',
        'def route(request):',
        '    H().run(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:5');
  });

  test('(api.run || void 0)(cmd) void-fallback call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  (api.run || void 0)(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('AsyncFunction / GeneratorFunction string body export', () => {
    const findings = scan({
      'lib/run.js': [
        'const AsyncFunction = Object.getPrototypeOf(async function(){}).constructor;',
        'module.exports = {',
        '  run: new AsyncFunction("cmd", "require(\\"child_process\\").execSync(cmd)"),',
        '};',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const { run } = require('../lib/run');",
        'module.exports = async function (req, res) {',
        '  await run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('Path alias P(q).open', () => {
    const findings = scan({
      'routes/job.py': [
        'from pathlib import Path',
        'P = Path',
        '',
        'def handle(request):',
        '    P(request.GET.get("q")).open()',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.python.path.tainted-path'),
      JSON.stringify(findings),
    );
  });

  test('yaml as y / from yaml import load + (0,Function) + Function.bind + execFileSync.bind()', () => {
    for (const [label, src] of [
      [
        'yaml as y',
        [
          'import yaml as y',
          '',
          'def handle(request):',
          '    y.unsafe_load(request.GET.get("q"))',
          '',
        ].join('\n'),
      ],
      [
        'from yaml import load',
        [
          'from yaml import load',
          '',
          'def handle(request):',
          '    load(request.GET.get("q"))',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({ 'routes/job.py': src });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.deserialize.unsafe-load'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, src, rule] of [
      [
        '(0, Function)',
        [
          'module.exports = function (req, res) {',
          '  (0, Function)("return " + req.query.cmd)();',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.eval.tainted-code',
      ],
      [
        'Function.bind',
        [
          'module.exports = function (req, res) {',
          '  Function.bind(null, "return " + req.query.cmd)()();',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.eval.tainted-code',
      ],
      [
        'execFileSync.bind()',
        [
          'const { execFileSync } = require("child_process");',
          'module.exports = function (req, res) {',
          '  execFileSync.bind(null, "/bin/sh")(["-c", req.query.cmd]);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.cmdi.tainted-command',
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('subprocess as sp + setImmediate/nextTick(Function)', () => {
    const sp = scan({
      'routes/job.py': [
        'import subprocess as sp',
        '',
        'def handle(request):',
        '    sp.call(request.GET.get("q"), shell=True)',
        '',
      ].join('\n'),
    });
    assert.ok(
      sp.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(sp),
    );

    for (const [label, src] of [
      [
        'setImmediate',
        [
          'module.exports = function (req, res) {',
          '  setImmediate(Function, "return " + req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'nextTick',
        [
          'module.exports = function (req, res) {',
          '  process.nextTick(Function, "return " + req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      assert.ok(
        findings.find((f) => f.rule === 'aise.javascript.eval.tainted-code'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('from shutil import rmtree + requests as r + setTimeout(Function)', () => {
    const sh = scan({
      'routes/job.py': [
        'from shutil import rmtree',
        '',
        'def handle(request):',
        '    rmtree(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      sh.find((f) => f.rule === 'aise.python.path.tainted-path'),
      JSON.stringify(sh),
    );

    const req = scan({
      'routes/job.py': [
        'import requests as r',
        '',
        'def handle(request):',
        '    r.get(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      req.find((f) => f.rule === 'aise.python.ssrf.tainted-url'),
      JSON.stringify(req),
    );

    const st = scan({
      'routes/job.js': [
        'module.exports = function (req, res) {',
        '  setTimeout(Function, 0, "return " + req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      st.find((f) => f.rule === 'aise.javascript.eval.tainted-code'),
      JSON.stringify(st),
    );
  });

  test('from os import system + o.system + bracket/Reflect/Object.assign innerHTML + execSync.bind()', () => {
    for (const [label, src] of [
      [
        'from os import system',
        [
          'from os import system',
          '',
          'def handle(request):',
          '    system(request.GET.get("q"))',
          '',
        ].join('\n'),
      ],
      [
        'from os import system as run',
        [
          'from os import system as run',
          '',
          'def handle(request):',
          '    run(request.GET.get("q"))',
          '',
        ].join('\n'),
      ],
      [
        'import os as o',
        [
          'import os as o',
          '',
          'def handle(request):',
          '    o.system(request.GET.get("q"))',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({ 'routes/job.py': src });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, src] of [
      [
        'bracket innerHTML',
        [
          'module.exports = function (req, res) {',
          '  const el = document.getElementById("x");',
          '  el["innerHTML"] = req.query.q;',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Reflect.set',
        [
          'module.exports = function (req, res) {',
          '  const el = document.getElementById("x");',
          '  Reflect.set(el, "innerHTML", req.query.q);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Object.assign',
        [
          'module.exports = function (req, res) {',
          '  const el = document.getElementById("x");',
          '  Object.assign(el, { innerHTML: req.query.q });',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Object.defineProperty',
        [
          'module.exports = function (req, res) {',
          '  const el = document.getElementById("x");',
          '  Object.defineProperty(el, "innerHTML", { value: req.query.q });',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'execSync.bind()',
        [
          'const { execSync } = require("child_process");',
          'module.exports = function (req, res) {',
          '  execSync.bind(null)(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      const rule =
        label === 'execSync.bind()'
          ? 'aise.javascript.cmdi.tainted-command'
          : 'aise.javascript.xss.tainted-html';
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('jquery html.bind + from subprocess import call + os.execl export', () => {
    const jq = scan({
      'routes/job.js': [
        'module.exports = function (req, res) {',
        '  const set = $("#x").html.bind($("#x"));',
        '  set(req.query.q);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      jq.find((f) => f.rule === 'aise.javascript.xss.library-html-sink'),
      JSON.stringify(jq),
    );

    const sub = scan({
      'routes/job.py': [
        'from subprocess import call',
        '',
        'def handle(request):',
        '    call(request.GET.get("q"), shell=True)',
        '',
      ].join('\n'),
    });
    assert.ok(
      sub.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(sub),
    );

    const execl = scan({
      'mod.py': ['import os', 'run = os.execl', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    run("/bin/sh", "sh", "-c", request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      execl.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(execl),
    );
  });

  test('factory return os.system/partial + pickle as p + execFileSync.call', () => {
    for (const [label, mod] of [
      [
        'return os.system',
        ['import os', 'def make():', '    return os.system', ''].join('\n'),
      ],
      [
        'return partial',
        [
          'import functools, os',
          'def make():',
          '    return functools.partial(os.system)',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({
        'mod.py': mod,
        'routes/job.py': [
          'from mod import make',
          '',
          'def handle(request):',
          '    make()(request.GET.get("q"))',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    const pickleAs = scan({
      'routes/job.py': [
        'import pickle as p',
        '',
        'def handle(request):',
        '    p.loads(request.body)',
        '',
      ].join('\n'),
    });
    assert.ok(
      pickleAs.find((f) => f.rule === 'aise.python.deserialize.unsafe-load'),
      JSON.stringify(pickleAs),
    );

    const efc = scan({
      'routes/job.js': [
        'const { execFileSync } = require("child_process");',
        'module.exports = function (req, res) {',
        '  execFileSync.call(null, "/bin/sh", ["-c", req.query.cmd]);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      efc.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(efc),
    );
  });

  test('axios get rename + document.write.bind + pickle/yaml from-import', () => {
    for (const [label, src, rule] of [
      [
        'axios destructure',
        [
          'const { get } = require("axios");',
          'module.exports = function (req, res) {',
          '  get(req.query.url);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.ssrf.tainted-url',
      ],
      [
        'axios import as',
        [
          'import { get as g } from "axios";',
          'export default function (req, res) {',
          '  g(req.query.url);',
          '}',
          '',
        ].join('\n'),
        'aise.javascript.ssrf.tainted-url',
      ],
      [
        'document.write.bind',
        [
          'module.exports = function (req, res) {',
          '  const w = document.write.bind(document);',
          '  w(req.query.q);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.xss.tainted-html',
      ],
      [
        'insertAdjacentHTML.bind',
        [
          'module.exports = function (req, res) {',
          '  const el = document.getElementById("x");',
          '  const set = el.insertAdjacentHTML.bind(el, "beforeend");',
          '  set(req.query.q);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.xss.tainted-html',
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, src, rule] of [
      [
        'pickle loads',
        [
          'from pickle import loads',
          '',
          'def handle(request):',
          '    loads(request.body)',
          '',
        ].join('\n'),
        'aise.python.deserialize.unsafe-load',
      ],
      [
        'yaml unsafe_load',
        [
          'from yaml import unsafe_load',
          '',
          'def handle(request):',
          '    unsafe_load(request.GET.get("q"))',
          '',
        ].join('\n'),
        'aise.python.deserialize.unsafe-load',
      ],
    ] as const) {
      const findings = scan({ 'routes/job.py': src });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('from-import SSRF/redirect + location.assign.bind + spawnSync.apply + execSync.call.bind', () => {
    for (const [label, src, rule] of [
      [
        'from requests import get',
        [
          'from requests import get',
          '',
          'def handle(request):',
          '    get(request.GET.get("q"))',
          '',
        ].join('\n'),
        'aise.python.ssrf.tainted-url',
      ],
      [
        'redirect as go',
        [
          'from flask import redirect as go',
          '',
          'def handle(request):',
          '    return go(request.GET.get("q"))',
          '',
        ].join('\n'),
        'aise.python.redirect.tainted-url',
      ],
      [
        'urlopen import',
        [
          'from urllib.request import urlopen',
          '',
          'def handle(request):',
          '    urlopen(request.GET.get("q"))',
          '',
        ].join('\n'),
        'aise.python.ssrf.tainted-url',
      ],
      [
        'HttpResponseRedirect export',
        null,
        'aise.python.redirect.tainted-url',
      ],
    ] as const) {
      const findings =
        label === 'HttpResponseRedirect export'
          ? scan({
              'mod.py': [
                'from django.http import HttpResponseRedirect',
                'go = HttpResponseRedirect',
                '',
              ].join('\n'),
              'routes/job.py': [
                'from mod import go',
                '',
                'def handle(request):',
                '    return go(request.GET.get("q"))',
                '',
              ].join('\n'),
            })
          : scan({ 'routes/job.py': src! });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, src, rule] of [
      [
        'location.assign.bind',
        [
          'module.exports = function (req, res) {',
          '  const go = location.assign.bind(location);',
          '  go(req.query.url);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.redirect.tainted-url',
      ],
      [
        'spawnSync.apply',
        [
          'const { spawnSync } = require("child_process");',
          'module.exports = function (req, res) {',
          '  spawnSync.apply(null, [req.query.cmd, { shell: true }]);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.cmdi.tainted-command',
      ],
      [
        'execSync.call.bind',
        [
          'const { execSync } = require("child_process");',
          'const run = execSync.call.bind(execSync, null);',
          'module.exports = function (req, res) {',
          '  run(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.cmdi.tainted-command',
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('SSRF/redirect aliases + execFileSync.apply + Function.prototype.apply.call', () => {
    for (const [label, src, rule] of [
      [
        'fetch rename',
        [
          'const get = fetch;',
          'module.exports = function (req, res) {',
          '  get(req.query.url);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.ssrf.tainted-url',
      ],
      [
        'axios.get.bind',
        [
          'const axios = require("axios");',
          'const get = axios.get.bind(axios);',
          'module.exports = function (req, res) {',
          '  get(req.query.url);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.ssrf.tainted-url',
      ],
      [
        'res.redirect.bind',
        [
          'module.exports = function (req, res) {',
          '  const go = res.redirect.bind(res);',
          '  go(req.query.url);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.redirect.tainted-url',
      ],
      [
        'execFileSync.apply',
        [
          'const { execFileSync } = require("child_process");',
          'module.exports = function (req, res) {',
          '  execFileSync.apply(null, ["/bin/sh", ["-c", req.query.cmd]]);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.cmdi.tainted-command',
      ],
      [
        'Function.prototype.apply.call',
        [
          'const { execSync } = require("child_process");',
          'module.exports = function (req, res) {',
          '  Function.prototype.apply.call(execSync, null, [req.query.cmd]);',
          '};',
          '',
        ].join('\n'),
        'aise.javascript.cmdi.tainted-command',
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, mod, rule] of [
      [
        'requests.get',
        ['import requests', 'get = requests.get', ''].join('\n'),
        'aise.python.ssrf.tainted-url',
      ],
      [
        'urlopen',
        ['import urllib.request', 'open_url = urllib.request.urlopen', ''].join('\n'),
        'aise.python.ssrf.tainted-url',
      ],
      [
        'redirect',
        ['from flask import redirect', 'go = redirect', ''].join('\n'),
        'aise.python.redirect.tainted-url',
      ],
    ] as const) {
      const findings = scan({
        'mod.py': mod,
        'routes/job.py': [
          `from mod import ${label === 'redirect' ? 'go' : label === 'urlopen' ? 'open_url' : 'get'}`,
          '',
          'def handle(request):',
          `    ${label === 'redirect' ? 'return go' : label === 'urlopen' ? 'open_url' : 'get'}(request.GET.get("q"))`,
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('db.query.bind + from_string export + itemgetter system', () => {
    const qbind = scan({
      'routes/job.js': [
        'const { Client } = require("pg");',
        'const c = new Client();',
        'const q = c.query.bind(c);',
        'module.exports = function (req, res) {',
        '  q("select " + req.query.sql);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      qbind.find((f) => f.rule === 'aise.javascript.sqli.tainted-sql-string'),
      JSON.stringify(qbind),
    );

    const fs = scan({
      'mod.py': [
        'from jinja2 import Environment',
        'env = Environment()',
        'run = env.from_string',
        '',
      ].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    run(request.GET.get("q")).render()',
        '',
      ].join('\n'),
    });
    assert.ok(
      fs.find((f) => f.rule === 'aise.python.ssti.tainted-template'),
      JSON.stringify(fs),
    );

    const ig = scan({
      'routes/job.py': [
        'import operator, os',
        '',
        'def handle(request):',
        '    operator.itemgetter("system")(os.__dict__)(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      ig.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(ig),
    );
  });

  test('getattr/bracket execute + methodcaller system', () => {
    for (const [label, src] of [
      [
        'getattr',
        [
          'def handle(request, cur):',
          '    getattr(cur, "execute")("select " + request.GET.get("q"))',
          '',
        ].join('\n'),
      ],
      [
        'bracket',
        [
          'def handle(request, cur):',
          '    cur["execute"]("select " + request.GET.get("q"))',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({ 'routes/job.py': src });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.sqli.tainted-sql-string'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    const mc = scan({
      'routes/job.py': [
        'import operator, os',
        '',
        'def handle(request):',
        '    operator.methodcaller("system", request.GET.get("q"))(os)',
        '',
      ].join('\n'),
    });
    assert.ok(
      mc.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(mc),
    );
  });

  test('render_template_string/Markup export + execFileSync.bind partial', () => {
    for (const [label, mod, rule] of [
      [
        'render_template_string',
        ['from flask import render_template_string', 'run = render_template_string', ''].join('\n'),
        'aise.python.ssti.tainted-template',
      ],
      [
        'Markup',
        ['from markupsafe import Markup', 'run = Markup', ''].join('\n'),
        'aise.python.xss.unescaped-markup',
      ],
    ] as const) {
      const findings = scan({
        'mod.py': mod,
        'routes/job.py': [
          'from mod import run',
          '',
          'def handle(request):',
          '    run(request.GET.get("q"))',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    const partial = scan({
      'routes/job.js': [
        'const { execFileSync } = require("child_process");',
        'const run = execFileSync.bind(null, "/bin/sh");',
        'module.exports = function (req, res) {',
        '  run(["-c", req.query.cmd]);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      partial.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(partial),
    );
  });

  test('shutil/Template export + execSync.bind + os.system.__call__ + new Function alias', () => {
    for (const [label, mod, route, rule] of [
      [
        'shutil.rmtree',
        ['import shutil', 'run = shutil.rmtree', ''].join('\n'),
        [
          'from mod import run',
          '',
          'def handle(request):',
          '    run(request.GET.get("q"))',
          '',
        ].join('\n'),
        'aise.python.path.tainted-path',
      ],
      [
        'Template',
        ['from jinja2 import Template', 'T = Template', ''].join('\n'),
        [
          'from mod import T',
          '',
          'def handle(request):',
          '    T(request.GET.get("q")).render()',
          '',
        ].join('\n'),
        'aise.python.ssti.tainted-template',
      ],
    ] as const) {
      const findings = scan({ 'mod.py': mod, 'routes/job.py': route });
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    const bind = scan({
      'routes/job.js': [
        'const { execSync } = require("child_process");',
        'const run = execSync.bind(null);',
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      bind.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(bind),
    );

    const call = scan({
      'routes/job.py': [
        'import os',
        '',
        'def handle(request):',
        '    os.system.__call__(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      call.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(call),
    );

    const fnAlias = scan({
      'routes/job.js': [
        'const F = Function;',
        'module.exports = function (req, res) {',
        '  (new F("return " + req.query.cmd))();',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      fnAlias.find((f) => f.rule === 'aise.javascript.eval.tainted-code'),
      JSON.stringify(fnAlias),
    );
  });

  test('operator.call os.system + fs.readFileSync rename + open/os.remove export', () => {
    const op = scan({
      'routes/job.py': [
        'import operator, os',
        '',
        'def handle(request):',
        '    operator.call(os.system, request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      op.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(op),
    );

    const fsRename = scan({
      'routes/job.js': [
        'const { readFileSync: read } = require("fs");',
        'module.exports = function (req, res) {',
        '  read(req.query.path);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      fsRename.find((f) => f.rule === 'aise.javascript.path.tainted-path'),
      JSON.stringify(fsRename),
    );

    for (const [label, mod] of [
      ['open', ['run = open', ''].join('\n')],
      ['os.remove', ['import os', 'run = os.remove', ''].join('\n')],
    ] as const) {
      const findings = scan({
        'mod.py': mod,
        'routes/job.py': [
          'from mod import run',
          '',
          'def handle(request):',
          '    run(request.GET.get("q"))',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.path.tainted-path'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('cross-spawn/zx/vm rename + builtins.eval/compile export', () => {
    for (const [label, src] of [
      [
        'cross-spawn',
        [
          'const spawn = require("cross-spawn");',
          'const run = spawn.sync;',
          'module.exports = function (req, res) {',
          '  run("sh", ["-c", req.query.cmd]);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'zx alias',
        [
          'import { $ as sh } from "zx";',
          'export default async function (req, res) {',
          '  await sh`echo ${req.query.cmd}`;',
          '}',
          '',
        ].join('\n'),
      ],
      [
        'vm.runInNewContext',
        [
          'const vm = require("vm");',
          'module.exports = { run: vm.runInNewContext };',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const files =
        label === 'vm.runInNewContext'
          ? {
              'lib/run.js': src,
              'routes/job.js': [
                "const { run } = require('../lib/run');",
                'module.exports = function (req, res) {',
                '  run(req.query.cmd);',
                '};',
                '',
              ].join('\n'),
            }
          : { 'routes/job.js': src };
      const findings = scan(files);
      const rule =
        label === 'vm.runInNewContext'
          ? 'aise.javascript.eval.tainted-code'
          : 'aise.javascript.cmdi.tainted-command';
      assert.ok(
        findings.find((f) => f.rule === rule),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, mod] of [
      ['builtins.eval', ['import builtins', 'run = builtins.eval', ''].join('\n')],
      ['compile', ['run = compile', ''].join('\n')],
    ] as const) {
      const findings = scan({
        'mod.py': mod,
        'routes/job.py':
          label === 'compile'
            ? [
                'from mod import run',
                '',
                'def handle(request):',
                '    run(request.GET.get("q"), "<q>", "exec")',
                '',
              ].join('\n')
            : [
                'from mod import run',
                '',
                'def handle(request):',
                '    run(request.GET.get("q"))',
                '',
              ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.codei.tainted-eval'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('shelljs/execa rename + eval export + Deno.Command alias', () => {
    for (const [label, src] of [
      [
        'shelljs',
        [
          'const { exec: run } = require("shelljs");',
          'module.exports = function (req, res) {',
          '  run(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'execa',
        [
          'const { command: run } = require("execa");',
          'module.exports = async function (req, res) {',
          '  await run(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Deno.Command alias',
        [
          'const C = Deno.Command;',
          'module.exports = function (req, res) {',
          '  new C("sh", { args: ["-c", req.query.cmd] });',
          '};',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      assert.ok(
        findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    const ev = scan({
      'mod.py': ['run = eval', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    run(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      ev.find((f) => f.rule === 'aise.python.codei.tainted-eval'),
      JSON.stringify(ev),
    );
  });

  test('Bun.spawn rename + execFile -c rename + os.popen/pty/commands export', () => {
    for (const [label, src] of [
      [
        'Bun destructure',
        [
          'const { spawn: x } = Bun;',
          'module.exports = function (req, res) {',
          '  x(["sh", "-c", req.query.cmd]);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Bun member',
        [
          'const x = Bun.spawn;',
          'module.exports = function (req, res) {',
          '  x(["sh", "-c", req.query.cmd]);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'execFile -c',
        [
          'const { execFileSync: x } = require("child_process");',
          'module.exports = function (req, res) {',
          '  x("/bin/sh", ["-c", req.query.cmd]);',
          '};',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      assert.ok(
        findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, mod] of [
      ['os.popen', ['import os', 'run = os.popen', ''].join('\n')],
      ['pty.spawn', ['import pty', 'run = pty.spawn', ''].join('\n')],
      ['commands.getoutput', ['import commands', 'run = commands.getoutput', ''].join('\n')],
    ] as const) {
      const findings = scan({
        'mod.py': mod,
        'routes/job.py': [
          'from mod import run',
          '',
          'def handle(request):',
          '    run(request.GET.get("q"))',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('os.system/subprocess export + SimpleNamespace + Function alias F', () => {
    for (const [label, mod] of [
      ['os.system', ['import os', 'run = os.system', ''].join('\n')],
      ['subprocess.call', ['import subprocess', 'run = subprocess.call', ''].join('\n')],
      [
        'getattr __import__',
        ['run = getattr(__import__("os"), "system")', ''].join('\n'),
      ],
      [
        'SimpleNamespace',
        [
          'from types import SimpleNamespace',
          'import os',
          'ns = SimpleNamespace(run=os.system)',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const consumer =
        label === 'SimpleNamespace'
          ? [
              'from mod import ns',
              '',
              'def handle(request):',
              '    ns.run(request.GET.get("q"))',
              '',
            ].join('\n')
          : label === 'subprocess.call'
            ? [
                'from mod import run',
                '',
                'def handle(request):',
                '    run(request.GET.get("q"), shell=True)',
                '',
              ].join('\n')
            : [
                'from mod import run',
                '',
                'def handle(request):',
                '    run(request.GET.get("q"))',
                '',
              ].join('\n');
      const findings = scan({ 'mod.py': mod, 'routes/job.py': consumer });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, lib] of [
      [
        'const F = Function',
        [
          'const F = Function;',
          'module.exports = {',
          '  run: F("cmd", "require(\\"child_process\\").execSync(cmd)"),',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'eval Function',
        [
          'const F = eval("Function");',
          'module.exports = {',
          '  run: F("cmd", "require(\\"child_process\\").execSync(cmd)"),',
          '};',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({
        'lib/run.js': lib,
        'routes/job.js': [
          "const { run } = require('../lib/run');",
          'module.exports = function (req, res) {',
          '  run(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('Function.call/apply/bind ctor + vars(os)/attrgetter export + spawnSync rename', () => {
    for (const [label, lib] of [
      [
        'Function.call',
        [
          'module.exports = {',
          '  run: Function.call(null, "cmd", "require(\\"child_process\\").execSync(cmd)"),',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Function.apply',
        [
          'module.exports = {',
          '  run: Function.apply(null, ["cmd", "require(\\"child_process\\").execSync(cmd)"]),',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Function.bind',
        [
          'module.exports = {',
          '  run: Function.bind(null, "cmd", "require(\\"child_process\\").execSync(cmd)")(),',
          '};',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({
        'lib/run.js': lib,
        'routes/job.js': [
          "const { run } = require('../lib/run');",
          'module.exports = function (req, res) {',
          '  run(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    for (const [label, mod] of [
      ['vars(os)', ['import os', 'run = vars(os)["system"]', ''].join('\n')],
      [
        'attrgetter',
        ['import os, operator', 'run = operator.attrgetter("system")(os)', ''].join('\n'),
      ],
    ] as const) {
      const findings = scan({
        'mod.py': mod,
        'routes/job.py': [
          'from mod import run',
          '',
          'def handle(request):',
          '    run(request.GET.get("q"))',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }

    const spawn = scan({
      'routes/job.js': [
        'const { spawnSync: x } = require("child_process");',
        'module.exports = function (req, res) {',
        '  x(req.query.cmd, { shell: true });',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      spawn.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(spawn),
    );
  });

  test('child_process sink rename aliases (CJS/ESM)', () => {
    for (const [label, src] of [
      [
        'CJS rename',
        [
          'const { execSync: x } = require("child_process");',
          'module.exports = function (req, res) {',
          '  x(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'ESM rename',
        [
          'import { execSync as x } from "child_process";',
          'export default function (req, res) {',
          '  x(req.query.cmd);',
          '}',
          '',
        ].join('\n'),
      ],
      [
        'require member',
        [
          'const x = require("child_process").execSync;',
          'module.exports = function (req, res) {',
          '  x(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'cp.member',
        [
          'const cp = require("child_process");',
          'const x = cp.execSync;',
          'module.exports = function (req, res) {',
          '  x(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({ 'routes/job.js': src });
      assert.ok(
        findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('getattr(os, "system") export + (new Function()).constructor + exports[k]=Function', () => {
    const py = scan({
      'mod.py': ['import os', 'run = getattr(os, "system")', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    run(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      py.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(py),
    );

    for (const [label, lib] of [
      [
        'new Function().constructor',
        [
          'module.exports = {',
          '  run: (new Function()).constructor("cmd", "require(\\"child_process\\").execSync(cmd)"),',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'exports[k]=Function',
        [
          'const k = "run";',
          'module.exports[k] = Function("cmd", "require(\\"child_process\\").execSync(cmd)");',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({
        'lib/run.js': lib,
        'routes/job.js': [
          "const { run } = require('../lib/run');",
          'module.exports = function (req, res) {',
          '  run(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('AsyncGeneratorFunction / globalThis.Function / Function.prototype.constructor / Reflect.construct', () => {
    for (const [label, lib] of [
      [
        'AsyncGeneratorFunction',
        [
          'const AsyncGeneratorFunction = Object.getPrototypeOf(async function*(){}).constructor;',
          'module.exports = {',
          '  run: new AsyncGeneratorFunction("cmd", "require(\\"child_process\\").execSync(cmd)"),',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'globalThis.Function',
        [
          'module.exports = {',
          '  run: globalThis.Function("cmd", "require(\\"child_process\\").execSync(cmd)"),',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Function.prototype.constructor',
        [
          'module.exports = {',
          '  run: Function.prototype.constructor("cmd", "require(\\"child_process\\").execSync(cmd)"),',
          '};',
          '',
        ].join('\n'),
      ],
      [
        'Reflect.construct',
        [
          'module.exports = {',
          '  run: Reflect.construct(Function, ["cmd", "require(\\"child_process\\").execSync(cmd)"]),',
          '};',
          '',
        ].join('\n'),
      ],
    ] as const) {
      const findings = scan({
        'lib/run.js': lib,
        'routes/job.js': [
          "const { run } = require('../lib/run');",
          'module.exports = function (req, res) {',
          '  run(req.query.cmd);',
          '};',
          '',
        ].join('\n'),
      });
      assert.ok(
        findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
        `${label}: ${JSON.stringify(findings)}`,
      );
    }
  });

  test('runpy.run_path / InteractiveInterpreter.runsource', () => {
    const viaRunpy = scan({
      'routes/job.py': [
        'import runpy',
        '',
        'def handle(request):',
        '    runpy.run_path(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaRunpy.find((f) => f.rule === 'aise.python.codei.tainted-eval'),
      JSON.stringify(viaRunpy),
    );
    const viaInterp = scan({
      'routes/job.py': [
        'import code',
        '',
        'def handle(request):',
        '    code.InteractiveInterpreter().runsource(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaInterp.find((f) => f.rule === 'aise.python.codei.tainted-eval'),
      JSON.stringify(viaInterp),
    );
  });

  test('ShadowRealm.evaluate / asyncio.to_thread(os.system)', () => {
    const viaRealm = scan({
      'routes/job.js': [
        'module.exports = function (req, res) {',
        '  new ShadowRealm().evaluate(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaRealm.find((f) => f.rule === 'aise.javascript.eval.tainted-code'),
      JSON.stringify(viaRealm),
    );
    const viaThread = scan({
      'routes/job.py': [
        'import asyncio, os',
        '',
        'async def handle(request):',
        '    await asyncio.to_thread(os.system, request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaThread.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaThread),
    );
  });

  test('nextTick/setImmediate(execSync) + Thread/Process target=os.system', () => {
    const viaTick = scan({
      'routes/job.js': [
        'const { execSync } = require("child_process");',
        'module.exports = function (req, res) {',
        '  process.nextTick(execSync, req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaTick.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaTick),
    );
    const viaThread = scan({
      'routes/job.py': [
        'import os, threading',
        '',
        'def handle(request):',
        '    threading.Thread(target=os.system, args=(request.GET.get("q"),)).start()',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaThread.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaThread),
    );
  });

  test('os.__dict__["system"] / vars(os)["system"]', () => {
    const viaDict = scan({
      'routes/job.py': [
        'import os',
        '',
        'def handle(request):',
        '    os.__dict__["system"](request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaDict.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaDict),
    );
    const viaVars = scan({
      'routes/job.py': [
        'import os',
        '',
        'def handle(request):',
        '    vars(os)["system"](request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaVars.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaVars),
    );
  });

  test('Proxy.revocable get + getattr(import_module("os"),"system")', () => {
    const viaProxy = scan({
      'lib/run.js': [
        'const { proxy } = Proxy.revocable({}, {',
        '  get() { return (cmd) => require("child_process").execSync(cmd); },',
        '});',
        'module.exports = proxy;',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const api = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  api.run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaProxy.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaProxy),
    );
    const viaGetattr = scan({
      'routes/job.py': [
        'import importlib',
        '',
        'def handle(request):',
        '    getattr(importlib.import_module("os"), "system")(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaGetattr.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaGetattr),
    );
  });

  test('run ??= arrow / static #run private method', () => {
    const viaNullish = scan({
      'lib/run.js': [
        'let run;',
        'run ??= (cmd) => require("child_process").execSync(cmd);',
        'module.exports = { run };',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const { run } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaNullish.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaNullish),
    );
    const viaPrivate = scan({
      'lib/run.js': [
        'class S {',
        '  static #run(cmd) { require("child_process").execSync(cmd); }',
        '  static go(cmd) { this.#run(cmd); }',
        '}',
        'module.exports = S;',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const S = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  S.go(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaPrivate.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaPrivate),
    );
  });

  test('module["exports"] = function / getattr(os,"system")', () => {
    const viaMod = scan({
      'lib/run.js': [
        'module["exports"] = function run(cmd) {',
        '  require("child_process").execSync(cmd);',
        '};',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const run = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaMod.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaMod),
    );
    const viaGetattr = scan({
      'routes/job.py': [
        'import os',
        '',
        'def handle(request):',
        '    getattr(os, "system")(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaGetattr.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaGetattr),
    );
  });

  test('with (cp) { ["execSync"](cmd) } bare bracket sink', () => {
    const findings = scan({
      'lib/run.js': [
        'const cp = require("child_process");',
        'module.exports = {',
        '  run(cmd) { with (cp) { ["execSync"](cmd); } },',
        '};',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const { run } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('generator *run / async *run / __import__ fromlist', () => {
    const viaGen = scan({
      'lib/run.js': [
        'module.exports = {',
        '  *run(cmd) {',
        '    require("child_process").execSync(cmd);',
        '    yield 1;',
        '  },',
        '};',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const { run } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd).next();',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaGen.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaGen),
    );
    const viaImport = scan({
      'routes/job.py': [
        '',
        'def handle(request):',
        '    __import__("os", fromlist=["system"]).system(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaImport.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaImport),
    );
  });

  test('eval.call / (0, eval) / execfile / input() source', () => {
    const viaCall = scan({
      'routes/job.js': [
        'module.exports = function (req, res) {',
        '  eval.call(null, req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaCall.find((f) => f.rule === 'aise.javascript.eval.tainted-code'),
      JSON.stringify(viaCall),
    );
    const viaIndirect = scan({
      'routes/job.js': [
        'module.exports = function (req, res) {',
        '  (0, eval)(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaIndirect.find((f) => f.rule === 'aise.javascript.eval.tainted-code'),
      JSON.stringify(viaIndirect),
    );
    const viaExecfile = scan({
      'routes/job.py': [
        '',
        'def handle(request):',
        '    execfile(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaExecfile.find((f) => f.rule === 'aise.python.codei.tainted-eval'),
      JSON.stringify(viaExecfile),
    );
    const viaInput = scan({
      'routes/job.py': [
        'import os',
        '',
        'def handle():',
        '    os.system(input())',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaInput.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaInput),
    );
  });

  test('module.exports = exports = function run default', () => {
    const findings = scan({
      'lib/run.js': [
        'module.exports = exports = function run(cmd) {',
        '  require("child_process").execSync(cmd);',
        '};',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const run = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('yaml.unsafe_load pattern sink', () => {
    const findings = scan({
      'routes/job.py': [
        'import yaml',
        '',
        'def handle(request):',
        '    yaml.unsafe_load(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.python.deserialize.unsafe-load'),
      JSON.stringify(findings),
    );
  });

  test('cross-spawn.sync -c / zx $`…` / Path(...).open', () => {
    const viaSpawn = scan({
      'routes/job.js': [
        'const spawn = require("cross-spawn");',
        'module.exports = function (req, res) {',
        '  spawn.sync("sh", ["-c", req.query.cmd]);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaSpawn.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaSpawn),
    );
    const viaZx = scan({
      'routes/job.js': [
        'const { $ } = require("zx");',
        'module.exports = async function (req, res) {',
        '  await $`echo ${req.query.cmd}`;',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaZx.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaZx),
    );
    const viaPath = scan({
      'routes/job.py': [
        'from pathlib import Path',
        '',
        'def handle(request):',
        '    Path(request.GET.get("q")).open()',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaPath.find((f) => f.rule === 'aise.python.path.tainted-path'),
      JSON.stringify(viaPath),
    );
  });

  test('execa.command(cmd) sink', () => {
    const findings = scan({
      'routes/job.js': [
        'const execa = require("execa");',
        'module.exports = async function (req, res) {',
        '  await execa.command(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('Bun.spawn / Deno.Command / pty.spawn / os.execl sinks', () => {
    const viaBun = scan({
      'routes/job.ts': [
        'export default function (req: any, res: any) {',
        '  Bun.spawn(["sh", "-c", req.query.cmd]);',
        '}',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaBun.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaBun),
    );
    const viaDeno = scan({
      'routes/job.ts': [
        'export default async function (req: any) {',
        '  await new Deno.Command("sh", { args: ["-c", req.query.cmd] }).output();',
        '}',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaDeno.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaDeno),
    );
    const viaPty = scan({
      'routes/job.py': [
        'import pty',
        '',
        'def handle(request):',
        '    pty.spawn(["/bin/sh", "-c", request.GET.get("q")])',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaPty.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaPty),
    );
    const viaExec = scan({
      'routes/job.py': [
        'import os',
        '',
        'def handle(request):',
        '    os.execl("/bin/sh", "sh", "-c", request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaExec.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaExec),
    );
  });

  test('promisify(exec) / subprocess.getoutput / create_subprocess_shell', () => {
    const viaPromisify = scan({
      'routes/job.js': [
        'const { exec } = require("child_process");',
        'const { promisify } = require("util");',
        'const run = promisify(exec);',
        'module.exports = async function (req, res) {',
        '  await run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaPromisify.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaPromisify),
    );
    const viaGetout = scan({
      'routes/job.py': [
        'import subprocess',
        '',
        'def handle(request):',
        '    subprocess.getoutput(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaGetout.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaGetout),
    );
    const viaAsyncio = scan({
      'routes/job.py': [
        'import asyncio',
        '',
        'async def handle(request):',
        '    await asyncio.create_subprocess_shell(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaAsyncio.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaAsyncio),
    );
  });

  test('setTimeout(execSync) / execFileSync -c / partialmethod', () => {
    const viaTimeout = scan({
      'routes/job.js': [
        'const { execSync } = require("child_process");',
        'module.exports = function (req, res) {',
        '  setTimeout(execSync, 0, req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaTimeout.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaTimeout),
    );
    const viaFile = scan({
      'routes/job.js': [
        'const { execFileSync } = require("child_process");',
        'module.exports = function (req, res) {',
        '  execFileSync("/bin/sh", ["-c", req.query.cmd]);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaFile.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaFile),
    );
    const viaPartial = scan({
      'mod.py': [
        'import os',
        'from functools import partialmethod',
        'class A:',
        '    run = partialmethod(os.system)',
        '',
      ].join('\n'),
      'routes/job.py': [
        'from mod import A',
        '',
        'def handle(request):',
        '    A().run(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaPartial.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaPartial),
    );
  });

  test('map(os.system) / listcomp os.system / Array.from(_, execSync)', () => {
    const viaMap = scan({
      'routes/job.py': [
        'import os',
        '',
        'def handle(request):',
        '    list(map(os.system, [request.GET.get("q")]))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaMap.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaMap),
    );
    const viaLc = scan({
      'routes/job.py': [
        'import os',
        '',
        'def handle(request):',
        '    [os.system(c) for c in [request.GET.get("q")]]',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaLc.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaLc),
    );
    const viaFrom = scan({
      'routes/job.js': [
        'const { execSync } = require("child_process");',
        'module.exports = function (req, res) {',
        '  Array.from([req.query.cmd], execSync);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaFrom.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaFrom),
    );
  });

  test('execSync.call / Reflect.apply / forEach(execSync) sinks', () => {
    const viaCall = scan({
      'routes/job.js': [
        'const { execSync } = require("child_process");',
        'module.exports = function (req, res) {',
        '  execSync.call(null, req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaCall.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaCall),
    );
    const viaApply = scan({
      'routes/job.js': [
        'const { execSync } = require("child_process");',
        'module.exports = function (req, res) {',
        '  Reflect.apply(execSync, null, [req.query.cmd]);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaApply.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaApply),
    );
    const viaForEach = scan({
      'routes/job.js': [
        'const { execSync } = require("child_process");',
        'module.exports = function (req, res) {',
        '  [req.query.cmd].forEach(execSync);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaForEach.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaForEach),
    );
  });

  test('__import__/import_module/attrgetter os.system and getattr(builtins,"exec")', () => {
    const viaImport = scan({
      'routes/job.py': [
        '',
        'def handle(request):',
        '    __import__("os").system(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaImport.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaImport),
    );
    const viaGetattr = scan({
      'routes/job.py': [
        'import builtins',
        '',
        'def handle(request):',
        '    getattr(builtins, "exec")(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaGetattr.find((f) => f.rule === 'aise.python.codei.tainted-eval'),
      JSON.stringify(viaGetattr),
    );
    const viaAttr = scan({
      'mod.py': [
        'import os, operator',
        'def go(cmd):',
        '    operator.attrgetter("system")(os)(cmd)',
        '',
      ].join('\n'),
      'routes/job.py': [
        'from mod import go',
        '',
        'def handle(request):',
        '    go(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaAttr.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(viaAttr),
    );
  });

  test('import * as mod; mod.default and fns=[run]; fns[0]', () => {
    const ns = scan({
      'lib/run.js': [
        'export default function run(cmd) {',
        '  require("child_process").execSync(cmd);',
        '}',
        '',
      ].join('\n'),
      'routes/job.js': [
        'import * as mod from "../lib/run.js";',
        'export default function (req, res) {',
        '  mod.default(req.query.cmd);',
        '}',
        '',
      ].join('\n'),
    });
    assert.ok(
      ns.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(ns),
    );
    const fns = scan({
      'mod.py': ['import os', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    fns = [run]',
        '    fns[0](request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      fns.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(fns),
    );
  });

  test('child_process["execSync"](cmd) bracket sink', () => {
    const findings = scan({
      'routes/job.js': [
        'const cp = require("child_process");',
        'module.exports = function (req, res) {',
        '  cp["execSync"](req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('mod.default via exports.default = function (keyword prop)', () => {
    const findings = scan({
      'lib/run.js': [
        'exports.__esModule = true;',
        'exports.default = function run(cmd) { require("child_process").execSync(cmd); };',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const mod = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  mod.default(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('globalThis["eval"] and builtins.__dict__["exec"] sinks', () => {
    const js = scan({
      'routes/job.js': [
        'module.exports = function (req, res) {',
        '  globalThis["eval"](req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      js.find((f) => f.rule === 'aise.javascript.eval.tainted-code'),
      JSON.stringify(js),
    );
    const py = scan({
      'routes/job.py': [
        'import builtins',
        '',
        'def handle(request):',
        '    builtins.__dict__["exec"](request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      py.find((f) => f.rule === 'aise.python.codei.tainted-eval'),
      JSON.stringify(py),
    );
  });

  test('new Runner(cmd) and Reflect.construct reach constructor sink', () => {
    const lib = [
      'class Runner {',
      '  constructor(cmd) { require("child_process").execSync(cmd); }',
      '}',
      'module.exports = { Runner };',
      '',
    ].join('\n');
    const viaNew = scan({
      'lib/run.js': lib,
      'routes/job.js': [
        "const { Runner } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  new Runner(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaNew.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaNew),
    );
    const viaReflect = scan({
      'lib/run.js': lib,
      'routes/job.js': [
        "const { Runner } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  Reflect.construct(Runner, [req.query.cmd]);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      viaReflect.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(viaReflect),
    );
  });

  test('Proxy get returns Function("cmd","…") reaches sink', () => {
    const findings = scan({
      'lib/run.js': [
        'module.exports = new Proxy({}, {',
        '  get() { return Function("cmd", "require(\\"child_process\\").execSync(cmd)"); }',
        '});',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const api = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  api.run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('execSync tagged template interpolates taint', () => {
    const findings = scan({
      'lib/run.js': [
        'const { execSync } = require("child_process");',
        'module.exports = {',
        '  run(cmd) {',
        '    execSync`echo ${cmd}`;',
        '  },',
        '};',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const { run } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('exports.run ??= Function("cmd", "…") indexes', () => {
    const findings = scan({
      'lib/run.js': [
        'exports.run ??= Function("cmd", "require(\\"child_process\\").execSync(cmd)");',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const { run } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('class static field arrow S.run reaches sink', () => {
    const findings = scan({
      'lib/run.js': [
        'class S {',
        '  static run = (cmd) => require("child_process").execSync(cmd);',
        '}',
        'module.exports = S;',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const S = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  S.run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('operator.call(run, cmd) resolves imported def', () => {
    const findings = scan({
      'mod.py': ['import os', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'import operator',
        'from mod import run',
        '',
        'def handle(request):',
        '    operator.call(run, request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    assert.ok(
      findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command'),
      JSON.stringify(findings),
    );
  });

  test('Function("cmd", "…") string body indexes as callable', () => {
    const findings = scan({
      'lib/run.js': [
        'module.exports = { run: Function("cmd", "require(\\"child_process\\").execSync(cmd)") };',
        '',
      ].join('\n'),
      'routes/job.js': [
        "const { run } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
  });

  test('module.exports = { run: eval } indexes eval alias', () => {
    const findings = scan({
      'lib/run.js': ['module.exports = { run: eval };', ''].join('\n'),
      'routes/job.js': [
        "const { run } = require('../lib/run');",
        'module.exports = function (req, res) {',
        '  run(req.query.cmd);',
        '};',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule.includes('eval') || f.rule.includes('code-injection') || f.rule.includes('cmdi'));
    assert.ok(cmdi, JSON.stringify(findings));
  });

  test('SimpleNamespace(run=lambda …) indexes keyword lambda', () => {
    const findings = scan({
      'mod.py': [
        'import os',
        'from types import SimpleNamespace',
        'api = SimpleNamespace(run=lambda cmd: os.system(cmd))',
        '',
      ].join('\n'),
      'routes/job.py': [
        'from mod import api',
        '',
        'def handle(request):',
        '    api.run(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
  });

  test('Object.create(null); o.run = …; module.exports = o reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'const o = Object.create(null);',
        'o.run = (cmd) => exec(cmd);',
        'module.exports = o;',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('Proxy get: function() { return function(cmd) } reaches sink', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = new Proxy({}, { get: function() { return function(cmd) { exec(cmd); }; } });',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.anything(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const a = [cmd]; a.forEach(api.run) var-array method-ref', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  const a = [req.query.cmd];',
        '  a.forEach(api.run);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('new Proxy get() { return (cmd) => } any-property reaches sink', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'const target = {};',
        'module.exports = new Proxy(target, { get() { return (cmd) => exec(cmd); } });',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('Array.from([req.query.cmd]).forEach(api.run) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  Array.from([req.query.cmd]).forEach(api.run);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('for await (const c of [cmd]) api.run(c) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = async function route(req, res) {',
        '  for await (const c of [req.query.cmd]) api.run(c);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('(run(c) for c in [q]) genexp reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    list((run(c) for c in [request.GET.get("q")]))',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('[req.query.cmd].flatMap((c) => api.run(c)) arrow callback reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  [req.query.cmd].flatMap((c) => (api.run(c), []));',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('[run(c) for c in [q]] listcomp call reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    [run(c) for c in [request.GET.get("q")]]',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('[req.query.cmd].filter(Boolean).forEach(api.run) chained method-ref', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  [req.query.cmd].filter(Boolean).forEach(api.run);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('[req.query.cmd].forEach(api.run) method-ref callback reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  [req.query.cmd].forEach(api.run);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('operator.attrgetter("run")(mod)(cmd) reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'import operator, mod',
        '',
        'def handle(request):',
        '    operator.attrgetter("run")(mod)(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('[f(q) for f in [run]] listcomp reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    [f(request.GET.get("q")) for f in [run]]',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('map(run, [q]) python map reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    list(map(run, [request.GET.get("q")]))',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('Object.entries({ run: api.run }).map(([, f]) => f(cmd)) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  Object.entries({ run: api.run }).map(([, f]) => f(req.query.cmd));',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('[].concat(api.run)[0](cmd) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  [].concat(api.run)[0](req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('Object.values({ a: api.run })[0](cmd) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  Object.values({ a: api.run })[0](req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const { run: job } = api; job(cmd) destructure-from-require-obj', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  const { run: job } = api;',
        '  job(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('(api)["run"](cmd) paren-wrapped bracket call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  (api)["run"](req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const go = api["run"]; go(cmd) bracket-member alias', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  const go = api["run"];',
        '  go(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('for (const f of [api.run]) f(cmd) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  for (const f of [api.run]) f(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('for f in [run]: f(q) reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    for f in [run]:',
        '        f(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('[api.run].forEach((f) => f(cmd)) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  [api.run].forEach((f) => f(req.query.cmd));',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('Object.defineProperty get: function() { return function(cmd) } indexes export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'Object.defineProperty(exports, "run", { get: function() { return function(cmd) { exec(cmd); }; } });',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const fns = [api.run]; fns[0](cmd) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  const fns = [api.run];',
        '  fns[0](req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('cmds = [mod.run]; cmds[0](q) reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'import mod',
        '',
        'def handle(request):',
        '    cmds = [mod.run]',
        '    cmds[0](request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('run = partial(os.system) indexes wrapper that reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import os',
        'from functools import partial',
        'run = partial(os.system)',
        '',
      ].join('\n'),
      'routes/job.py': [
        'from mod import run',
        '',
        'def handle(request):',
        '    run(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
  });

  test('Object.defineProperty get() returning arrow indexes export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'Object.defineProperty(exports, "run", { get() { return (cmd) => exec(cmd); } });',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('Object.defineProperty(exports, "run", { value: (cmd) => }) indexes export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'Object.defineProperty(exports, "run", { value: (cmd) => exec(cmd) });',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('(api?.run)(cmd) paren-wrapped optional member reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  (api?.run)(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('(0, api?.run)(cmd) comma + optional member reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  (0, api?.run)(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('api.run(...args) spread of tainted array reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  const args = [req.query.cmd];',
        '  api.run(...args);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('[api.run][0](cmd) array-index call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  [api.run][0](req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('exports[k] = (cmd) => with const k indexes as run', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'const k = "run";',
        'exports[k] = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('Reflect.apply(api.run, null, [cmd]) reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  Reflect.apply(api.run, null, [req.query.cmd]);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('api.run.call?.(null, cmd) optional-call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run.call?.(null, req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('getattr(mod, "run", None)(cmd) three-arg getattr reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'import mod',
        '',
        'def handle(request):',
        '    getattr(mod, "run", None)(request.GET.get("q"))',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('exports.run = exports.run || ((cmd) => …) indexes fallback arrow', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = null;',
        'exports.run = exports.run || ((cmd) => exec(cmd));',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('operator.methodcaller("run", cmd)(mod) reaches sink', () => {
    const findings = scan({
      'mod.py': ['import os', '', 'def run(cmd):', '    os.system(cmd)', ''].join('\n'),
      'routes/job.py': [
        'import operator, mod',
        '',
        'def handle(request):',
        '    operator.methodcaller("run", request.GET.get("q"))(mod)',
        '',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('api.run.bind(null)(cmd) bind-then-call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  api.run.bind(null)(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('(api.run ?? undefined)(cmd) and (api.run || null)(cmd) reach export', () => {
    for (const expr of ['(api.run ?? undefined)(req.query.cmd)', '(api.run || null)(req.query.cmd)']) {
      const findings = scan({
        'lib/danger.js': [
          'const { exec } = require("child_process");',
          'exports.run = (cmd) => exec(cmd);',
        ].join('\n'),
        'routes/job.js': [
          'const api = require("../lib/danger");',
          '',
          'module.exports = function route(req, res) {',
          `  ${expr};`,
          '  res.end("ok");',
          '};',
        ].join('\n'),
      });
      const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
      assert.ok(cmdi, `${expr} => ${JSON.stringify(findings)}`);
      assert.equal(cmdi.at, 'lib/danger.js:2');
    }
  });

  test('exports.run ??= (cmd) => indexes logical assignment', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run ??= (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const r = api.run; r(cmd) member-alias bind', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  const r = api.run;',
        '  r(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('cast(Callable, run)(cmd) reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'from typing import cast, Callable',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'from typing import cast, Callable',
        'def route(request):',
        '    cast(Callable, run)(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('match run: case f: f(cmd) reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'def route(request):',
        '    match run:',
        '      case f:',
        '        f(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('const run = (await import(x)).default binds default', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'module.exports = async function route(req, res) {',
        '  const run = (await import("../lib/danger")).default;',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('const k = "run"; { [k](cmd) { } } computed method indexes', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'const k = "run";',
        'module.exports = {',
        '  [k](cmd) { exec(cmd); },',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:4');
  });

  test('this.#run from public method reaches private sink', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'class H {',
        '  #run(cmd) { exec(cmd); }',
        '  go(cmd) { this.#run(cmd); }',
        '}',
        'module.exports = H;',
      ].join('\n'),
      'routes/job.js': [
        'const H = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  new H().go(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('module.exports = function make() { return function run }; make()(cmd)', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'module.exports = function make() {',
        '  return function run(cmd) { exec(cmd); };',
        '};',
      ].join('\n'),
      'routes/job.js': [
        'const make = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  make()(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:3');
  });

  test('(None or run)(cmd) logic-fallback call reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'def route(request):',
        '    (None or run)(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('run`x${cmd}` tagged template reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (strings, cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const { run } = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  run`x${req.query.cmd}`;',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('module.exports = require(x).run; require()(cmd) default invoke', () => {
    const findings = scan({
      'lib/core.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'lib/danger.js': ['module.exports = require("./core").run;'].join('\n'),
      'routes/job.js': [
        'module.exports = function route(req, res) {',
        '  require("../lib/danger")(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/core.js:2');
  });

  test('Promise.resolve(require(x).run).then(f => f(cmd)) binds member', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'module.exports = function route(req, res) {',
        '  Promise.resolve(require("../lib/danger").run).then((f) => f(req.query.cmd));',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('(0, api.run)(cmd) comma-operator call reaches export', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'exports.run = (cmd) => exec(cmd);',
      ].join('\n'),
      'routes/job.js': [
        'const api = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  (0, api.run)(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('API.get("run")(cmd) dict-get call reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
        'API = {"run": run}',
      ].join('\n'),
      'views.py': [
        'from mod import API',
        'def route(request):',
        '    API.get("run")(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('operator.call(run, cmd) reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'from operator import call',
        'def route(request):',
        '    call(run, request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('itemgetter(0)([run])(cmd) reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'from operator import itemgetter',
        'def route(request):',
        '    itemgetter(0)([run])(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('[f] = [run]; f(cmd) list-unpack alias reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'def route(request):',
        '    [f] = [run]',
        '    f(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('(f := run)(cmd) walrus call reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'def route(request):',
        '    (f := run)(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('run: Callable = lambda indexes typed lambda', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'from typing import Callable',
        'run: Callable = lambda cmd: subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'def route(request):',
        '    run(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('methodcaller("go", cmd)(H()) reaches method', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'class H:',
        '  def go(self, cmd):',
        '    subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import H',
        'from operator import methodcaller',
        'def route(request):',
        '    methodcaller("go", request.GET.get("q"))(H())',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('run = lambda cmd: indexes and cross-file resolves', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'run = lambda cmd: subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'def route(request):',
        '    run(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:2');
  });

  test('make()(cmd) follows return run factory', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
        'def make():',
        '  return run',
      ].join('\n'),
      'views.py': [
        'from mod import make',
        'def route(request):',
        '    make()(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('make()(cmd) follows return partial(run) factory', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'from functools import partial',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
        'def make():',
        '  return partial(run)',
      ].join('\n'),
      'views.py': [
        'from mod import make',
        'def route(request):',
        '    make()(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('module.exports = () => run; make()(cmd) reaches run', () => {
    const findings = scan({
      'lib/danger.js': [
        'const { exec } = require("child_process");',
        'function run(cmd) { exec(cmd); }',
        'module.exports = () => run;',
      ].join('\n'),
      'routes/job.js': [
        'const make = require("../lib/danger");',
        '',
        'module.exports = function route(req, res) {',
        '  make()(req.query.cmd);',
        '  res.end("ok");',
        '};',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.javascript.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'lib/danger.js:2');
  });

  test('globals()["run"](cmd) reaches the imported sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'def route(request):',
        '    globals()["run"](request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('attrgetter("run")(mod)(cmd) reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'import mod',
        'from operator import attrgetter',
        'def route(request):',
        '    attrgetter("run")(mod)(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('getattr(__import__("mod"), "run")(cmd) reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'def route(request):',
        '    getattr(__import__("mod"), "run")(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('partial(run)(cmd) reaches the wrapped sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import run',
        'from functools import partial',
        'def route(request):',
        '    partial(run)(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('Runner.build()(cmd) reaches __call__', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'class Runner:',
        '  @staticmethod',
        '  def build():',
        '    return Runner()',
        '  def __call__(self, cmd):',
        '    subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import Runner',
        'def route(request):',
        '    Runner.build()(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:7');
  });

  test('getattr(mod, "run")(cmd) reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'import mod',
        'def route(request):',
        '    getattr(mod, "run")(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('f = getattr(mod, "run"); f(cmd) reaches the sink', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'def run(cmd):',
        '  subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'import mod',
        'def route(request):',
        '    f = getattr(mod, "run")',
        '    f(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:3');
  });

  test('Runner()(cmd) reaches __call__ directly', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'class Runner:',
        '  def __call__(self, cmd):',
        '    subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import Runner',
        'def route(request):',
        '    Runner()(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('r = Runner(); r(cmd) reaches __call__', () => {
    const findings = scan({
      'mod.py': [
        'import subprocess',
        'class Runner:',
        '  def __call__(self, cmd):',
        '    subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'views.py': [
        'from mod import Runner',
        'def route(request):',
        '    r = Runner()',
        '    r(request.GET.get("q"))',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'mod.py:4');
  });

  test('imported class instance Handler().run reaches the sink', () => {
    const findings = scan({
      'pkg/danger.py': [
        'import subprocess',
        '',
        'class Handler:',
        '    def run(self, cmd):',
        '        subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'pkg/views.py': [
        'from flask import request',
        'from pkg.danger import Handler',
        '',
        '@app.route("/x")',
        'def view():',
        '    Handler().run(request.form.get("cmd"))',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'pkg/danger.py:5');
  });

  test('imported class instance variable h.run reaches the sink', () => {
    const findings = scan({
      'pkg/danger.py': [
        'import subprocess',
        '',
        'class Handler:',
        '    def run(self, cmd):',
        '        subprocess.Popen(cmd, shell=True)',
      ].join('\n'),
      'pkg/views.py': [
        'from flask import request',
        'from pkg.danger import Handler',
        '',
        '@app.route("/x")',
        'def view():',
        '    h = Handler()',
        '    h.run(request.form.get("cmd"))',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'pkg/danger.py:5');
  });

  test('caller is tainted when a helper returns request form data', () => {
    const findings = scan({
      'introduction/readers.py': [
        'from flask import request',
        '',
        'def read_ip():',
        '    return request.form.get("ip")',
      ].join('\n'),
      'introduction/views.py': [
        'import subprocess',
        'from introduction.readers import read_ip',
        '',
        '@app.route("/run", methods=["POST"])',
        'def run():',
        '    ip = read_ip()',
        '    subprocess.Popen("nmap " + ip, shell=True)',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/views.py:7');
  });

  test('import picks the module with the sink when two defs share a name', () => {
    const findings = scan({
      'introduction/safe.py': [
        'def command_out(command):',
        '    return len(command)',
      ].join('\n'),
      'introduction/util.py': [
        'import subprocess',
        '',
        'def command_out(command):',
        '    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)',
        '    return process.communicate()',
      ].join('\n'),
      'introduction/views.py': [
        'from flask import request',
        'from introduction.util import command_out',
        '',
        '@app.route("/run", methods=["POST"])',
        'def run():',
        '    ip = request.form.get("ip")',
        '    command_out("nmap " + ip)',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/util.py:4');
    assert.ok(!findings.some((f) => f.at.startsWith('introduction/safe.py')), 'safe module must not be chosen');
  });

  test('relative from ..util import walks one package up', () => {
    const findings = scan({
      'pkg/safe.py': [
        'def command_out(command):',
        '    return len(command)',
      ].join('\n'),
      'pkg/util.py': [
        'import subprocess',
        '',
        'def command_out(command):',
        '    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)',
        '    return process.communicate()',
      ].join('\n'),
      'pkg/views/run.py': [
        'from flask import request',
        'from ..util import command_out',
        '',
        '@app.route("/run", methods=["POST"])',
        'def run():',
        '    ip = request.form.get("ip")',
        '    command_out("nmap " + ip)',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'pkg/util.py:4');
  });

  test('relative from .util import prefers the sibling module', () => {
    const findings = scan({
      'introduction/safe.py': [
        'def command_out(command):',
        '    return len(command)',
      ].join('\n'),
      'introduction/util.py': [
        'import subprocess',
        '',
        'def command_out(command):',
        '    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)',
        '    return process.communicate()',
      ].join('\n'),
      'introduction/views.py': [
        'from flask import request',
        'from .util import command_out',
        '',
        '@app.route("/run", methods=["POST"])',
        'def run():',
        '    ip = request.form.get("ip")',
        '    command_out("nmap " + ip)',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/util.py:4');
  });

  test('package __init__ re-export follows to the sink module', () => {
    const findings = scan({
      'introduction/safe.py': [
        'def command_out(command):',
        '    return len(command)',
      ].join('\n'),
      'introduction/util.py': [
        'import subprocess',
        '',
        'def command_out(command):',
        '    process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)',
        '    return process.communicate()',
      ].join('\n'),
      'introduction/__init__.py': ['from .util import command_out'].join('\n'),
      'views.py': [
        'from flask import request',
        'from introduction import command_out',
        '',
        '@app.route("/run", methods=["POST"])',
        'def run():',
        '    ip = request.form.get("ip")',
        '    command_out("nmap " + ip)',
        '    return "ok"',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.python.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'introduction/util.py:4');
    assert.ok(!findings.some((f) => f.at.startsWith('introduction/safe.py')), 'safe module must not be chosen');
  });
});

describe('T-P1B-XFILE a match made by name alone never makes a value safe', () => {
  test('sb.append(x).toString() is not the one toString() the project happens to define', () => {
    const findings = scan({
      'src/model/Person.java': ['package model;', 'public class Person {', '  public String toString() {', '    return "person";', '  }', '}'].join('\n'),
      'src/web/Echo.java': [
        'package web;',
        'public class Echo extends javax.servlet.http.HttpServlet {',
        '  public void doPost(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws java.io.IOException {',
        '    String param = request.getParameter("q");',
        '    StringBuilder sb = new StringBuilder(param);',
        '    String bar = sb.append("_suffix").toString();',
        '    response.getWriter().write(bar);',
        '  }',
        '}',
      ].join('\n'),
    });
    assert.ok(findings.some((f) => f.at === 'src/web/Echo.java:7' && f.rule === 'aise.java.xss.tainted-response'), JSON.stringify(findings));
  });
});

describe('T-P1B-XFILE functions stored in struct fields (Go)', () => {
  const router = [
    'package router',
    '',
    'import (',
    '\t"net/http"',
    '\t"example.com/app/common"',
    ')',
    '',
    'func serve(s *common.Sink, w http.ResponseWriter, r *http.Request) {',
    '\tin := r.URL.Query().Get("input")',
    '\ts.Handler("unsafe", in)',
    '}',
  ].join('\n');

  test('a handler registered as Sink{Handler: fn} is reached through s.Handler(...)', () => {
    const findings = scan({
      'router/router.go': router,
      'cmdi/cmdi.go': [
        'package cmdi',
        '',
        'import (',
        '\t"os/exec"',
        '\t"example.com/app/common"',
        ')',
        '',
        'func Register() {',
        '\tcommon.Add(&common.Sink{Name: "exec", Handler: execHandler})',
        '}',
        '',
        'func execHandler(mode string, in string) string {',
        '\tout, _ := exec.Command("sh", "-c", in).Output()',
        '\treturn string(out)',
        '}',
      ].join('\n'),
    });
    const cmdi = findings.find((f) => f.rule === 'aise.go.cmdi.tainted-command');
    assert.ok(cmdi, JSON.stringify(findings));
    assert.equal(cmdi.at, 'cmdi/cmdi.go:13');
    assert.equal(cmdi.trace[0], 'router/router.go:10');
  });

  test('a field given the closure a factory returns is followed into that closure and on', () => {
    const findings = scan({
      'router/router.go': router,
      'common/handler.go': [
        'package common',
        '',
        'type Sink struct {',
        '\tHandler func(string, string) string',
        '\tWrapped func(string) string',
        '}',
        '',
        'func Generic(s *Sink) func(string, string) string {',
        '\treturn func(mode string, payload string) string {',
        '\t\treturn s.Wrapped(payload)',
        '\t}',
        '}',
        '',
        'func Prepare(s *Sink) {',
        '\ts.Handler = Generic(s)',
        '}',
      ].join('\n'),
      'files/files.go': [
        'package files',
        '',
        'import (',
        '\t"os"',
        '\t"example.com/app/common"',
        ')',
        '',
        'var sinks = []*common.Sink{{Wrapped: readFile}}',
        '',
        'func readFile(payload string) string {',
        '\tdata, _ := os.ReadFile(payload)',
        '\treturn string(data)',
        '}',
      ].join('\n'),
    });
    const path = findings.find((f) => f.rule === 'aise.go.path.tainted-path');
    assert.ok(path, JSON.stringify(findings));
    assert.equal(path.at, 'files/files.go:11');
  });

  test('each case of a switch has its own variables: the parameterised query in the safe case is clean', () => {
    const findings = scan({
      'router/router.go': router,
      'sqli/sqli.go': [
        'package sqli',
        '',
        'import (',
        '\t"database/sql"',
        '\t"fmt"',
        '\t"example.com/app/common"',
        ')',
        '',
        'var db *sql.DB',
        '',
        'var sinks = []*common.Sink{{Handler: execHandler}}',
        '',
        'func execHandler(mode string, in string) string {',
        '\tswitch mode {',
        '\tcase "unsafe":',
        '\t\tquery := fmt.Sprintf("SELECT \'%s\'", in)',
        '\t\tdb.Exec(query)',
        '\tcase "safe":',
        '\t\tquery := "SELECT ?"',
        '\t\tdb.Exec(query, in)',
        '\t}',
        '\treturn ""',
        '}',
      ].join('\n'),
    });
    const sqli = findings.filter((f) => f.rule === 'aise.go.sqli.tainted-sql-string').map((f) => f.at);
    assert.deepEqual(sqli, ['sqli/sqli.go:17']);
  });
});
