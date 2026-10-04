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
