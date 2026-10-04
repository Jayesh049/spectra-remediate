/**
 * A small project in every stack the scanner reads, for the end-to-end run (Phase 1b).
 *
 * One clearly vulnerable file per language, a configuration file holding a database password, a
 * Maven and an npm dependency with published advisories, a vendored folder that must be skipped, and
 * a Swift file the scanner must say it did not analyse. The password is generated on every run, so
 * no credential-shaped string sits in the repository.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';

/** What the run must find, by file: the language it proves and the kind of finding expected there. */
export const EXPECTED = [
  { path: 'src/main/java/com/shop/SearchServlet.java', language: 'Java', kind: 'sast' },
  { path: 'api/Controllers/UsersController.cs', language: 'C#', kind: 'sast' },
  { path: 'cmd/server/main.go', language: 'Go', kind: 'sast' },
  { path: 'web/ping.php', language: 'PHP', kind: 'sast' },
  { path: 'app/controllers/files_controller.rb', language: 'Ruby', kind: 'sast' },
  { path: 'service/app.py', language: 'Python', kind: 'sast' },
  { path: 'web/server.js', language: 'JavaScript', kind: 'sast' },
  { path: 'config/application.properties', language: null, kind: 'secret' },
  // Frameworks and templates (28 Sep 2026): Angular, React, EJS and Razor.
  { path: 'web/app/embed.component.ts', language: 'TypeScript', kind: 'sast' },
  { path: 'web/src/Continue.tsx', language: 'TypeScript', kind: 'sast' },
  { path: 'views/profile.ejs', language: 'EJS', kind: 'sast' },
  { path: 'Views/Home/Profile.cshtml', language: 'Razor', kind: 'sast' },
];

export function mixedStackFiles() {
  const password = `e2e-${crypto.randomBytes(9).toString('hex')}`;
  return {
    'src/main/java/com/shop/SearchServlet.java': `package com.shop;

import java.io.IOException;
import java.sql.Connection;
import java.sql.ResultSet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class SearchServlet extends HttpServlet {
    private Connection connection;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        try {
            ResultSet rows = connection.createStatement().executeQuery("SELECT * FROM products WHERE name = '" + name + "'");
            response.setStatus(rows.next() ? 200 : 404);
        } catch (java.sql.SQLException e) {
            response.sendError(500);
        }
    }
}
`,
    'api/Controllers/UsersController.cs': `using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Api.Controllers
{
    [ApiController]
    [Route("api/users")]
    public class UsersController : ControllerBase
    {
        private readonly SqlConnection _connection;

        public UsersController(SqlConnection connection)
        {
            _connection = connection;
        }

        [HttpGet("search")]
        public IActionResult Search(string email)
        {
            var command = new SqlCommand("SELECT * FROM Users WHERE Email = '" + email + "'", _connection);
            return Ok(command.ExecuteScalar());
        }
    }
}
`,
    'cmd/server/main.go': `package main

import (
\t"net/http"
\t"os/exec"
)

func ping(w http.ResponseWriter, r *http.Request) {
\thost := r.URL.Query().Get("host")
\tif err := exec.Command("sh", "-c", "ping -c 1 "+host).Run(); err != nil {
\t\tw.WriteHeader(http.StatusBadGateway)
\t}
}

func main() {
\thttp.HandleFunc("/ping", ping)
\thttp.ListenAndServe(":8080", nil)
}
`,
    'web/ping.php': `<?php
$host = $_GET['host'];
echo "<pre>";
system("ping -c 1 " . $host);
echo "</pre>";
`,
    'app/controllers/files_controller.rb': `class FilesController < ApplicationController
  def show
    send_file File.join("/srv/uploads", params[:name])
  end
end
`,
    'service/app.py': `import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/orders")
def orders():
    customer = request.args.get("customer")
    db = sqlite3.connect("shop.db")
    rows = db.execute("SELECT * FROM orders WHERE customer = '%s'" % customer).fetchall()
    return {"orders": rows}
`,
    'web/server.js': `const express = require('express');
const { exec } = require('child_process');

const app = express();

app.get('/convert', (req, res) => {
  exec('convert ' + req.query.file + ' out.png', (err, stdout) => res.send(stdout));
});

app.listen(3000);
`,
    'config/application.properties': `server.port=8080
spring.datasource.url=jdbc:postgresql://db.internal:5432/shop
spring.datasource.username=shop
spring.datasource.password=${password}
`,
    'pom.xml': `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.shop</groupId>
  <artifactId>shop</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>
`,
    'package.json': `${JSON.stringify({ name: 'shop-web', version: '1.0.0', dependencies: { express: '4.18.2', lodash: '4.17.15' } }, null, 2)}\n`,
    'package-lock.json': `${JSON.stringify(
      {
        name: 'shop-web',
        version: '1.0.0',
        lockfileVersion: 3,
        requires: true,
        packages: {
          '': { name: 'shop-web', version: '1.0.0', dependencies: { express: '4.18.2', lodash: '4.17.15' } },
          'node_modules/express': { version: '4.18.2' },
          'node_modules/lodash': { version: '4.17.15' },
        },
      },
      null,
      2
    )}\n`,
    'web/app/embed.component.ts': `import { Component, OnInit } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';
import { ActivatedRoute } from '@angular/router';

@Component({ selector: 'app-embed', template: '<iframe [src]="frame"></iframe>' })
export class EmbedComponent implements OnInit {
  frame: unknown;

  constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {}

  ngOnInit(): void {
    const src = this.route.snapshot.queryParamMap.get('src') ?? '';
    this.frame = this.sanitizer.bypassSecurityTrustResourceUrl(src);
  }
}
`,
    'web/src/Continue.tsx': `import React from 'react';
import { useSearchParams } from 'react-router-dom';

export function Continue() {
  const [params] = useSearchParams();
  const next = params.get('next') ?? '';
  return <a href={next}>Continue</a>;
}
`,
    'views/profile.ejs': `<h1><%= user.name %></h1>
<div class="bio"><%- user.bio %></div>
`,
    'Views/Home/Profile.cshtml': `@model ProfileModel
<h1>@Model.Name</h1>
<div>@Html.Raw(Model.Bio)</div>
`,
    'node_modules/left-pad/index.js': `module.exports = (s, n) => String(s).padStart(n);\n`,
    'ios/App.swift': `import SwiftUI\n\n@main\nstruct ShopApp: App {\n  var body: some Scene { WindowGroup { Text("Shop") } }\n}\n`,
  };
}

/** Write the project as a ZIP and return its path. */
export function writeMixedStackZip(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const zip = new AdmZip();
  for (const [file, content] of Object.entries(mixedStackFiles())) zip.addFile(file, Buffer.from(content, 'utf8'));
  const target = path.join(dir, 'mixed-stack.zip');
  zip.writeZip(target);
  return target;
}
