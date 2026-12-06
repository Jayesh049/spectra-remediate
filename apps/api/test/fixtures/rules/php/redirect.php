<?php
// Wave-5 parity: open redirect sinks for plain PHP and Laravel-style helpers.

function bad_header(string $next): void {
  // ruleid: aise.php.redirect.tainted-url
  header("Location: " . $next);
}

function bad_laravel($next) {
  // ruleid: aise.php.redirect.tainted-url
  return redirect()->to($next);
}

function bad_facade($next) {
  // ruleid: aise.php.redirect.tainted-url
  return Redirect::away($next);
}

function ok_relative(string $next): void {
  if (!str_starts_with($next, '/')) {
    $next = '/';
  }
  // ok: aise.php.redirect.tainted-url
  header('Location: /home');
}
