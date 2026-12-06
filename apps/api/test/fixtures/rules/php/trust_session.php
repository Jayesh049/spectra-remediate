<?php
// Wave-5 parity: request → session trust boundary.

function bad_get(): void {
  // ruleid: aise.php.trust.tainted-session
  $_SESSION['role'] = $_GET['role'];
}

function bad_laravel($request): void {
  // ruleid: aise.php.trust.tainted-session
  session()->put('email', $request->input('email'));
}

function ok(): void {
  // ok: aise.php.trust.tainted-session
  $_SESSION['role'] = 'user';
}
