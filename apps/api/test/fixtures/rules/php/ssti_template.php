<?php
// Wave-5 parity: server-side template injection.

function bad_twig($twig, $body) {
  // ruleid: aise.php.ssti.tainted-template
  return $twig->createTemplate($body)->render([]);
}

function bad_blade($body) {
  // ruleid: aise.php.ssti.tainted-template
  return Blade::render($body);
}

function ok_file($twig) {
  // ok: aise.php.ssti.tainted-template
  return $twig->render('welcome.twig', ['name' => 'Ada']);
}
