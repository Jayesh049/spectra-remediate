<?php
// Wave-5 hygiene: SSRF via shelling out to curl.

function bad(): string {
  $url = $_GET['url'];
  // ruleid: aise.php.ssrf.tainted-url
  // ruleid: aise.php.cmdi.tainted-command
  return shell_exec("curl --silent " . $url);
}

function ok(): string {
  // ok: aise.php.ssrf.tainted-url
  return shell_exec('curl --silent https://example.com/health');
}
