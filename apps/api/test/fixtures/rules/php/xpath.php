<?php
// Wave-5 parity: XPath injection.

function bad(DOMXPath $xp, string $name): DOMNodeList|false {
  // ruleid: aise.php.xpathi.tainted-expression
  return $xp->query("//user[@name='" . $name . "']");
}

function ok(DOMXPath $xp): DOMNodeList|false {
  // ok: aise.php.xpathi.tainted-expression
  return $xp->query("//user[@name='alice']");
}
