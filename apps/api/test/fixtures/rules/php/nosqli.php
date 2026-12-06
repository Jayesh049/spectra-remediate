<?php
// Wave-5 parity: MongoDB NoSQL injection.

use MongoDB\Collection;

function bad_where(Collection $col, $payload) {
  // ruleid: aise.php.nosqli.tainted-filter
  return $col->find(['$where' => $payload]);
}

function bad_json(Collection $col, $body) {
  // ruleid: aise.php.nosqli.tainted-filter
  return $col->find(json_decode($body, true));
}

function ok_eq(Collection $col, string $name) {
  // ok: aise.php.nosqli.tainted-filter
  return $col->find(['name' => $name]);
}
