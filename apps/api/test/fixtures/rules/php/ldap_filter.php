<?php
// Wave-5 parity: LDAP filter injection.

function bad_search($conn, $uid) {
  // ruleid: aise.php.ldapi.tainted-filter
  ldap_search($conn, "dc=example,dc=com", "(uid=" . $uid . ")");
}

function ok_fixed($conn) {
  // ok: aise.php.ldapi.tainted-filter
  ldap_search($conn, 'dc=example,dc=com', '(uid=admin)');
}
