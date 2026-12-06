<?php
// Same-scope require: assignments in source/low.php become visible here.
require_once 'source/low.php';

// ruleid: aise.php.path.tainted-path
include($file);

// ok: aise.php.path.tainted-path
include 'header.php';
?>
