<?php
$user = $_GET["user"] ?? "guest";
if ($user === "admin") {
    echo "hello admin";
}
echo "done";
