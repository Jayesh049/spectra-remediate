<!DOCTYPE html>
<html>
<body>
<?php
// Fixtures for plain PHP: aise.php.sqli.tainted-sql-string, aise.php.cmdi.tainted-command,
// aise.php.path.tainted-path, aise.php.xss.tainted-output, aise.php.codei.tainted-code,
// aise.php.deserialize.tainted-unserialize and aise.php.xxe.entity-loading.

$conn = mysqli_connect('localhost', 'app', 'app', 'shop');

$id = $_GET['id'];
// ruleid: aise.php.sqli.tainted-sql-string
$result = mysqli_query($conn, "SELECT * FROM products WHERE id = " . $id);

$name = $_POST['name'];
$sql = "SELECT * FROM users WHERE name = '$name'";
// ruleid: aise.php.sqli.tainted-sql-string
$rows = $pdo->query($sql);

$safeId = intval($_GET['id']);
// ok: aise.php.sqli.tainted-sql-string
$rows = mysqli_query($conn, "SELECT * FROM products WHERE id = " . $safeId);

$stmt = $pdo->prepare("SELECT * FROM users WHERE name = ?");
// ok: aise.php.sqli.tainted-sql-string
$stmt->execute([$name]);

$host = $_GET['host'];
// ruleid: aise.php.cmdi.tainted-command
system("ping -c 1 " . $host);

// ruleid: aise.php.cmdi.tainted-command
$listing = `ls -la $host`;

// ok: aise.php.cmdi.tainted-command
system("ping -c 1 " . escapeshellarg($host));

$page = $_GET['page'];
// ruleid: aise.php.path.tainted-path
include $page . '.php';

// ruleid: aise.php.path.tainted-path
$contents = file_get_contents('/var/data/' . $_GET['file']);

// ok: aise.php.path.tainted-path
$contents = file_get_contents('/var/data/' . basename($_GET['file']));

// ok: aise.php.path.tainted-path
include 'header.php';

$search = $_GET['q'];
// ruleid: aise.php.xss.tainted-output
echo "<p>Results for " . $search . "</p>";

// ok: aise.php.xss.tainted-output
echo "<p>Results for " . htmlspecialchars($search, ENT_QUOTES, 'UTF-8') . "</p>";

// ok: aise.php.xss.tainted-output
echo "<p>Welcome</p>";

$formula = $_POST['formula'];
// ruleid: aise.php.codei.tainted-code
$value = eval('return ' . $formula . ';');

// ruleid: aise.php.deserialize.tainted-unserialize
$prefs = unserialize($_COOKIE['prefs']);

// ok: aise.php.deserialize.tainted-unserialize
$prefs = unserialize($_COOKIE['prefs'], ['allowed_classes' => false]);

$xml = file_get_contents('php://input');
$doc = new DOMDocument();
// ruleid: aise.php.xxe.entity-loading
$doc->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD);
?>
<!-- // ruleid: aise.php.xss.tainted-output -->
<h1>Hello <?= $_GET['user'] ?></h1>
<!-- // ok: aise.php.xss.tainted-output -->
<p><?= htmlspecialchars($_GET['user']) ?></p>
</body>
</html>
