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

$ip = $_REQUEST['ip'];
$octet = explode('.', $ip);
if ((is_numeric($octet[0])) && (is_numeric($octet[1])) && (is_numeric($octet[2])) && (is_numeric($octet[3])) && (sizeof($octet) == 4)) {
	$ip = $octet[0] . '.' . $octet[1] . '.' . $octet[2] . '.' . $octet[3];
	// ok: aise.php.cmdi.tainted-command — octets validated with is_numeric then rebuilt
	$cmd = shell_exec('ping -c 4 ' . $ip);
	// ok: aise.php.xss.tainted-output — shell_exec return is not the request value
	$html .= "<pre>{$cmd}</pre>";
}

$hostOut = $_GET['host'];
// ruleid: aise.php.cmdi.tainted-command
// ruleid: aise.php.xss.tainted-output — host still in the echo expression
echo '<pre>' . shell_exec('nslookup ' . $hostOut) . '</pre>';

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
$lProtectAgainstXSS = true;
$encoded = $Encoder->encodeForHTML($search);
if ($lProtectAgainstXSS) {
	// ok: aise.php.xss.tainted-output — Mutillidae-style protect branch
	echo "<p>Results for " . $encoded . "</p>";
}
// ruleid: aise.php.xss.tainted-output
echo "<p>Results for " . $search . "</p>";

// ruleid: aise.php.xss.tainted-output
$html .= '<pre>Hello ' . $_GET['name'] . '</pre>';

// ok: aise.php.xss.tainted-output
$html .= '<pre>Hello ' . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . '</pre>';

// ok: aise.php.xss.tainted-output
echo "<p>Results for " . htmlspecialchars($search, ENT_QUOTES, 'UTF-8') . "</p>";

// ok: aise.php.xss.tainted-output
echo "<p>Welcome</p>";

$lXML = $_REQUEST['xml'];
$lDOMDocument = new DOMDocument();
$lDOMDocument->loadXML($lXML);
// ruleid: aise.php.xss.tainted-output
echo "<div>" . $lDOMDocument->textContent . "</div>";

$sessionId = $_SESSION['id'];
// ruleid: aise.php.xss.tainted-output
$html .= "<pre>ID: {$sessionId}</pre>";

$n = $_GET['n'];
// ok: aise.php.xss.tainted-output — is_numeric then intval clears the value
$n = is_numeric($n) ? intval($n) : 0;
echo "<p>$n</p>";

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
