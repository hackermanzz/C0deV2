<?php

// Cross-Site Scripting (XSS)
$name = $_GET['name'];
echo('Hello ' . $name);

// XSS - theres 2
<?php $name = $_GET['name']; // Comment ?><?php echo($name); // XSS 1 ?>
<script>
document.write('<?php echo($_GET['city']); // XSS 2 ?>');
</script>

// SQL Injection
$id = $_POST['id'];
mysql_query("SELECT user FROM users WHERE id = " . $id);

// Command Injection
$cmd = $_COOKIE['cmd'];
exec("cat /var/log/apache2/access.log | grep " . $cmd);

// File inclusion

$incfile = $_REQUEST['file'];
include($incfile.'.php');

?>