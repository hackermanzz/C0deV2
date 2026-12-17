<?php
// expect-none
// Owned benign fixture: validation guards on the safe branch.
$id = $_GET['id'];
if (!is_numeric($id)) {
    die('invalid');
}
mysqli_query($link, "SELECT * FROM t WHERE id = $id");
$mode = $_GET['mode'];
if (in_array($mode, array('a', 'b'), true)) {
    echo $mode;
}
$page = $_GET['page'];
if (ctype_digit($page)) {
    include "pages/$page.php";
}
$level = filter_var($_GET['level'], FILTER_VALIDATE_INT);
echo $level;
$ok = filter_input(INPUT_GET, 'ok', FILTER_VALIDATE_BOOLEAN);
echo $ok;
$kind = $_POST['kind'];
if ($kind === 'single') {
    system("tool --kind $kind");
}
