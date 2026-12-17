<?php
// Owned benign fixture: sanitizers that do not fully neutralize the class.
$q = addslashes($_GET['q']);
mysqli_query($link, "SELECT * FROM t WHERE a = '$q'"); // expect: sqli
system(escapeshellcmd($_GET['cmd'])); // expect: cmdi
$label = esc_sql($_GET['label']);
echo $label; // expect: xss
