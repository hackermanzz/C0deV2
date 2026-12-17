<?php
// expect-none
// Owned benign fixture: SQL values neutralized before use.
$id = intval($_GET['id']);
mysqli_query($link, "SELECT * FROM t WHERE id = $id");
$n = absint($_POST['n']);
$wpdb->query("DELETE FROM {$wpdb->prefix}t WHERE n = $n");
$name = esc_sql($_GET['name']);
$wpdb->get_results("SELECT * FROM t WHERE name = '$name'");
$safe = mysqli_real_escape_string($link, $_POST['v']);
mysqli_query($link, "SELECT '$safe'");
$wpdb->query($wpdb->prepare("UPDATE t SET a = %s WHERE id = %d", $_POST['a'], $_POST['id']));
$rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE k = %s", $_GET['k']));
$cast = (int) $_GET['c'];
mysqli_query($link, "SELECT $cast");
