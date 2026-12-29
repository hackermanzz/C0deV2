<?php
// The check is written the other way round.
session_start();
if (strlen($_SESSION['staff']) != '') {
    echo 'Staff only';
} else {
    echo "<script>window.location.href='login.php'</script>";
}
