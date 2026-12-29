<?php
// The check stops nobody on PHP 8. The page reads no request value.
session_start();
error_reporting(0);
if(strlen($_SESSION["staff"])=="")
    {
    header("Location: login.php");
    }
    else{
?>
<h1>Staff only</h1>
<?php } ?>
