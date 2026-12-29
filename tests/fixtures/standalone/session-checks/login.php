<?php
session_start();
if ($_POST["password"] === "test-only") {
    $_SESSION["staff"] = "clerk";
    header("location: list.php");
}
