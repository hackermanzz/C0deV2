<?php
// Vulnerable, only with a login and only with the table `addresses`, which the supplied database does not have.
include 'auth.php';
if (isset($_POST['add'])) {
    $street = $_POST['street'];
    mysqli_query($con, "INSERT INTO addresses(member_id, street) VALUES ('" . $_SESSION['member_id'] . "', '$street')");
}
