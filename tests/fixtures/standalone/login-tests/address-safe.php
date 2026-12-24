<?php
// Safe copy of address.php: an escaped value.
include 'auth.php';
if (isset($_POST['add'])) {
    $street = mysqli_real_escape_string($con, $_POST['street']);
    mysqli_query($con, "INSERT INTO addresses(member_id, street) VALUES ('" . $_SESSION['member_id'] . "', '$street')");
}
