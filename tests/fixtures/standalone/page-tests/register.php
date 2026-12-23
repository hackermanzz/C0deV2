<?php
// Vulnerable: a new member. The page refuses a code that an earlier request stored.
include 'config.php';
if (isset($_POST['submit'])) {
    $city = $_POST['city'];
    $code = $_POST['code'];
    $same = mysqli_query($con, "SELECT id FROM members WHERE code='$code'");
    if (mysqli_num_rows($same) == 0) {
        mysqli_query($con, "INSERT INTO members(city, code) VALUES ('$city', '$code')");
        echo 'registered';
    } else {
        echo 'already registered';
    }
}
