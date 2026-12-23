<?php
// Safe copy of register.php: escaped values.
include 'config.php';
if (isset($_POST['submit'])) {
    $city = mysqli_real_escape_string($con, $_POST['city']);
    $code = intval($_POST['code']);
    $same = mysqli_query($con, "SELECT id FROM members WHERE code='$code'");
    if (mysqli_num_rows($same) == 0) {
        mysqli_query($con, "INSERT INTO members(city, code) VALUES ('$city', '$code')");
        echo 'registered';
    } else {
        echo 'already registered';
    }
}
