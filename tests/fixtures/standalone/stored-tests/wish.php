<?php
// Vulnerable only with the table `wishes`, which the supplied database does not have.
include 'config.php';
if (isset($_POST['send'])) {
    $message = mysqli_real_escape_string($con, $_POST['message']);
    mysqli_query($con, "INSERT INTO wishes(wish) VALUES ('$message')");
}
$found = mysqli_query($con, "SELECT wish FROM wishes");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . $row['wish'] . '</p>';
}
?>
<form method="post"><input type="text" name="message"><button type="submit" name="send">Send</button></form>
