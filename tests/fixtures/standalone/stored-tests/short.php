<?php
// Vulnerable in the code. The column keeps only 8 characters.
include 'config.php';
if (isset($_POST['send'])) {
    $message = mysqli_real_escape_string($con, $_POST['message']);
    mysqli_query($con, "INSERT INTO tags(label) VALUES ('$message')");
}
$found = mysqli_query($con, "SELECT label FROM tags");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . $row['label'] . '</p>';
}
?>
<form method="post"><input type="text" name="message"><button type="submit" name="send">Send</button></form>
