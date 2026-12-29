<?php
// Safe copy of short.php: an HTML escape at the output.
include 'config.php';
if (isset($_POST['send'])) {
    $message = mysqli_real_escape_string($con, $_POST['message']);
    mysqli_query($con, "INSERT INTO tags_safe(label) VALUES ('$message')");
}
$found = mysqli_query($con, "SELECT label FROM tags_safe");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . htmlentities($row['label'], ENT_QUOTES) . '</p>';
}
?>
<form method="post"><input type="text" name="message"><button type="submit" name="send">Send</button></form>
