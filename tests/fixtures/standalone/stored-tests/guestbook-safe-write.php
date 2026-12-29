<?php
// Safe copy of guestbook.php: an HTML escape before the write.
include 'config.php';
if (isset($_POST['send'])) {
    $message = mysqli_real_escape_string($con, htmlentities($_POST['message'], ENT_QUOTES));
    mysqli_query($con, "INSERT INTO guestbook_filtered(message) VALUES ('$message')");
}
$found = mysqli_query($con, "SELECT message FROM guestbook_filtered");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . $row['message'] . '</p>';
}
?>
<form method="post"><input type="text" name="message"><button type="submit" name="send">Send</button></form>
