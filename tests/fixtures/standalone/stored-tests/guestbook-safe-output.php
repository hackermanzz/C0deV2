<?php
// Safe copy of guestbook.php: an HTML escape at the output.
include 'config.php';
if (isset($_POST['send'])) {
    $message = mysqli_real_escape_string($con, $_POST['message']);
    mysqli_query($con, "INSERT INTO guestbook_escaped(message) VALUES ('$message')");
}
$found = mysqli_query($con, "SELECT message FROM guestbook_escaped");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . htmlentities($row['message'], ENT_QUOTES) . '</p>';
}
?>
<form method="post"><input type="text" name="message"><button type="submit" name="send">Send</button></form>
