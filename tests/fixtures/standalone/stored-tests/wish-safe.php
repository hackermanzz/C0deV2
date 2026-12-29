<?php
// Safe copy of wish.php: an HTML escape at the output.
include 'config.php';
if (isset($_POST['send'])) {
    $message = mysqli_real_escape_string($con, $_POST['message']);
    mysqli_query($con, "INSERT INTO wishes_safe(wish) VALUES ('$message')");
}
$found = mysqli_query($con, "SELECT wish FROM wishes_safe");
while ($row = mysqli_fetch_array($found)) {
    echo '<p>' . htmlentities($row['wish'], ENT_QUOTES) . '</p>';
}
?>
<form method="post"><input type="text" name="message"><button type="submit" name="send">Send</button></form>
