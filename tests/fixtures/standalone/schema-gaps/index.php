<?php
include 'config.php';
$row = mysqli_fetch_assoc(mysqli_query($con, "SELECT label FROM items WHERE id=1"));
?>
<!-- Select one from trending where the date is new: these words are not a statement. -->
<p><?php echo htmlentities($row['label']); ?></p>
<p>Update your basket from one page, or delete from it.</p>
