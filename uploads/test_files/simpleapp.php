<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Simple PHP Application</title>
</head>
<body>

<?php
// Initialize variables
$name = '';

// Check if the form is submitted
if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
    // Retrieve the name from the form
    $name = $_POST['name'];

    // Display a greeting message
    $greeting = "Hello, $name!";
}
?>

<h1>Simple PHP Application</h1>

<form method="post" action="">
    <label for="name">Enter your name:</label>
    <input type="text" id="name" name="name" value="<?php echo htmlspecialchars($name); ?>" required>
    <button type="submit">Submit</button>
</form>

<?php if (isset($greeting)): ?>
    <p><?php echo $greeting; ?></p>
<?php endif; ?>
<img class="uHGFVd AZNDm" alt="" style="display:none" data-csiid="2" data-atf="0">
<img class="bsfygf" src="https://fonts.gstatic.com/s/i/productlogos/googleg/v6/24px.svg" alt="Google">
<a jsname="PwyVob" class="o8xTWc gyPpGe" href="#" role="link" jsaction="xoizsc">Turn off continuous scrolling</a>
<a href="https://policies.google.com/terms?hl=en-SG&amp;fg=1" data-jsarwt="1" data-usg="AOvVaw07M1ccFuy9bHDai_b4rBAq" data-ved="2ahUKEwjgp-n5veKDAxU_zTgGHa52CEUQu58KegQICBAO">Terms</a>'
<a href="/support" alt="sup">sup</a>
</body>
</html>
