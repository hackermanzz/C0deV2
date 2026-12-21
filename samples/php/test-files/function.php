<?php

function hello($a, $b)
{
    echo "Hello";
    return;
}

function subtraction()
{
    static $original = 'original';
    static $result = 'result';
    return [$original, $result];
}

function multiplication()
{
    static $original = 'original';

    return $original;
}

function addition($a, $b)
{
    while ($i < 6) {
        echo $i;
        $i++;
    }
    return $a + $b;
}


function funcname()
{
    $randomNum = [];
    for ($i = 0; $i < 5; $i++) {
        $randomNum[] = rand(1, 10);
    }

    if (in_array(5, $randomNum)) {
        echo 'found';
    } else {
        echo 'not found';
    }
}

function switchcase()
{
    $randomNum = [];
    for ($i = 0; $i < 5; $i++) {
        if ($i == 3) {
            $randomNum[] = 3;
        } else {
            $randomNum[] = rand(1, 10);
        }
    }
    if (in_array(5, $randomNum)) {
        echo '5 found';
    } elseif (in_array(3, $randomNum)) {
        echo '3 found';
    } else {
        echo 'not found';
    }
    $i = 0;
    do {
        echo $i;
    } while ($i > 0);
    switch ($i) {
        case 0:
            echo "i equals 0";
            break;
        case 1:
            echo "i equals 1";
            break;
        case 2:
            echo "i equals 2";
            break;
    }
}

$var1 = "hello";
echo $var1 . "world";


?>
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

    <?php if (isset($greeting)) : ?>
        <p><?php echo $greeting; ?></p>
    <?php endif; ?>
    <img class="uHGFVd AZNDm" alt="" style="display:none" data-csiid="2" data-atf="0">
    <img class="bsfygf" src="https://fonts.gstatic.com/s/i/productlogos/googleg/v6/24px.svg" alt="Google">
    <a jsname="PwyVob" class="o8xTWc gyPpGe" href="#" role="link" jsaction="xoizsc">Turn off continuous scrolling</a>
    <a href="https://policies.google.com/terms?hl=en-SG&amp;fg=1" data-jsarwt="1" data-usg="AOvVaw07M1ccFuy9bHDai_b4rBAq" data-ved="2ahUKEwjgp-n5veKDAxU_zTgGHa52CEUQu58KegQICBAO">Terms</a>'
    <a href="/support" alt="sup">sup</a>
</body>

</html>