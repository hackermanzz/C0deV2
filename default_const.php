<?php
$predefinedConstants = get_defined_constants();

foreach ($predefinedConstants as $constant => $value) {
    echo $constant . "<br>";
}
?>