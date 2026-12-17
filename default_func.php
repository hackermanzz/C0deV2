<?php
// Get the list of all defined functions
$allFunctions = get_defined_functions();

// Access the built-in functions
$builtInFunctions = $allFunctions['internal'];

// Print the list of built-in functions
foreach ($builtInFunctions as $function) {
    echo $function . "<br>";
}
?>