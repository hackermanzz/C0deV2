<?php
    function test1(){
        $a = "123";
        $b = test2($a);
        $c = $b + "123";
        $b = $a + "456";
    }
    function test2($a){
        $b = filter_var($a, FILTER_SANITIZE_STRING);
        return ($b + $a);

    }
?>

### User Inputs ###
# Tainted Variable Name: $a
# Function name: test1
# Line Number: 3
# Sink Function: None
# Sanitization Function: ["filter_var"]