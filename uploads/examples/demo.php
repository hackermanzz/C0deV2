<?php
    function clean($string) {
        $string = str_replace(' ', '-', $string);
        return preg_replace('/[^A-Za-z0-9\-]/', '', $string);
    }
    function addition($a, $b){
        return $a + $b;
    }

    function test($a) {
        $a = $_REQUEST['userInput'];
        $b = addition($a, ".php");
        $c = $b;
        $a = clean($a);
        echo $a;
    }

?>