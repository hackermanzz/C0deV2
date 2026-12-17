<?php
    namespace app;
    #use app\behind\more_behind\example4;
    #use app\behind\example3;

    
    function test3(){
        $a = "123";
        $b = test4($a);
        $c = $b + "123";
        $b = $a + "456";
    }
    function test4($a){
        $b = filter_var($a, FILTER_SANITIZE_STRING);
        return ($b + $a);

    }

    function test5(){
        test6();
        test7();
        echo "check";
    }
?>