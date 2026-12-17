<?php  

  
function myfunction($a) {
  $cmd = $_COOKIE['cmd'];
  exec("cat /var/log/apache2/access.log | grep " . $cmd);
  test2($cmd);
  echo $cmd;
  exec("cat /var/log/apache2/access.log | grep " . $cmd);

}
function test2($b){
  $input = $_COOKIE['input'];
  exec("cat /var/log/apache2/access.log | grep " . $input);
}
$t = $_COOKIE['cmd'];
exec("cat /var/log/apache2/access.log | grep " . $t);
?>  