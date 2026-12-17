<?php $name = $_GET['name']; // Comment ?><?php echo($name); // XSS 1 ?>
<script>
document.write('<?php echo($_GET['city']); // XSS 2 ?>');
</script>

<!-- 

http://localhost:8000/xss.php?name=<script>alert`1`</script>
http://localhost:8000/xss.php?city=%27);alert`1`//

 -->


