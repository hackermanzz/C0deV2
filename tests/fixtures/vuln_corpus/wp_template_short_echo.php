<div class="search">
<?php $q = $_GET['q']; ?>
<input value="<?= $q ?>"> <?php // expect: xss ?>
<p><?= esc_html($_GET['q']) ?></p>
</div>
