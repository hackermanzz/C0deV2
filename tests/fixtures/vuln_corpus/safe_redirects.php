<?php
// expect-none
// Owned benign fixture: redirects that cannot leave the site.
wp_redirect(wp_validate_redirect($_GET['next'], home_url()));
wp_safe_redirect($_GET['to']);
wp_redirect('/dashboard?tab=' . $_GET['tab']);
header('Location: /login.php?from=' . urlencode($_SERVER['REQUEST_URI']));
header('Content-Type: text/plain');
