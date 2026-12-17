<?php
// Owned benign fixture: request-controlled outbound URLs (placeholders only).
$ch = curl_init($_GET['url']); // expect: ssrf
$ch2 = curl_init();
curl_setopt($ch2, CURLOPT_URL, $_POST['endpoint']); // expect: ssrf
curl_setopt($ch2, CURLOPT_TIMEOUT, 5);
$response = wp_remote_get($_REQUEST['feed']); // expect: ssrf
$sock = fsockopen($_GET['host'], 80); // expect: ssrf
