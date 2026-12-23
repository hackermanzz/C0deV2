<?php
// Owned test fixture. The SQL file has no `basket` table, and `notes` has no `author` column.
define('NOTES', 'notes');
$con = mysqli_connect('localhost', 'gaps_user', 'gaps-fixture', 'gaps_db');
mysqli_report(MYSQLI_REPORT_OFF);
