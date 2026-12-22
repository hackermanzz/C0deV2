<?php
// expect-none
// Each project function returns one check that the engine knows.
class Safe_Project_Check {
    public static function ip($ip) { return filter_var($ip, FILTER_VALIDATE_IP) !== false; }
    public static function mode($mode) { return in_array($mode, array('fast', 'slow'), true); }
}
function safe_project_check_run($ip, $mode) {
    if (Safe_Project_Check::ip($ip)) {
        system('ping ' . $ip);
    }
    if (!Safe_Project_Check::mode($mode)) {
        return;
    }
    system('run ' . $mode);
}
safe_project_check_run($_GET['ip'], $_GET['mode']);
