<?php
// Project functions that look like checks but let unsafe values through.
function project_check_not_number($value) { return !is_numeric($value); }
function project_check_lenient($value) {
    if (is_numeric($value)) {
        return true;
    }
    return true;
}
function project_check_second($name, $id) { return is_numeric($id); }
function project_check_run($id, $name) {
    if (project_check_not_number($id)) {
        system('kill ' . $id); // expect: cmdi
    }
    if (project_check_lenient($id)) {
        system('kill ' . $id); // expect: cmdi
    }
    if (project_check_second($name, $id)) {
        system('id ' . $name); // expect: cmdi
    }
}
project_check_run($_GET['id'], $_GET['name']);
