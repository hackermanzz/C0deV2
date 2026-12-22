<?php
// The caller chooses the key of a store.
class Trace_Store {
    private static $vars = array();
    public static function setKeyVal($key, $val) { self::$vars[$key] = $val; }
    public static function getVal($key) { return self::$vars[$key]; }
}
class Trace_Settings {
    public static function read($name) { return Trace_Store::getVal($name); }
}
Trace_Store::setKeyVal('main_url', $_REQUEST['main_url']);
echo Trace_Settings::read('main_url'); // expect: xss
