<?php
// expect-none
// The request value is in the store, but under a key that no sink reads.
class Safe_Trace_Store {
    private static $vars = array();
    public static function setKeyVal($key, $val) { self::$vars[$key] = $val; }
    public static function getVal($key) { return self::$vars[$key]; }
}
class Safe_Trace_Settings {
    const ARCHIVE = 'archive';
    public static function read($name) { return Safe_Trace_Store::getVal($name); }
}
Safe_Trace_Store::setKeyVal('main_url', $_REQUEST['main_url']);
Safe_Trace_Store::setKeyVal(Safe_Trace_Settings::ARCHIVE, 'site.zip');
readfile('/srv/' . Safe_Trace_Settings::read('archive'));
