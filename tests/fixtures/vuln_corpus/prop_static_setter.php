<?php
// Owned benign fixture: setter and static property flows inside one class.
class PropStaticSetter {
    private $label = '';
    private static $filter = '';
    public function set_label($v) {
        $this->label = $v;
    }
    public function load() {
        $this->set_label($_GET['label']);
        self::$filter = $_GET['f'];
    }
    public function render() {
        echo '<h3>' . $this->label . '</h3>'; // expect: xss
        $GLOBALS['wpdb']->query("DELETE FROM t WHERE k = '" . self::$filter . "'"); // expect: sqli
    }
}
