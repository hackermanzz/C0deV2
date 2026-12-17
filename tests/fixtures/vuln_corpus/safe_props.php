<?php
// expect-none
// Owned benign fixture: sanitized writes, unrelated classes and other objects' properties.
class SafePropsA {
    private $value;
    private $other;
    public function __construct() {
        $this->value = intval($_GET['v']);
        $this->other = new SafePropsB();
    }
    public function show() {
        echo $this->value;
        mysqli_query($GLOBALS['link'], "SELECT " . $this->value);
        echo $this->other->value;
    }
    public function local() {
        $this->value = 'literal';
        echo $this->value;
    }
}
class SafePropsB {
    public $value;
    private $dir;
    public function run() {
        return file_get_contents($this->dir);
    }
    public function __construct() {
        $this->dir = '/srv/fixed';
    }
}
class SafePropsC {
    private $dir;
    public function leak() {
        system($this->dir);
    }
}
