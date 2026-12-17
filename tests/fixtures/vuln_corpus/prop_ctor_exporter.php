<?php
// Owned benign fixture: constructor stores request data, another method sinks it.
class PropCtorExporter {
    private $dir;
    public function run() {
        return file_get_contents($this->dir . '/export.csv'); // expect: path_traversal
    }
    public function __construct() {
        $this->dir = $_POST['dir'];
    }
}
class PropCtorChild extends PropCtorExporter {
    public function show() {
        echo '<p>' . $this->dir . '</p>'; // expect: xss
    }
}
