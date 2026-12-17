<?php
// Owned benign fixture: $this/self/static resolution.
class ClassMethodsDemo {
    public function entry() {
        $this->render($_GET['title']);
        self::run($_POST['cmd']);
    }
    private function render($title) {
        echo "<h2>$title</h2>"; // expect: xss
    }
    public static function run($cmd) {
        shell_exec($cmd); // expect: cmdi
    }
    public function clean() {
        $this->render(esc_html($_GET['t']));
        self::run(escapeshellarg($_GET['c']));
    }
}
