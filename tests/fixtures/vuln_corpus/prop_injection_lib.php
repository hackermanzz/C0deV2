<?php
// Owned benign fixture: constructor promotion; the class is instantiated in prop_injection_use.php.
class PropInjectionRunner {
    public function __construct(private string $command) {}
    public function go() {
        system($this->command); // expect: cmdi
    }
}
