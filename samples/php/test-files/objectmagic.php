<?php

class MagicClass {
    private $data = [];

    // Constructor
    public function __construct() {
        echo "Constructor called<br>";
    }

    // Destructor
    public function __destruct() {
        echo "Destructor called<br>";
    }

    // Method for inaccessible methods (non-static)
    public function __call($name, $arguments) {
        echo "Calling method $name with arguments: " . implode(', ', $arguments) . "<br>";
    }

    // Method for inaccessible methods (static)
    public static function __callStatic($name, $arguments) {
        echo "Calling static method $name with arguments: " . implode(', ', $arguments) . "<br>";
    }

    // Property getter
    public function __get($name) {
        return $this->data[$name] ?? null;
    }

    // Property setter
    public function __set($name, $value) {
        $this->data[$name] = $value;
    }

    // Property isset
    public function __isset($name) {
        return isset($this->data[$name]);
    }

    // Property unset
    public function __unset($name) {
        unset($this->data[$name]);
    }

    // Serialization
    public function __sleep() { // __serialize()
        echo "Serialization in progress<br>";
        return ['data'];
    }

    // Unserialization
    public function __wakeup() { // __unserialize()
        echo "Unserialization in progress<br>";
    }

    // String representation
    public function __toString() {
        return "This is an instance of MagicClass<br>";
    }

    // Invoked when the object is treated like a function
    public function __invoke($arg) {
        echo "Invoking object with argument: $arg<br>";
    }

    // Called for var_export() on an object
    public static function __set_state($properties) {
        $obj = new self();
        $obj->data = $properties['data'] ?? [];
        return $obj;
    }

    // Cloning
    public function __clone() {
        echo "Cloning in progress<br>";
    }

    // Debug information
    public function __debugInfo() {
        return ['data' => $this->data];
    }
}

// Creating an instance of MagicClass
$magicObject = new MagicClass();

// Using magic methods
$magicObject->someMethod(1, 2, 3);
MagicClass::someStaticMethod(4, 5, 6);

$magicObject->propertyName = 'Hello';
echo "Property value: " . $magicObject->propertyName . "<br>";

unset($magicObject->propertyName);

if (isset($magicObject->propertyName)) {
    echo "Property exists<br>";
} else {
    echo "Property does not exist<br>";
}

// Serialization and unserialization
$serialized = serialize($magicObject);
$unserialized = unserialize($serialized);

// String representation
echo $magicObject;

// Invoking object
$magicObject("argument");

// Cloning
$clonedObject = clone $magicObject;

// Debug information
var_dump($magicObject);

// Destructor is automatically called when the script ends
?>
