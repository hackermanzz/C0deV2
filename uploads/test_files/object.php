<?php

// Define a class called 'Person'
class Person {
    // Properties (attributes) of the class
    public $name;
    public $age;

    // Constructor method to initialize the object
    public function __construct($name, $age) {
        $this->name = $name;
        $this->age = $age;
    }

    // Method to display information about the person
    public function displayInfo() {
        echo "Name: " . $this->name . "<br>";
        echo "Age: " . $this->age . "<br>";
    }
}

// Create objects (instances) of the 'Person' class
$person1 = new Person("John Doe", 25);
$person2 = new Person("Jane Smith", 30);

// Display information about each person
echo "Person 1:<br>";
$person1->displayInfo();
echo "<br>";

echo "Person 2:<br>";
$person2->displayInfo();
?>
