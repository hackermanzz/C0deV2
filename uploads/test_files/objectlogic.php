<?php

class Calculator {
    public function add($num1, $num2) {
        return $num1 + $num2;
    }

    public function subtract($num1, $num2) {
        return $num1 - $num2;
    }

    public function multiply($num1, $num2) {
        return $num1 * $num2;
    }

    public function divide($num1, $num2) {
        if ($num2 != 0) {
            return $num1 / $num2;
        } else {
            return "Cannot divide by zero";
        }
    }
}

// Create an instance of the Calculator class
$calculator = new Calculator();

// Perform some calculations
$resultAddition = $calculator->add(10, 5);
$resultSubtraction = $calculator->subtract(10, 5);
$resultMultiplication = $calculator->multiply(10, 5);
$resultDivision = $calculator->divide(10, 5);

// Display the results
echo "Addition: $resultAddition<br>";
echo "Subtraction: $resultSubtraction<br>";
echo "Multiplication: $resultMultiplication<br>";
echo "Division: $resultDivision<br>";
?>
