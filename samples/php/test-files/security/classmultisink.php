<?php

class CommandExecutor {
    private $dbConnection;

    public function __construct($host, $username, $password, $database) {
        // Establish database connection
        $this->dbConnection = mysqli_connect($host, $username, $password, $database);

        // Check connection
        if (mysqli_connect_errno()) {
            echo "Failed to connect to MySQL: " . mysqli_connect_error();
            exit();
        }
    }

    public function executeDatabaseQuery($query) {
        // Perform query
        $result = mysqli_query($this->dbConnection, $query);

        // Check for errors
        if (!$result) {
            echo "Error executing query: " . mysqli_error($this->dbConnection);
            return false;
        }

        // Fetch data if it's a SELECT query
        $data = [];
        if (strpos(strtoupper($query), 'SELECT') !== false) {
            while ($row = mysqli_fetch_assoc($result)) {
                $data[] = $row;
            }
        }

        return $data;
    }

    public function executeShellCommand($command) {
        // Execute the command
        exec($command, $output, $return_var);

        // Check for errors
        if ($return_var !== 0) {
            echo "Error executing shell command: " . implode("\n", $output);
            return false;
        }

        // Return output
        return $output;
    }

    public function __destruct() {
        // Close database connection
        mysqli_close($this->dbConnection);
    }
}

// Example usage
$executor = new CommandExecutor("localhost", "username", "password", "database");

// Process user input
if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $operation = $_POST['operation'];
    $input = $_POST['input'];

    if ($operation === "db") {
        $data = $executor->executeDatabaseQuery($input);
        if ($data !== false) {
            echo "<pre>";
            print_r($data);
            echo "</pre>";
        }
    } elseif ($operation === "shell") {
        $output = $executor->executeShellCommand($input);
        if ($output !== false) {
            echo "<pre>";
            print_r($output);
            echo "</pre>";
        }
    } else {
        echo "Invalid operation specified.";
    }
}

?>

<!DOCTYPE html>
<html>
<head>
    <title>PHP Function with Single User Input</title>
</head>
<body>
    <h2>Execute Database Query or Shell Command</h2>
    <form method="post">
        <label for="operation">Operation (db or shell):</label><br>
        <input type="text" id="operation" name="operation" required><br>
        <label for="input">Enter your query/command:</label><br>
        <textarea id="input" name="input" rows="4" cols="50" required></textarea><br>
        <input type="submit" value="Execute">
    </form>
</body>
</html>
