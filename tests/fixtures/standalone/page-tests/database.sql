-- Server version: 10.4.32-MariaDB
-- PHP Version: 8.2.12
SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
CREATE TABLE `items` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `label` varchar(60) NOT NULL) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
INSERT INTO `items` (`label`) VALUES ('row from page tests'), ('second row');
CREATE TABLE `members` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `city` varchar(60) NOT NULL, `code` int NOT NULL) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
INSERT INTO `members` (`city`, `code`) VALUES ('Old Town', 1);
