-- Server version: 10.4.32-MariaDB
-- PHP Version: 8.2.12
CREATE TABLE `items` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `label` varchar(60) NOT NULL) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
INSERT INTO `items` (`label`) VALUES ('row from schema gaps'), ('second row');
CREATE TABLE `notes` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `title` varchar(60) NOT NULL) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
INSERT INTO `notes` (`title`) VALUES ('first note');
CREATE VIEW `item_view` AS SELECT `id`, `label` FROM `items`;
