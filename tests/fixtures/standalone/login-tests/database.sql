-- PHP Version: 8.2.12
SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
CREATE DATABASE IF NOT EXISTS `members_db`;
USE `members_db`;
CREATE TABLE `accounts` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `fullname` varchar(80), `mail` varchar(120), `phone` bigint, `secret` varchar(255), `city` varchar(80));
CREATE TABLE `staff` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `username` varchar(80), `secret` varchar(255));
CREATE TABLE `items` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `label` varchar(80));
INSERT INTO `items` (`label`) VALUES ('first');
INSERT INTO `staff` (`username`, `secret`) VALUES ('boss', 'not-a-hash');
