-- PHP Version: 8.2.12
SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
CREATE DATABASE IF NOT EXISTS `board_db`;
USE `board_db`;
CREATE TABLE `accounts` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `fullname` varchar(80), `mail` varchar(120), `secret` varchar(255), `about` text, `about_safe` text, `motto` varchar(120), `motto_safe` varchar(120), `age` int(11), `age_safe` int(11));
CREATE TABLE `guestbook` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `message` text);
CREATE TABLE `guestbook_filtered` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `message` text);
CREATE TABLE `guestbook_escaped` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `message` text);
CREATE TABLE `tags` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `label` varchar(8));
CREATE TABLE `tags_safe` (`id` int NOT NULL AUTO_INCREMENT PRIMARY KEY, `label` varchar(8));
