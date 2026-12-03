-- phpMyAdmin SQL Dump
-- version 5.2.1
-- https://www.phpmyadmin.net/
--
-- Host: 127.0.0.1
-- Generation Time: Nov 05, 2026 at 02:24 PM
-- Server version: 10.4.32-MariaDB
-- PHP Version: 8.2.12

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- Database: `iot_compliance`
--

-- Creates the database and selects it (added for a fresh setup)
CREATE DATABASE IF NOT EXISTS `iot_compliance` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
USE `iot_compliance`;

-- --------------------------------------------------------

--
-- Table structure for table `alerts`
--

CREATE TABLE `alerts` (
  `id` int(11) NOT NULL,
  `device_mac` varchar(17) DEFAULT NULL,
  `alert_type` varchar(100) DEFAULT NULL,
  `severity` enum('Info','Warning','Critical') DEFAULT 'Warning',
  `message` text DEFAULT NULL,
  `is_resolved` tinyint(1) DEFAULT 0,
  `resolved_at` timestamp NULL DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table `authorized_devices`
--

CREATE TABLE `authorized_devices` (
  `id` int(11) NOT NULL,
  `device_name` varchar(100) NOT NULL,
  `mac_address` varchar(17) NOT NULL,
  `device_type` enum('Laptop','Phone','IoT Sensor','Smart Plug','IP Camera','ESP32','Other') DEFAULT 'Other',
  `owner` varchar(100) DEFAULT NULL,
  `location` varchar(100) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table `detected_devices`
--

CREATE TABLE `detected_devices` (
  `id` int(11) NOT NULL,
  `mac_address` varchar(17) NOT NULL,
  `ip_address` varchar(45) DEFAULT NULL,
  `ssid` varchar(100) DEFAULT NULL,
  `signal_strength` int(11) DEFAULT NULL,
  `vendor` varchar(100) DEFAULT NULL,
  `channel` int(11) DEFAULT NULL,
  `status` enum('Authorized','Shadow IoT','Rogue') DEFAULT 'Shadow IoT',
  `first_seen` timestamp NOT NULL DEFAULT current_timestamp(),
  `last_seen` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `detection_count` int(11) DEFAULT 1,
  `open_ports` varchar(255) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table `risk_logs`
--

CREATE TABLE `risk_logs` (
  `id` int(11) NOT NULL,
  `device_mac` varchar(17) DEFAULT NULL,
  `nhs_score` decimal(5,2) DEFAULT NULL CHECK (`nhs_score` >= 0 and `nhs_score` <= 100),
  `risk_level` enum('Low Risk','Moderate Risk','High Risk','Critical Risk') DEFAULT 'Moderate Risk',
  `unauthorized_penalty` int(11) DEFAULT 0,
  `signal_penalty` int(11) DEFAULT 0,
  `open_ports_penalty` int(11) DEFAULT 0,
  `remarks` text DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table `scan_logs`
--

CREATE TABLE `scan_logs` (
  `id` int(11) NOT NULL,
  `scan_start` timestamp NULL DEFAULT NULL,
  `scan_end` timestamp NULL DEFAULT NULL,
  `total_devices_found` int(11) DEFAULT 0,
  `authorized_count` int(11) DEFAULT 0,
  `shadow_count` int(11) DEFAULT 0,
  `avg_nhs` decimal(5,2) DEFAULT 0.00,
  `scan_duration_seconds` int(11) DEFAULT 0,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `devices_found` int(11) DEFAULT 0,
  `shadow_found` int(11) DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table `users`
--

CREATE TABLE `users` (
  `id` int(11) NOT NULL,
  `username` varchar(50) NOT NULL,
  `password` varchar(255) NOT NULL,
  `full_name` varchar(100) DEFAULT NULL,
  `role` varchar(20) DEFAULT 'viewer'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

--
-- Indexes for dumped tables
--

--
-- Indexes for table `alerts`
--
ALTER TABLE `alerts`
  ADD PRIMARY KEY (`id`),
  ADD KEY `idx_resolved` (`is_resolved`),
  ADD KEY `idx_severity` (`severity`);

--
-- Indexes for table `authorized_devices`
--
ALTER TABLE `authorized_devices`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `mac_address` (`mac_address`);

--
-- Indexes for table `detected_devices`
--
ALTER TABLE `detected_devices`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `mac_address` (`mac_address`),
  ADD KEY `idx_status` (`status`),
  ADD KEY `idx_last_seen` (`last_seen`);

--
-- Indexes for table `risk_logs`
--
ALTER TABLE `risk_logs`
  ADD PRIMARY KEY (`id`),
  ADD KEY `idx_nhs` (`nhs_score`),
  ADD KEY `idx_created` (`created_at`);

--
-- Indexes for table `scan_logs`
--
ALTER TABLE `scan_logs`
  ADD PRIMARY KEY (`id`);

--
-- Indexes for table `users`
--
ALTER TABLE `users`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `username` (`username`);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table `alerts`
--
ALTER TABLE `alerts`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `authorized_devices`
--
ALTER TABLE `authorized_devices`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `detected_devices`
--
ALTER TABLE `detected_devices`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `risk_logs`
--
ALTER TABLE `risk_logs`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `scan_logs`
--
ALTER TABLE `scan_logs`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `users`
--
ALTER TABLE `users`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

--
-- Default login: admin / admin123 (added for a fresh setup)
--
INSERT IGNORE INTO `users` (`username`, `password`, `full_name`, `role`)
VALUES ('admin', 'admin123', 'System Administrator', 'admin');

COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
