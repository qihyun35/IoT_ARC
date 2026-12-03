# IoT-ARC: Automated IoT Asset Discovery & Risk Compliance Framework

An automated IoT security monitoring, Shadow IT detection, and compliance scoring system aligned with **NIST SP 800-100** (and underlying NIST SP 800-53 controls CM-8, RA-5, CA-7, and SI-4).

## Folder Structure

* `backend/app.py` — Python Flask Risk Intelligence Engine & API
* `backend/requirements.txt` — Python dependencies
* `database/database.sql` — MySQL/MariaDB schema (`iot_compliance`)
* `firmware/esp32_scanner.ino` — ESP32 ARP & TCP port network scanner
* `frontend_php/` — PHP & Chart.js compliance dashboard, whitelist manager, and NIST reports

## Key Features

* **Automated Asset Discovery (CM-8):** ESP32 sweeps the local subnet every 60 seconds, resolves real device MAC addresses via the lwIP ARP table, and probes common service ports (`21, 22, 23, 53, 80, 443, 445, 554, 1883, 8080, 8443`).
* **Shadow IoT Detection:** Automatically classifies discovered MAC addresses against the `authorized_devices` whitelist as either `Authorized` or `Shadow IoT`.
* **Network Health Score (NHS) Engine (RA-5):** Calculates a `0–100%` risk score per device using `NHS = max(0, 100 - (OP + WS + UD))`, penalizing unauthorized devices (`-45`), exposed/cleartext ports such as Telnet, FTP, MQTT, and SMB (`-5` to `-25` each, capped at `-45`), and weak RSSI signals (`-8` to `-15`).
* **Continuous Monitoring & Auto-Resolving Alerts (CA-7 / SI-4):** Generates `Critical` and `Warning` alerts in real time and automatically resolves them once a device is whitelisted or risky ports are closed.

## Local Setup & Installation

1. **Database (XAMPP / MySQL):** Start Apache and MySQL in XAMPP, open `http://localhost/phpmyadmin`, and import `database/database.sql` (default login: `admin` / `admin123`).
2. **Python Backend:** Open a terminal in `backend/`, run `pip install -r requirements.txt`, and start the server with `python app.py` (listens on port `5000`).
3. **PHP Web Dashboard:** Copy the `frontend_php` folder into `C:\xampp\htdocs\` and open `http://localhost/frontend_php/login.php`.
4. **ESP32 Firmware:** Open `firmware/esp32_scanner.ino` in Arduino IDE (with `ArduinoJson` installed), update `ssid`, `password`, `serverURL`, and `scanDoneURL` to match your Wi-Fi and host PC's IPv4 address, and upload to your ESP32.
