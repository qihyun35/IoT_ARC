import serial
import json
import threading
import time
import mysql.connector
from flask import Flask, request, jsonify
from flask_cors import CORS

# --- CONFIGURATION ---
SERIAL_PORT = 'COM7'       # Change to match your ESP32 port (e.g., COM3, COM4, COM7)
BAUD_RATE = 115200
USE_SERIAL = False         # True = also read devices from the ESP32 over USB

DB_CONFIG = {
    'host': 'localhost',
    'port': 3306,
    'user': 'root',
    'password': '',         # Default XAMPP MySQL password is blank
    'database': 'iot_compliance'
}

app = Flask(__name__)
CORS(app)

def get_db():
    return mysql.connector.connect(**DB_CONFIG)



# RISK INTELLIGENCE ENGINE  (Objective 3 + 4)
# NHS = 100 - (OP + WS + UD)
#   OP = Open Ports penalty     (NIST RA-5 Vulnerability Scanning)
#   WS = Weak Signal penalty    (NIST SI-4 System Monitoring)
#   UD = Unauthorized Device    (NIST CM-8 Component Inventory)

UD_PENALTY = 45          # device not in whitelist
OP_MAX = 45              # maximum total deduction for open ports

# port: (service name, penalty, explanation)
RISKY_PORTS = {
    23:   ('Telnet',        25, 'sends passwords in clear text'),
    21:   ('FTP',           20, 'sends passwords in clear text'),
    1883: ('MQTT',          15, 'IoT messages without encryption'),
    445:  ('SMB',           15, 'file sharing exposed'),
    554:  ('RTSP camera',   10, 'camera video stream exposed'),
    80:   ('HTTP',          10, 'web admin page without encryption'),
    8080: ('HTTP-alt',      10, 'web admin page without encryption'),
    22:   ('SSH',            5, 'remote login enabled'),
}
CLEAR_TEXT = {21, 23}    # insecure protocols = compliance failure


def calculate_nhs(authorized, open_ports, rssi):
    """Returns (nhs_score, risk_level, list of problems found)."""
    problems = []

    ud = 0 if authorized else UD_PENALTY
    if ud:
        problems.append('Shadow IoT: not in whitelist (CM-8)')

    op = 0
    for port in open_ports:
        if port in RISKY_PORTS:
            name, penalty, why = RISKY_PORTS[port]
            op += penalty
            problems.append(f'{name} port {port} open - {why} (RA-5)')
    op = min(op, OP_MAX)

    ws = 0
    if rssi is not None:
        if rssi < -80:
            ws = 15
            problems.append(f'Weak signal {rssi} dBm (SI-4)')
        elif rssi < -70:
            ws = 8
            problems.append(f'Fair signal {rssi} dBm (SI-4)')

    nhs = max(0, 100 - (op + ws + ud))

    if nhs >= 80:
        level = 'Low Risk'
    elif nhs >= 60:
        level = 'Moderate Risk'
    elif nhs >= 40:
        level = 'High Risk'
    else:
        level = 'Critical Risk'
    return nhs, level, problems


def raise_alert(cursor, mac, alert_type, message, severity):
    """Create an alert only if the same one is not already open."""
    cursor.execute("SELECT id FROM alerts WHERE device_mac=%s AND alert_type=%s AND is_resolved=FALSE",
                   (mac, alert_type))
    if cursor.fetchone() is None:
        cursor.execute("INSERT INTO alerts (device_mac, alert_type, message, severity) VALUES (%s,%s,%s,%s)",
                       (mac, alert_type, message, severity))



# PROCESS ONE DEVICE (used by both HTTP and USB serial)

def process_device(data):
    mac = str(data.get('mac', '')).upper()
    if not mac or mac == '00:00:00:00:00:00':
        return None
    ip = data.get('ip')
    ssid = data.get('ssid')
    rssi = data.get('rssi')                 # None = unknown
    open_ports = [int(p) for p in data.get('open_ports', [])]

    db = get_db()
    cursor = db.cursor()

    # 1. Device Verification (Objective 2): is it in the whitelist?
    cursor.execute("SELECT id FROM authorized_devices WHERE mac_address = %s", (mac,))
    authorized = cursor.fetchone() is not None
    status = 'Authorized' if authorized else 'Shadow IoT'

    # 2. Save the device (Objective 1)
    cursor.execute("""
        INSERT INTO detected_devices
            (mac_address, ip_address, ssid, signal_strength, status, open_ports, last_seen, detection_count)
        VALUES (%s, %s, %s, %s, %s, %s, NOW(), 1)
        ON DUPLICATE KEY UPDATE
            ip_address = VALUES(ip_address),
            ssid = VALUES(ssid),
            signal_strength = VALUES(signal_strength),
            status = VALUES(status),
            open_ports = VALUES(open_ports),
            last_seen = NOW(),
            detection_count = detection_count + 1
    """, (mac, ip, ssid, rssi, status, ','.join(map(str, sorted(open_ports)))))

    # 3. Risk evaluation (Objectives 3 + 4)
    nhs, level, problems = calculate_nhs(authorized, open_ports, rssi)
    remarks = '; '.join(problems)[:255] or 'Compliant - no issues found'

    # Save a risk log only when the score changes (keeps history small)
    cursor.execute("SELECT nhs_score FROM risk_logs WHERE device_mac=%s ORDER BY created_at DESC, id DESC LIMIT 1",
                   (mac,))
    last = cursor.fetchone()
    if last is None or last[0] != nhs:
        cursor.execute("INSERT INTO risk_logs (device_mac, nhs_score, risk_level, remarks) VALUES (%s,%s,%s,%s)",
                       (mac, nhs, level, remarks))

    # 4. Alerts (Objective 5)
    current = []
    if not authorized:
        current.append('Shadow IoT Detected')
        raise_alert(cursor, mac, 'Shadow IoT Detected',
                    f'Unauthorized device {mac} at {ip} on {ssid}. Add it to the whitelist if approved, '
                    f'otherwise disconnect it.', 'Critical')
    for port in open_ports:
        if port in RISKY_PORTS:
            name, penalty, why = RISKY_PORTS[port]
            atype = f'Insecure Port: {name} ({port})'
            current.append(atype)
            raise_alert(cursor, mac, atype, f'{mac} at {ip}: {name} is open - {why}.',
                        'Critical' if port in CLEAR_TEXT else 'Warning')

    # Close alerts that are fixed (device whitelisted / port closed)
    cursor.execute("SELECT id, alert_type FROM alerts WHERE device_mac=%s AND is_resolved=FALSE", (mac,))
    for alert_id, atype in cursor.fetchall():
        if atype not in current:
            cursor.execute("UPDATE alerts SET is_resolved=TRUE WHERE id=%s", (alert_id,))

    db.commit()
    cursor.close()
    db.close()
    print(f"[Captured] {mac} {ip} | {status} | ports {open_ports} | NHS {nhs}% {level}")
    return {'status': status, 'nhs': nhs, 'risk_level': level}


# --- BACKGROUND SERIAL BRIDGE THREAD ---
def serial_ingest_loop():
    print(f"[*] Serial bridge thread started. Connecting to {SERIAL_PORT}...")
    ser = None

    while True:
        # Reconnection handler in case the cable is unplugged
        if ser is None or not ser.is_open:
            try:
                ser = serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=1)
                print(f"[+] Successfully opened {SERIAL_PORT}. Listening for packets...")
            except Exception:
                time.sleep(2)
                continue

        try:
            raw_line = ser.readline().decode('utf-8', errors='ignore').strip()
            if not raw_line or not raw_line.startswith('{'):
                continue
            process_device(json.loads(raw_line))

        except json.JSONDecodeError:
            pass
        except mysql.connector.Error as err:
            print(f"[!] Database error: {err}")
            time.sleep(1)
        except Exception as e:
            print(f"[!] Serial loop exception: {e}")
            if ser:
                ser.close()
            ser = None
            time.sleep(2)


# --- HTTP ROUTES ---
@app.route('/report', methods=['POST'])
def report_device():
    data = request.json or {}
    if not data.get('mac'):
        return jsonify({"status": "error", "message": "Missing MAC"}), 400
    try:
        result = process_device(data)
        return jsonify({"status": "success", "result": result}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/scan_done', methods=['POST'])
def scan_done():
    """ESP32 calls this after each full scan -> scan history (NIST CA-7)."""
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("""
            SELECT COUNT(*), SUM(status = 'Shadow IoT'), ROUND(AVG(r.nhs_score), 1)
            FROM detected_devices d
            LEFT JOIN risk_logs r ON r.id = (SELECT id FROM risk_logs WHERE device_mac = d.mac_address
                                             ORDER BY created_at DESC, id DESC LIMIT 1)
            WHERE d.last_seen > NOW() - INTERVAL 10 MINUTE
        """)
        found, shadow, avg = cursor.fetchone()
        cursor.execute("INSERT INTO scan_logs (devices_found, shadow_found, avg_nhs) VALUES (%s,%s,%s)",
                       (found or 0, shadow or 0, avg))
        db.commit()
        cursor.close()
        db.close()
        print(f"[Scan complete] {found} devices online, {shadow} Shadow IoT, average NHS {avg}%")
        return jsonify({"status": "success"}), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy"}), 200


# --- MAIN ENTRY POINT ---
if __name__ == '__main__':
    if USE_SERIAL:
        bridge_thread = threading.Thread(target=serial_ingest_loop, daemon=True)
        bridge_thread.start()

    print("=" * 50)
    print(" Unified Flask Server & ESP32 Bridge Active")
    print(" Listening for ESP32 on port 5000")
    print("=" * 50)

    # use_reloader=False prevents Flask from spinning up two duplicate COM port listeners
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)
