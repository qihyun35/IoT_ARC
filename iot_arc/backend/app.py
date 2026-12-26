import mysql.connector
from flask import Flask, request, jsonify
from flask_cors import CORS         #Cross-Origin Resource Sharing - allows two diff server to communicate (flask and dashboard)


DB_CONFIG = {
    'host': 'localhost',
    'port': 3306,
    'user': 'root',
    'password': '',         # Default password is blank
    'database': 'iot_compliance'
}

app = Flask(__name__)
CORS(app)

def get_db():
    return mysql.connector.connect(**DB_CONFIG) #rewrite line 14-20


# NHS = 100 - (OP + WS + UD)
#   OP = Open Ports penalty
#   WS = Weak Signal penalty
#   UD = Unauthorized Device penalty

UD_PENALTY = 45          # deduct points of device not in whitelist
OP_MAX = 45              # maximum total deduction for open ports

# port: (service name, penalty values, explanation)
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
    # Returns (nhs_score, risk_level, list of problems found)
    problems = []

    ud = 0 if authorized else UD_PENALTY
    if ud:
        problems.append('Shadow IoT: not in whitelist (NIST SP 800-100 §8.4.5)') #if there was a penalty, record the reason

    op = 0          # initial open ports penalty = 0
    for port in open_ports:
        if port in RISKY_PORTS:
            name, penalty, why = RISKY_PORTS[port]          # loop over each open port
            op += penalty                                   # add penalty
            problems.append(f'{name} port {port} open - {why} (NIST SP 800-100 §10.1)')
    op = min(op, OP_MAX) # min=op, max = op_max

    ws = 0
    if rssi is not None:
        if rssi < -80:
            ws = 15
            problems.append(f'Weak signal {rssi} dBm (NIST SP 800-100 §11.6)')
        elif rssi < -70:
            ws = 8
            problems.append(f'Fair signal {rssi} dBm (NIST SP 800-100 §11.6)')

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
    # create an alert but don't create a duplicate if the same alert is already active
    cursor.execute("SELECT id FROM alerts WHERE device_mac=%s AND alert_type=%s AND is_resolved=FALSE",
                   (mac, alert_type))                                                                       # check if this alert already exists
    if cursor.fetchone() is None:                                                                           # only insert if none was found
        cursor.execute("INSERT INTO alerts (device_mac, alert_type, message, severity) VALUES (%s,%s,%s,%s)",
                       (mac, alert_type, message, severity))



# function handles one single device at a time

def process_device(data):
    # read the incoming data
    mac = str(data.get('mac', '')).upper()
    if not mac or mac == '00:00:00:00:00:00':
        return None
    ip = data.get('ip')
    ssid = data.get('ssid')
    rssi = data.get('rssi')                 # None = unknown
    open_ports = [int(p) for p in data.get('open_ports', [])]       # in int

    db = get_db()
    cursor = db.cursor()

    # device verification (Objective 2): is it in the whitelist?
    cursor.execute("SELECT id FROM authorized_devices WHERE mac_address = %s", (mac,))
    authorized = cursor.fetchone() is not None      #true if found, false if not
    status = 'Authorized' if authorized else 'Shadow IoT'

    # saves the device into detected_devices (obj 1)
    cursor.execute("""
        INSERT INTO detected_devices
            (mac_address, ip_address, ssid, signal_strength, status, open_ports, last_seen, detection_count)
        VALUES (%s, %s, %s, %s, %s, %s, NOW(), 1)
        ON DUPLICATE KEY UPDATE                             /*if mac already exists, update all these so it can keeps getting updated*/
            ip_address = VALUES(ip_address),
            ssid = VALUES(ssid),
            signal_strength = VALUES(signal_strength),
            status = VALUES(status),
            open_ports = VALUES(open_ports),
            last_seen = NOW(),
            detection_count = detection_count + 1
    """, (mac, ip, ssid, rssi, status, ','.join(map(str, sorted(open_ports)))))         # sort ports and store as text 

    # risk evaluation (obj 3 & 4)
    nhs, level, problems = calculate_nhs(authorized, open_ports, rssi)
    remarks = '; '.join(problems)[:255] or 'Compliant - no issues found'

    # save a risk log only when the score changes 
    cursor.execute("SELECT nhs_score FROM risk_logs WHERE device_mac=%s ORDER BY created_at DESC, id DESC LIMIT 1",
                   (mac,))
    last = cursor.fetchone()
    if last is None or last[0] != nhs:      # only save a new log if the score changed
        cursor.execute("INSERT INTO risk_logs (device_mac, nhs_score, risk_level, remarks) VALUES (%s,%s,%s,%s)",
                       (mac, nhs, level, remarks))

    # alerts (Objective 5)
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

    # close alerts that are fixed (device whitelisted / port closed)
    cursor.execute("SELECT id, alert_type FROM alerts WHERE device_mac=%s AND is_resolved=FALSE", (mac,))
    for alert_id, atype in cursor.fetchall():       # get all the alerts that are still open
        if atype not in current:
            cursor.execute("UPDATE alerts SET is_resolved=TRUE WHERE id=%s", (alert_id,))

    db.commit()
    cursor.close()
    db.close()
    print(f"[Captured] {mac} {ip} | {status} | ports {open_ports} | NHS {nhs}% {level}")
    return {'status': status, 'nhs': nhs, 'risk_level': level}



#   HTTP ROUTES
@app.route('/report', methods=['POST'])         #defines a URL
def report_device():
    data = request.json or {}                   #read the JSON the ESP32 sent or empty
    if not data.get('mac'):                     #no data, error 
        return jsonify({"status": "error", "message": "Missing MAC"}), 400
    try:
        result = process_device(data)           #hand the data to the function
        return jsonify({"status": "success", "result": result}), 200            #reply to the ESP32 with 200 (success)
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500             #if crashes, reply 500 (error)


@app.route('/scan_done', methods=['POST'])
def scan_done():            # called once after a full scan finishes
    # ESP32 calls this after each full scan -> scan history 
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("""
            SELECT COUNT(*), SUM(status = 'Shadow IoT'), ROUND(AVG(r.nhs_score), 1)
            FROM detected_devices d
            LEFT JOIN risk_logs r ON r.id = (SELECT id FROM risk_logs WHERE device_mac = d.mac_address
                                             ORDER BY created_at DESC, id DESC LIMIT 1)
            WHERE d.last_seen > NOW() - INTERVAL 10 MINUTE              /* only count devices seen in the last 10 minutes */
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

# to checl if the server alive
@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy"}), 200


# starts server
if __name__ == '__main__':

    print("=" * 50)
    print("Flask Server Active")
    print("Listening for ESP32 on port 5000")
    print("=" * 50)

 # use_reloader=False stops Flask from starting twice when debug mode is on
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)
