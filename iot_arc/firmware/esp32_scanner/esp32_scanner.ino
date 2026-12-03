#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include "lwip/etharp.h"
#include "lwip/netif.h"
#include "lwip/tcpip.h"

const char* ssid = "YOUR_WIFI_SSID"
const char* password = "YOUR_WIFI_PASSWORD"
const char* serverURL = "http://172.20.10.4:5000/report";
const char* scanDoneURL = "http://172.20.10.4:5000/scan_done";

String subnetBase = "";

// Ports to check. Risky ones (21, 23, 1883, 554...) lower the NHS score.
int ports[] = {21, 22, 23, 53, 80, 443, 445, 554, 1883, 8080, 8443};
const int NUM_PORTS = sizeof(ports) / sizeof(ports[0]);

// ============================================
// GET REAL MAC ADDRESS FROM THE ARP TABLE
// When the ESP32 tries to connect to an IP, the device answers with its
// MAC address. The ESP32 keeps that answer in its ARP table.
// ============================================
bool getMacFromARP(String ip, uint8_t* mac) {
  ip4_addr_t target;
  if (!ip4addr_aton(ip.c_str(), &target)) return false;

  struct eth_addr* ethResult = nullptr;
  const ip4_addr_t* ipResult = nullptr;

#if LWIP_TCPIP_CORE_LOCKING
  LOCK_TCPIP_CORE();
#endif
  int index = etharp_find_addr(netif_default, &target, &ethResult, &ipResult);
  if (index >= 0 && ethResult) memcpy(mac, ethResult->addr, 6);
#if LWIP_TCPIP_CORE_LOCKING
  UNLOCK_TCPIP_CORE();
#endif
  return index >= 0 && ethResult;
}

String macToString(uint8_t* m) {
  char buf[18];
  sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(buf);
}

// ============================================
// CHECK IF HOST IS ALIVE + FIND OPEN PORTS
// Alive = it answered ARP (has a MAC) or has an open port.
// This also finds devices that have every port closed.
// ============================================
bool scanHost(String ip, uint8_t* mac, int* openPorts, int& openCount) {
  WiFiClient client;
  openCount = 0;

  // First attempt also makes the ESP32 ask "who has this IP?" (ARP)
  if (client.connect(ip.c_str(), ports[0], 300)) {
    openPorts[openCount++] = ports[0];
    client.stop();
  }
  bool hasMac = getMacFromARP(ip, mac);
  if (!hasMac && openCount == 0) return false;   // nobody at this address

  // Device exists: check the remaining ports
  for (int i = 1; i < NUM_PORTS; i++) {
    if (client.connect(ip.c_str(), ports[i], 200)) {
      openPorts[openCount++] = ports[i];
      client.stop();
    }
    delay(5);
  }
  client.stop();
  if (!hasMac) hasMac = getMacFromARP(ip, mac);
  return hasMac;                                   // MAC is the device identity
}

// ============================================
// GET SUBNET BASE FROM ESP32 IP
// ============================================
String getSubnetBase(IPAddress ip) {
  return String(ip[0]) + "." + String(ip[1]) + "." + String(ip[2]) + ".";
}

// ============================================
// SEND DEVICE DATA TO FLASK
// rssi = 0 means "unknown" (the ESP32 cannot measure other devices' signal
// with this method), so it is sent as null and not penalised.
// ============================================
void sendDeviceData(String ip, String mac, int rssi, int* openPorts, int openCount) {
  if (WiFi.status() != WL_CONNECTED) return;

  StaticJsonDocument<512> doc;
  doc["ip"] = ip;
  doc["mac"] = mac;
  doc["ssid"] = ssid;
  if (rssi != 0) doc["rssi"] = rssi;
  else doc["rssi"] = nullptr;
  JsonArray portList = doc.createNestedArray("open_ports");
  for (int i = 0; i < openCount; i++) portList.add(openPorts[i]);

  String body;
  serializeJson(doc, body);

  // Retry up to 3 times if the server does not answer
  for (int attempt = 1; attempt <= 3; attempt++) {
    HTTPClient http;
    http.begin(serverURL);
    http.addHeader("Content-Type", "application/json");
    http.setTimeout(3000);
    int code = http.POST(body);
    http.end();
    if (code == 200) {
      Serial.printf("  ✓ Reported: %s (%s)\n", ip.c_str(), mac.c_str());
      return;
    }
    Serial.printf("  ✗ Failed: %s (HTTP %d) attempt %d/3\n", ip.c_str(), code, attempt);
    delay(500 * attempt);
  }
}

void sendScanDone() {
  HTTPClient http;
  http.begin(scanDoneURL);
  http.addHeader("Content-Type", "application/json");
  http.POST("{}");
  http.end();
}

// ============================================
// SCAN ENTIRE NETWORK FOR DEVICES
// ============================================
void scanNetwork() {
  Serial.println("\n==========================================");
  Serial.println("SCANNING NETWORK FOR DEVICES");
  Serial.println("==========================================");

  int found = 0;
  uint8_t mac[6];
  int openPorts[NUM_PORTS];
  int openCount;

  for (int i = 1; i <= 254; i++) {
    String targetIP = subnetBase + String(i);

    // Skip ESP32's own IP
    if (targetIP == WiFi.localIP().toString()) {
      continue;
    }

    // Show progress every 20 IPs
    if (i % 20 == 0) {
      Serial.printf("  Scanning... %d/254 (Found: %d)\n", i, found);
    }

    if (scanHost(targetIP, mac, openPorts, openCount)) {
      found++;
      Serial.printf("\n   Device %d: %s  MAC %s  open ports:", found, targetIP.c_str(), macToString(mac).c_str());
      for (int p = 0; p < openCount; p++) Serial.printf(" %d", openPorts[p]);
      Serial.println();

      sendDeviceData(targetIP, macToString(mac), 0, openPorts, openCount);
    }

    delay(10);  // Prevent watchdog timeout
  }

  sendScanDone();
  Serial.println("\n==========================================");
  Serial.printf(" SCAN COMPLETE - Found %d devices\n", found);
  Serial.println("==========================================\n");
}

// ============================================
// SETUP
// ============================================
void setup() {
  Serial.begin(115200);
  delay(1000);

  Serial.println("\n\n=== IoT NETWORK SCANNER ===");

  // Connect to WiFi
  WiFi.begin(ssid, password);
  Serial.print("Connecting to WiFi");

  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 30) {
    delay(500);
    Serial.print(".");
    attempts++;
  }

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("\n WiFi connection failed!");
    return;
  }

  Serial.println("\n WiFi Connected!");
  Serial.print("   ESP32 IP: ");
  Serial.println(WiFi.localIP());
  Serial.print("   ESP32 MAC: ");
  Serial.println(WiFi.macAddress());

  subnetBase = getSubnetBase(WiFi.localIP());
  Serial.print("   Scanning subnet: ");
  Serial.println(subnetBase + "1-254");

  // Send ESP32 own data first (its own signal strength is known)
  Serial.println("\n Registering ESP32...");
  int none[1];
  sendDeviceData(WiFi.localIP().toString(), WiFi.macAddress(), WiFi.RSSI(), none, 0);

  delay(2000);

  // Scan the network
  scanNetwork();
}

// ============================================
// LOOP - Scan every 60 seconds (NIST CA-7 Continuous Monitoring)
// ============================================
void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("WiFi lost, reconnecting...");
    WiFi.reconnect();
    delay(5000);
    return;
  }
  // Re-register the ESP32 each round so its signal strength stays current
  int none[1];
  sendDeviceData(WiFi.localIP().toString(), WiFi.macAddress(), WiFi.RSSI(), none, 0);

  Serial.println("\n Waiting 60 seconds before next scan...");
  delay(60000);
  scanNetwork();
}
