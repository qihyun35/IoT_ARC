#include <WiFi.h>                  // connect the ESP32 to Wi-Fi
#include <HTTPClient.h>            // send HTTP requests (to backend)
#include <ArduinoJson.h>           // build JSON messages (to the backend)
#include "lwip/etharp.h"           // access the ARP table (to get real MAC addresses)
#include "lwip/netif.h"            // gives the ESP32's Wi-Fi connection (to read ARP table)
#include "lwip/tcpip.h"            // TCP/IP locking (safe access to shared network data)

const char* ssid = "YOUR_WIFI_SSID";
const char* password = "YOUR_WIFI_PASSWORD";
const char* serverURL = "http://172.20.10.2:5000/report";     // update ip when laptop's ip change
const char* scanDoneURL = "http://172.20.10.2:5000/scan_done";

String subnetBase = "";

// ports to check
int ports[] = {21, 22, 23, 53, 80, 443, 445, 554, 1883, 8080, 8443};
const int NUM_PORTS = sizeof(ports) / sizeof(ports[0]);

// this function uses an IP address to find the device's MAC address in the ARP table

bool getMacFromARP(String ip, uint8_t* mac) {               //get ip and mac from ARP
  ip4_addr_t target;
  if (!ip4addr_aton(ip.c_str(), &target)) return false;     // convert the text IP to number

  struct eth_addr* ethResult = nullptr;                     // empty holder for the MAC result
  const ip4_addr_t* ipResult = nullptr;             

#if LWIP_TCPIP_CORE_LOCKING
  LOCK_TCPIP_CORE();                                         // lock so the wifi system can't change the table while esp read
#endif
  int index = etharp_find_addr(netif_default, &target, &ethResult, &ipResult);        // search the ARP table for this IP
  if (index >= 0 && ethResult) memcpy(mac, ethResult->addr, 6);                       // if found, copy the 6-byte MAC into mac
#if LWIP_TCPIP_CORE_LOCKING
  UNLOCK_TCPIP_CORE();                                      // unlock so the wifi system can use the table again

#endif
  return index >= 0 && ethResult;                           // true if a MAC was found, false if not
}

String macToString(uint8_t* m) {
  char buf[18];
  sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",             // format each byte as 2 uppercase hex digits
            m[0], m[1], m[2], m[3], m[4], m[5]);            // the 6 bytes of the MAC
  return String(buf);
}

// check if host alive, find open ports
// alive = it answered ARP = has a MAC or has an open port
// also finds devices that have no open ports

bool scanHost(String ip, uint8_t* mac, int* openPorts, int& openCount) {
  WiFiClient client;                                                         // the tool used to try TCP connections 
  openCount = 0;                                                             // reset the open-port counter

  // try first port, also triggers ARP, can now the device's MAC
  if (client.connect(ip.c_str(), ports[0], 300)) {           // connect to port 21, 300ms timeout
    openPorts[openCount++] = ports[0];                       // record open ports
    client.stop();
  }
  bool hasMac = getMacFromARP(ip, mac);                       // read the MAC from the ARP
  if (!hasMac && openCount == 0) return false;                // nobody at this address (no MAC)

  // if a device exists, check all remaining ports
  for (int i = 1; i < NUM_PORTS; i++) {
    if (client.connect(ip.c_str(), ports[i], 200)) {           // try each ports
      openPorts[openCount++] = ports[i];                       
      client.stop();
    }
    delay(5);
  }
  client.stop();
  if (!hasMac) hasMac = getMacFromARP(ip, mac);                 // try once more to get the MAC
  return hasMac;                                                // MAC = device identity
}


// get the network prefix from ESP32 IP

String getSubnetBase(IPAddress ip) {                                           // take the ESP32's IP
  return String(ip[0]) + "." + String(ip[1]) + "." + String(ip[2]) + ".";      // keep the first 3 parts (j change the last number)
                                                                              // scan every IP to find devices - if it responds, there's a device
}


// send the device data to backend
// rssi = 0 = unknown (the ESP32 cannot measure other devices' signal = null, not penalised

void sendDeviceData(String ip, String mac, int rssi, int* openPorts, int openCount) {
  if (WiFi.status() != WL_CONNECTED) return;        //stops if wifi is not disconnected

  StaticJsonDocument<512> doc;                                              // create a JSON container (512 bytes)
  doc["ip"] = ip;
  doc["mac"] = mac;
  doc["ssid"] = ssid;
  if (rssi != 0) doc["rssi"] = rssi;
  else doc["rssi"] = nullptr;                                              // otherwise send null
  JsonArray portList = doc.createNestedArray("open_ports");
  for (int i = 0; i < openCount; i++) portList.add(openPorts[i]);         // add each open port in the open_ports list

  String body;
  serializeJson(doc, body);                                                // turn the JSON into text to send

  // retry up to 3 times if the server does not answer
  for (int attempt = 1; attempt <= 3; attempt++) {
    HTTPClient http;
    http.begin(serverURL);
    http.addHeader("Content-Type", "application/json");                   // tell the server, sending JSON
    http.setTimeout(3000);
    int code = http.POST(body);                                           // send the JSON, get reply code
    http.end();
    if (code == 200) {                                                    // 200 = success
      Serial.printf("  ✓ Reported: %s (%s)\n", ip.c_str(), mac.c_str());
      return;
    }
    Serial.printf("  ✗ Failed: %s (HTTP %d) attempt %d/3\n", ip.c_str(), code, attempt);
    delay(500 * attempt);                                                     // wait longer before each retry
  }
}

void sendScanDone() {
  HTTPClient http;
  http.begin(scanDoneURL);                                        // point at the /scan_done URL
  http.addHeader("Content-Type", "application/json");
  http.POST("{}");
  http.end();
}

// SCAN ENTIRE NETWORK FOR DEVICES

void scanNetwork() {
  Serial.println("\n\n SCANNING NETWORK FOR DEVICES...");

  int found = 0;                      //devices found
  uint8_t mac[6];
  int openPorts[NUM_PORTS];           // hold current device's open ports
  int openCount;                      // total openports of current device

  for (int i = 1; i <= 254; i++) {                // loop through every address .1 to .254
    String targetIP = subnetBase + String(i);

    // skip ESP32's ip
    if (targetIP == WiFi.localIP().toString()) {
      continue;
    }

    // print progress every 20 IPs
    if (i % 20 == 0) {
      Serial.printf("  Scanning... %d/254 (Found: %d)\n", i, found);
    }

    if (scanHost(targetIP, mac, openPorts, openCount)) {                                                                // check the address
      found++;
      Serial.printf("\n   Device %d: %s  MAC %s  open ports:", found, targetIP.c_str(), macToString(mac).c_str());      
      for (int p = 0; p < openCount; p++) Serial.printf(" %d", openPorts[p]);                                             // print each open port
      Serial.println();

      sendDeviceData(targetIP, macToString(mac), 0, openPorts, openCount);                                              // send it to the backend 
    }

    delay(10);  // pause
  }

  sendScanDone();
  Serial.printf(" SCAN COMPLETE - Found %d devices\n", found);
}

// SETUP

void setup() {
  Serial.begin(115200);                                                     // Serial Monitor at 115200 speed
  delay(1000);

  Serial.println("\n\n IoT NETWORK SCANNER ");

  // connect to WiFi
  WiFi.begin(ssid, password);
  Serial.print("Connecting to WiFi...");

  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 30) {       // trying to connect up to 30 times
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
  Serial.print("  Scanning subnet: ");
  Serial.println(subnetBase + "1-254");

  // send ESP32 own data first
  Serial.println("\n Registering ESP32...");
  int none[1];
  sendDeviceData(WiFi.localIP().toString(), WiFi.macAddress(), WiFi.RSSI(), none, 0);           // mark esp32 with no open ports (esp32 never scans itself)

  delay(2000);

  // full scan the network
  scanNetwork();
}


// LOOP - Scan every 60 seconds (NIST SP 800-100 §11.6 Continuous Monitoring)

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("WiFi lost, reconnecting...");
    WiFi.reconnect();
    delay(5000);
    return;                                                  // skip to the next loop (re-checks Wi-Fi)
  }

  // re-register the ESP32 each round so its signal strength stays current
  int none[1];
  sendDeviceData(WiFi.localIP().toString(), WiFi.macAddress(), WiFi.RSSI(), none, 0);           
  
  Serial.println("\n Waiting 60 seconds before next scan...");
  delay(60000);
  scanNetwork();                                             // scan the whole network again
}
