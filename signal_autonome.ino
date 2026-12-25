/*
 * Client Signal autonome pour ESP32-S3 : ÉTAPES 1, 2 et 3a.
 *
 * Liaison de l'appareil, clés chiffrées par phrase secrète, réception des enveloppes
 * et déchiffrement du Sealed Sender (qui écrit). Rien n'est acquitté.
 * Commandes : /sync, /contacts, /find <texte>, /to <nom|numéro|uuid|moi>, puis le message.
 * Bibliothèque : ArduinoJson 7.
 *
 * Bibliothèque : "wolfssl" (wolfSSL Inc.), avec le user_settings.h fourni. Core esp32 3.x.
 * ESP32-S3 N16R8 : Flash Size 16MB, PSRAM "OPI PSRAM",
 * Partition Scheme "Custom" (utilise partitions.csv du dossier).
 */
#include <WiFi.h>
#include <esp_random.h>
#include <time.h>
#include "qrcode.h"       // fourni avec le core ESP32 (n'installe pas de lib "QRCode")
#include "mbedtls/base64.h"
#include "signal_ca.h"
#include "signal_prov.h"
#include "signal_ws.h"
#include "signal_link.h"
#include "signal_recv.h"
#include "signal_send.h"

const char* WIFI_SSID = "MySSID";
const char* WIFI_PASS = "";

SET_LOOP_TASK_STACK_SIZE(32 * 1024);  // TLS demande une grosse pile

static uint8_t privKey[32], pubKey[33];
static bool done = false;
static bool receiving = false;
static uint8_t provision[2048];
static int provisionLen = 0;

static String urlEncode(const uint8_t* s, size_t n) {
  String o;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if (isalnum((unsigned char)c) || c == '-' || c == '_' || c == '.') o += c;
    else { char h[4]; snprintf(h, sizeof h, "%%%02X", (uint8_t)c); o += h; }
  }
  return o;
}

// Modules clairs en blocs pleins : lisible sur un terminal à fond sombre
static void printQr(esp_qrcode_handle_t qr) {
  int n = esp_qrcode_get_size(qr);
  for (int y = -2; y < n + 2; y++) {
    for (int x = -2; x < n + 2; x++) {
      bool dark = x >= 0 && y >= 0 && x < n && y < n && esp_qrcode_get_module(qr, x, y);
      Serial.print(dark ? "  " : "██");
    }
    Serial.println();
  }
}

static void showLinkQr(const uint8_t* address, size_t n) {
  unsigned char b64[64];
  size_t len = 0;
  if (mbedtls_base64_encode(b64, sizeof b64, &len, pubKey, sizeof pubKey)) return;
  while (len && b64[len - 1] == '=') len--;

  String url = "sgnl://linkdevice?uuid=" + urlEncode(address, n) +
               "&pub_key=" + urlEncode(b64, len);

  esp_qrcode_config_t cfg = ESP_QRCODE_CONFIG_DEFAULT();
  cfg.display_func = printQr;
  cfg.max_qrcode_version = 10;
  cfg.qrcode_ecc_level = ESP_QRCODE_ECC_LOW;
  esp_qrcode_generate(&cfg, url.c_str());
  Serial.println("Signal > Réglages > Appareils liés > Lier un appareil");
  Serial.println(url);  // secret temporaire : ne pas le coller dans un site web
}

// WebSocketMessage { 1: type=RESPONSE, 3: { 1: id, 2: status, 3: "OK" } }
static void reply200(uint64_t id) {
  uint8_t r[32], m[40];
  size_t n = 0, k = 0;
  r[n++] = 0x08;
  do { r[n++] = (id & 0x7F) | (id > 0x7F ? 0x80 : 0); id >>= 7; } while (id);
  const uint8_t tail[] = {0x10, 0xC8, 0x01, 0x1A, 0x02, 'O', 'K'};
  memcpy(r + n, tail, sizeof tail); n += sizeof tail;
  m[k++] = 0x08; m[k++] = 2;
  m[k++] = 0x1A; m[k++] = n;
  memcpy(m + k, r, n); k += n;
  wsSend(2, m, k);
}

static void onEnvelope(const uint8_t* env, size_t n) {
  provisionLen = decryptEnvelope(privKey, env, n, provision, sizeof provision, sigRng);
  if (provisionLen < 0) Serial.println("[!] Enveloppe invalide ou MAC incorrect");
  else Serial.println("\n[OK] ProvisionMessage authentifié et déchiffré");
  mbedtls_platform_zeroize(privKey, sizeof privKey);
}

static String readSecret(const char* prompt) {
  Serial.println(prompt);
  String s;
  while (true) {
    while (!Serial.available()) delay(10);
    char c = Serial.read();
    if (c == '\n') { s.trim(); if (s.length()) return s; }
    else if (s.length() < 100) s += c;
  }
}

// Déverrouille le compte enregistré, ou choisit la phrase secrète d'un nouveau
static void unlock() {
  while (hasState()) {
    String p = readSecret("\nPhrase secrète (ou EFFACER pour supprimer les clés) :");
    if (p == "EFFACER") { eraseState(); Serial.println("Clés effacées."); break; }
    Serial.println("Déchiffrement...");
    if (loadState(p.c_str())) {
      if (state.deviceId > 1)
        Serial.printf("[OK] Compte lié, appareil n°%u. \n", (unsigned)state.deviceId);
      else {
        Serial.println("[!] Liaison non confirmée : vérifie le téléphone, puis tape EFFACER après un reset.");
        done = true;
      }
      receiving = state.deviceId > 1;
      return;
    }
    Serial.println("[!] Phrase incorrecte");
  }
  while (true) {
    String a = readSecret("\nChoisis une phrase secrète (12 caractères minimum) :");
    if (a.length() < 12) { Serial.println("Trop courte"); continue; }
    if (a != readSecret("Répète-la :")) { Serial.println("Différentes"); continue; }
    esp_fill_random(storeSalt, sizeof storeSalt);
    Serial.println("Dérivation de la clé...");
    if (deriveStoreKey(a.c_str())) return;
  }
}

static void onFrame(const uint8_t* data, size_t n) {
  PbField type, req, verb, path, body, id;
  if (!pbFind(data, n, 1, type) || type.val != 1) return;  // requêtes seulement
  if (!pbFind(data, n, 2, req) || req.wire != 2) return;
  if (!pbFind(req.data, req.len, 1, verb) || !pbFind(req.data, req.len, 2, path)) return;
  if (!pbFind(req.data, req.len, 3, body) || !pbFind(req.data, req.len, 4, id)) return;
  if (verb.len != 3 || memcmp(verb.data, "PUT", 3)) return;

  if (path.len == 11 && !memcmp(path.data, "/v1/address", 11)) {
    PbField addr;
    reply200(id.val);
    if (pbFind(body.data, body.len, 1, addr) && addr.wire == 2) showLinkQr(addr.data, addr.len);
  } else if (path.len == 11 && !memcmp(path.data, "/v1/message", 11)) {
    reply200(id.val);
    onEnvelope(body.data, body.len);
  }
}

static void connectWifi() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.printf("Connexion au Wi-Fi \"%s\"", WIFI_SSID);
  uint32_t start = millis();
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print('.');
    if (millis() - start < 15000) continue;

    Serial.printf("\n[!] Échec Wi-Fi, statut %d. Réseaux 2,4 GHz visibles :\n", (int)WiFi.status());
    WiFi.disconnect(true);
    delay(200);
    WiFi.mode(WIFI_STA);
    int n = WiFi.scanNetworks();
    if (n <= 0) Serial.println("    aucun");
    for (int i = 0; i < n; i++)
      Serial.printf("    \"%s\"  %d dBm\n", WiFi.SSID(i).c_str(), (int)WiFi.RSSI(i));
    WiFi.scanDelete();
    WiFi.begin(WIFI_SSID, WIFI_PASS);
    start = millis();
  }
  Serial.printf("\nWi-Fi OK, IP %s\n", WiFi.localIP().toString().c_str());
}

void setup() {
  Serial.begin(115200);
  delay(2500);  // laisse le temps au port série de s'ouvrir
  Serial.println("\n=== Signal ESP32-S3, étapes 1-4 ===");
  Serial.printf("Flash %u Mo, PSRAM %u Ko\n",
                (unsigned)(ESP.getFlashChipSize() >> 20), (unsigned)(ESP.getPsramSize() >> 10));
  connectWifi();

  configTime(0, 0, "ch.pool.ntp.org", "pool.ntp.org");  // requis pour valider le certificat
  Serial.print("Heure NTP");
  while (time(nullptr) < 1700000000) {
    delay(500);
    Serial.print('.');
  }
  Serial.println();
  Serial.println("Heure NTP OK");
  unlock();

}

// Requête envoyée par le serveur sur le WebSocket authentifié
static void onChatFrame(const uint8_t* data, size_t n) {
  static uint8_t* work = nullptr;
  if (!work) work = (uint8_t*)(ESP.getPsramSize() ? ps_malloc(wsCap) : malloc(wsCap));
  PbField type, req, path, body;
  if (!work || !pbFind(data, n, 1, type)) return;
  if (type.val != 1) return;
  if (!pbFind(data, n, 2, req) || !pbFind(req.data, req.len, 2, path)) return;
  if (path.len == 19 && !memcmp(path.data, "/api/v1/queue/empty", 19))
    Serial.println("\n[ws] file d'attente vide, en écoute");
  else if (path.len == 15 && !memcmp(path.data, "/api/v1/message", 15) &&
           pbFind(req.data, req.len, 3, body))
    handleEnvelope(body.data, body.len, work);
}

static void receiveLoop() {
  static uint32_t lastTry = 0, lastPing = 0;
  if (!tls.connected()) {
    if (lastTry && millis() - lastTry < 15000) return;
    String cred = String(state.aci) + "." + String((unsigned)state.deviceId) + ":" + state.password;
    String extra = "Authorization: Basic " + b64((const uint8_t*)cred.c_str(), cred.length()) +
                   "\r\nX-Signal-Receive-Stories: false\r\n";
    wsLen = 0;
    if (wsConnect("chat.signal.org", "/v1/websocket/", SIGNAL_CA, extra.c_str()))
      Serial.println("[ws] connecté à ton compte");
    lastTry = lastPing = wsLastRx = millis();
    return;
  }
  wsPoll(onChatFrame);
  if (tls.connected() && millis() - wsLastRx > 70000) {  // plus de pong : connexion morte
    Serial.println("[ws] silencieux, reconnexion");
    tls.stop();
    return;
  }
  readCommands();
  if (tls.connected() && millis() - lastPing > 25000) {
    wsSend(9, nullptr, 0);
    lastPing = millis();
  }
  delay(2);
}

// Nouvelle paire de clés éphémère à chaque connexion
static void connectSignal() {
  uint8_t base[32] = {9};
  esp_fill_random(privKey, sizeof privKey);
  pubKey[0] = 0x05;
  if (x25519(privKey, base, pubKey + 1, sigRng)) {
    Serial.println("[!] X25519 indisponible");
    done = true;
    return;
  }
  wsLen = 0;
  if (wsConnect("chat.signal.org", "/v1/websocket/provisioning/", SIGNAL_CA))
    Serial.println("[ws] connecté à Signal");
}

void loop() {
  static uint32_t lastTry = 0, lastPing = 0;
  if (receiving) {
    receiveLoop();
    return;
  }
  if (done) {
    tls.stop();
    delay(1000);
    return;
  }
  if (!tls.connected()) {
    if (lastTry && millis() - lastTry < 10000) return;
    connectSignal();
    lastTry = lastPing = millis();
    return;
  }
  wsPoll(onFrame);
  if (provisionLen) {  // on ferme le WebSocket avant d'ouvrir la requête d'enregistrement
    tls.stop();
    if (provisionLen > 0) {
      if (linkDevice(provision, provisionLen, "ESP32-S3"))
        Serial.printf("[OK] ESP32-S3 lié (appareil n°%u). Clés chiffrées enregistrées.\n", (unsigned)state.deviceId);
      else
        Serial.println("Liaison non terminée. Appuie sur RESET pour réessayer.");
      mbedtls_platform_zeroize(provision, sizeof provision);
      receiving = state.deviceId > 1;
      done = !receiving;
    }
    provisionLen = 0;
    return;
  }
  if (tls.connected() && millis() - lastPing > 25000) {
    wsSend(9, nullptr, 0);
    lastPing = millis();
  }
  delay(2);
}
