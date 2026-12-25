// Client WebSocket minimal sur TLS (wolfSSL, car le certificat de Signal est en Ed25519)
#pragma once
#include <WiFi.h>
#include <esp_random.h>
#include <wolfssl.h>
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>
#include "mbedtls/base64.h"

class TlsClient {
  WiFiClient sock;
  WOLFSSL_CTX* ctx = nullptr;
  WOLFSSL* ssl = nullptr;
  bool alive = false;

  static int ioRecv(WOLFSSL*, char* buf, int sz, void* c) {
    WiFiClient* s = (WiFiClient*)c;
    int a = s->available();
    if (a <= 0) return s->connected() ? WOLFSSL_CBIO_ERR_WANT_READ : WOLFSSL_CBIO_ERR_CONN_CLOSE;
    int r = s->read((uint8_t*)buf, a < sz ? a : sz);
    return r > 0 ? r : WOLFSSL_CBIO_ERR_WANT_READ;
  }
  static int ioSend(WOLFSSL*, char* buf, int sz, void* c) {
    int w = ((WiFiClient*)c)->write((const uint8_t*)buf, sz);
    return w > 0 ? w : WOLFSSL_CBIO_ERR_GENERAL;
  }
  static void fail(const char* step, int code) {
    char txt[WOLFSSL_MAX_ERROR_SZ];
    Serial.printf("[!] TLS, %s : %d %s\n", step, code, wolfSSL_ERR_error_string(code, txt));
  }

public:
  bool connect(const char* host, uint16_t port, const char* ca) {
    stop();
    if (!ctx) {
      wolfSSL_Init();
      ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());  // TLS 1.2 ou 1.3
      if (!ctx) { Serial.println("[!] wolfSSL_CTX_new"); return false; }
      int r = wolfSSL_CTX_load_verify_buffer(ctx, (const unsigned char*)ca, strlen(ca), WOLFSSL_FILETYPE_PEM);
      if (r != WOLFSSL_SUCCESS) {
        fail("chargement de la racine", r);
        wolfSSL_CTX_free(ctx);
        ctx = nullptr;
        return false;
      }
      wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, nullptr);
      wolfSSL_CTX_SetIORecv(ctx, ioRecv);
      wolfSSL_CTX_SetIOSend(ctx, ioSend);
    }
    if (!sock.connect(host, port)) { Serial.println("[!] Connexion TCP impossible"); return false; }
    ssl = wolfSSL_new(ctx);
    if (!ssl) { Serial.println("[!] wolfSSL_new : mémoire"); stop(); return false; }
    wolfSSL_SetIOReadCtx(ssl, &sock);
    wolfSSL_SetIOWriteCtx(ssl, &sock);
    if (wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, host, strlen(host)) != WOLFSSL_SUCCESS ||
        wolfSSL_check_domain_name(ssl, host) != WOLFSSL_SUCCESS) { stop(); return false; }
    uint32_t t = millis();
    int r;
    while ((r = wolfSSL_connect(ssl)) != WOLFSSL_SUCCESS) {
      int e = wolfSSL_get_error(ssl, r);
      if ((e != WOLFSSL_ERROR_WANT_READ && e != WOLFSSL_ERROR_WANT_WRITE) || millis() - t > 20000) {
        fail("poignée de main", e);
        stop();
        return false;
      }
      delay(5);
    }
    Serial.printf("[tls] %s, %s\n", wolfSSL_get_version(ssl), wolfSSL_get_cipher(ssl));
    alive = true;
    return true;
  }
  int available() {
    if (!alive) return 0;
    int p = wolfSSL_pending(ssl);
    return p > 0 ? p : sock.available();
  }
  int read(uint8_t* p, size_t n) {
    if (!alive) return -1;
    int r = wolfSSL_read(ssl, p, n);
    if (r <= 0 && wolfSSL_get_error(ssl, r) != WOLFSSL_ERROR_WANT_READ) alive = false;
    return r;
  }
  void write(const uint8_t* p, size_t n) {
    if (alive && wolfSSL_write(ssl, p, n) != (int)n) alive = false;
  }
  bool connected() {
    return alive && (sock.connected() || sock.available() > 0 || wolfSSL_pending(ssl) > 0);
  }
  void stop() {
    if (ssl) { wolfSSL_free(ssl); ssl = nullptr; }
    sock.stop();
    alive = false;
  }
};

static TlsClient tls;
// Tampons de réception, en PSRAM quand elle est activée
static uint8_t* wsBuf = nullptr;
static size_t wsCap = 0;
static size_t wsLen = 0;
static uint32_t wsLastRx = 0;  // dernière trame reçue

static bool readExact(uint8_t* p, size_t n, uint32_t timeout = 10000) {
  uint32_t t = millis();
  while (n) {
    int r = tls.available() ? tls.read(p, n) : 0;
    if (r > 0) { p += r; n -= r; t = millis(); continue; }
    if (!tls.connected() || millis() - t > timeout) return false;
    delay(2);
  }
  return true;
}

static String readLine() {
  String s;
  uint8_t c;
  while (readExact(&c, 1) && c != '\n') if (c != '\r' && s.length() < 300) s += (char)c;
  return s;
}

static bool wsAlloc() {
  if (wsBuf) return true;
  wsCap = ESP.getPsramSize() ? 256 * 1024 : 32 * 1024;
  wsBuf = (uint8_t*)(ESP.getPsramSize() ? ps_malloc(wsCap) : malloc(wsCap));
  return wsBuf != nullptr;
}

static bool wsConnect(const char* host, const char* path, const char* ca, const char* extra = "") {
  if (!wsAlloc()) return false;
  Serial.printf("[tls] connexion à %s (RAM libre : %u)\n", host, (unsigned)ESP.getFreeHeap());
  if (!tls.connect(host, 443, ca)) return false;
  uint8_t nonce[16];
  unsigned char key[32];
  size_t len = 0;
  esp_fill_random(nonce, sizeof nonce);
  mbedtls_base64_encode(key, sizeof key, &len, nonce, sizeof nonce);
  char req[640];
  int rn = snprintf(req, sizeof req,
      "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nUser-Agent: signal-esp32\r\n%s\r\n",
      path, host, (const char*)key, extra);
  if (rn <= 0 || rn >= (int)sizeof req) return false;
  tls.write((const uint8_t*)req, rn);

  String status = readLine();
  bool ok = status.startsWith("HTTP/1.1 101");
  if (!ok) Serial.printf("[!] Refus du serveur : %s\n", status.c_str());
  for (String h = readLine(); h.length(); h = readLine())
    if (!ok) Serial.println("    " + h);
  if (!ok) tls.stop();
  return ok;
}

// Trame client : toujours masquée (moins de 64 Ko)
static void wsSend(uint8_t opcode, const uint8_t* data, size_t n) {
  if (n > 65535) return;
  uint8_t* f = (uint8_t*)malloc(n + 8);
  if (!f) return;
  size_t h = 2;
  f[0] = 0x80 | opcode;
  if (n < 126) f[1] = 0x80 | n;
  else { f[1] = 0x80 | 126; f[2] = n >> 8; f[3] = n; h = 4; }
  esp_fill_random(f + h, 4);
  for (size_t i = 0; i < n; i++) f[h + 4 + i] = data[i] ^ f[h + (i & 3)];
  tls.write(f, h + 4 + n);
  free(f);
}

// Lit une trame ; appelle onMessage quand un message binaire est complet
static void wsPoll(void (*onMessage)(const uint8_t*, size_t)) {
  if (!tls.available()) return;
  uint8_t h[2], ext[8];
  if (!readExact(h, 2)) { tls.stop(); return; }
  wsLastRx = millis();
  uint8_t op = h[0] & 0x0F;
  uint64_t n = h[1] & 0x7F;
  if (n >= 126) {
    int bytes = n == 126 ? 2 : 8;
    if (!readExact(ext, bytes)) { tls.stop(); return; }
    n = 0;
    for (int i = 0; i < bytes; i++) n = (n << 8) | ext[i];
  }
  bool control = op >= 8;
  uint8_t small[125];
  if (control ? n > sizeof small : n > wsCap - wsLen) {
    Serial.println("[!] Trame trop grande"); tls.stop(); return;
  }
  uint8_t* dst = control ? small : wsBuf + wsLen;
  if (!readExact(dst, n)) { tls.stop(); return; }

  if (op == 8) {
    unsigned code = n >= 2 ? (small[0] << 8 | small[1]) : 0;
    Serial.printf("[ws] fermé par le serveur : %u %.*s\n", code,
                  n > 2 ? (int)n - 2 : 0, (const char*)small + 2);
    tls.stop();
  } else if (op == 9) {
    wsSend(10, small, n);
  } else if (!control) {
    wsLen += n;
    if (h[0] & 0x80) { onMessage(wsBuf, wsLen); wsLen = 0; }
  }
}
