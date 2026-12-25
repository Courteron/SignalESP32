// Envoi : clés du destinataire, PQXDH initiateur, PreKeySignalMessage, PUT /v1/messages
#pragma once
#include <ArduinoJson.h>
#include <sys/time.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include "mbedtls/bignum.h"

// ---------- Vérification XEdDSA ----------
static bool xeddsaVerify(const uint8_t pub[33], const uint8_t* msg, size_t n, const uint8_t sig[64]) {
  uint8_t u[32], ed[32], s[64], prime[32];
  memcpy(u, pub + 1, 32); u[31] &= 0x7F;
  memset(prime, 0xFF, 32); prime[0] = 0xED; prime[31] = 0x7F;
  mbedtls_mpi p, x, num, den, inv, y;
  mbedtls_mpi* all[] = {&p, &x, &num, &den, &inv, &y};
  for (auto m : all) mbedtls_mpi_init(m);
  // y = (u - 1) / (u + 1) mod p
  int rc = mbedtls_mpi_read_binary_le(&p, prime, 32);
  if (!rc) rc = mbedtls_mpi_read_binary_le(&x, u, 32);
  if (!rc) rc = mbedtls_mpi_sub_int(&num, &x, 1);
  if (!rc) rc = mbedtls_mpi_add_int(&den, &x, 1);
  if (!rc) rc = mbedtls_mpi_inv_mod(&inv, &den, &p);
  if (!rc) rc = mbedtls_mpi_mul_mpi(&y, &num, &inv);
  if (!rc) rc = mbedtls_mpi_mod_mpi(&y, &y, &p);
  if (!rc) rc = mbedtls_mpi_write_binary_le(&y, ed, 32);
  for (auto m : all) mbedtls_mpi_free(m);
  if (rc) return false;
  ed[31] |= sig[63] & 0x80;
  memcpy(s, sig, 64); s[63] &= 0x7F;
  ed25519_key key;
  int good = 0;
  if (wc_ed25519_init(&key)) return false;
  if (!wc_ed25519_import_public(ed, 32, &key))
    wc_ed25519_verify_msg(s, 64, msg, n, &good, &key);
  wc_ed25519_free(&key);
  return good == 1;
}

// ---------- Protobuf : écriture ----------
static void pbInt(std::string& o, uint64_t v) {
  while (v > 127) { o += (char)(v | 0x80); v >>= 7; }
  o += (char)v;
}
static void pbNum(std::string& o, int f, uint64_t v) { pbInt(o, f << 3); pbInt(o, v); }
static void pbBytes(std::string& o, int f, const void* d, size_t n) {
  pbInt(o, f << 3 | 2); pbInt(o, n); o.append((const char*)d, n);
}
static void pbStr(std::string& o, int f, const std::string& s) { pbBytes(o, f, s.data(), s.size()); }

static size_t unb64(const char* s, uint8_t* out, size_t cap) {
  size_t len = 0;
  if (!s) return 0;
  std::string t = s;  // le serveur peut omettre le bourrage "="
  while (t.size() % 4) t += '=';
  if (mbedtls_base64_decode(out, cap, &len, (const unsigned char*)t.data(), t.size())) return 0;
  return len;
}

// Chiffre "plain" (déjà bourré) pour un appareil ; dev = élément de "devices" du serveur
static bool encryptFor(const uint8_t theirId[33], JsonObjectConst dev, const std::string& plain,
                       std::string& out, Session& s) {
  uint8_t spk[33], spkSig[64], sig[64], opk[33];
  uint8_t* kpk = (uint8_t*)malloc(1569);
  uint8_t* kct = (uint8_t*)malloc(1569);
  MlKemKey* kem = (MlKemKey*)malloc(sizeof(MlKemKey));
  WC_RNG rng;
  bool ok = false;
  do {
    if (!kpk || !kct || !kem) break;
    JsonObjectConst sp = dev["signedPreKey"], pq = dev["pqPreKey"], ot = dev["preKey"];
    if (unb64(sp["publicKey"], spk, 33) != 33 || unb64(sp["signature"], spkSig, 64) != 64 ||
        unb64(pq["publicKey"], kpk, 1569) != 1569 || unb64(pq["signature"], sig, 64) != 64) {
      Serial.println("[!] Prékeys du destinataire illisibles");
      break;
    }
    if (!xeddsaVerify(theirId, spk, 33, spkSig) || !xeddsaVerify(theirId, kpk, 1569, sig)) {
      Serial.println("[!] Signature des prékeys invalide");
      break;
    }
    bool hasOt = !ot.isNull() && unb64(ot["publicKey"], opk, 33) == 33;

    uint8_t base[32], basePub[33], secret[192], keys[96];
    size_t sl = 128;
    esp_fill_random(base, 32);
    esp_fill_random(s.ratchetPriv, 32);
    memset(secret, 0xFF, 32);
    if (!x25519Public(base, basePub) || x25519(state.aciPriv, spk + 1, secret + 32, sigRng) ||
        x25519(base, theirId + 1, secret + 64, sigRng) || x25519(base, spk + 1, secret + 96, sigRng)) break;
    if (hasOt) {
      if (x25519(base, opk + 1, secret + sl, sigRng)) break;
      sl += 32;
    }
    if (wc_InitRng(&rng)) break;
    kct[0] = 0x08;
    int rc = wc_MlKemKey_Init(kem, KYBER1024, nullptr, INVALID_DEVID);
    if (!rc) {
      rc = wc_MlKemKey_DecodePublicKey(kem, kpk + 1, 1568);
      if (!rc) rc = wc_MlKemKey_Encapsulate(kem, kct + 1, secret + sl, &rng);
      wc_MlKemKey_Free(kem);
    }
    wc_FreeRng(&rng);
    sl += 32;
    if (rc || !hkdfN(nullptr, 0, secret, sl, "WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024", keys, 96)) break;

    uint8_t ratchetPub[33], dh[32], rk[64], pqKey[32], mk[80], mac[32], iv[16];
    if (!x25519Public(s.ratchetPriv, ratchetPub) || x25519(s.ratchetPriv, spk + 1, dh, sigRng) ||
        !hkdfN(keys, 32, dh, 32, "WhisperRatchet", rk, 64) || !spqrKey(keys + 64, 32, 1, pqKey) ||
        !messageKeys(rk + 32, 0, pqKey, mk)) break;

    std::string padded = plain, ct;
    uint8_t pad = 16 - padded.size() % 16;
    padded.append(pad, (char)pad);
    ct.resize(padded.size());
    memcpy(iv, mk + 64, 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    rc = mbedtls_aes_setkey_enc(&aes, mk, 256);
    if (!rc) rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, padded.size(), iv,
                                        (const uint8_t*)padded.data(), (uint8_t*)&ct[0]);
    mbedtls_aes_free(&aes);
    if (rc) break;

    const uint8_t spqrMsg[] = {1, 1, 1, 0};  // version, époque, index, aucun fragment
    std::string sm(1, 0x44);
    pbBytes(sm, 1, ratchetPub, 33);
    pbNum(sm, 2, 0);
    pbNum(sm, 3, 0);
    pbStr(sm, 4, ct);
    pbBytes(sm, 5, spqrMsg, sizeof spqrMsg);
    if (!messageMac(mk + 32, state.aciPub, theirId, (const uint8_t*)sm.data(), sm.size(), mac)) break;
    sm.append((char*)mac, 8);

    out.assign(1, 0x44);
    if (hasOt) pbNum(out, 1, ot["keyId"].as<uint32_t>());
    pbBytes(out, 2, basePub, 33);
    pbBytes(out, 3, state.aciPub, 33);
    pbStr(out, 4, sm);
    pbNum(out, 5, state.regId);
    pbNum(out, 6, sp["keyId"].as<uint32_t>());
    pbNum(out, 7, pq["keyId"].as<uint32_t>());
    pbBytes(out, 8, kct, 1569);

    memcpy(s.root, rk, 32);
    memcpy(s.pqr, keys + 64, 32);
    memcpy(s.peer, theirId, 33);
    ok = true;
  } while (false);
  free(kpk); free(kct); free(kem);
  if (!ok) Serial.println("[!] Chiffrement impossible");
  return ok;
}

// ---------- Requêtes HTTPS (connexion séparée du WebSocket de réception) ----------
static String gotBody;

static String dechunk(const String& in) {
  String out;
  int i = 0;
  while (i < (int)in.length()) {
    int eol = in.indexOf("\r\n", i);
    if (eol < 0) break;
    long n = strtol(in.c_str() + i, nullptr, 16);
    if (n <= 0) break;
    out += in.substring(eol + 2, eol + 2 + n);
    i = eol + 2 + n + 2;
  }
  return out;
}

// Retourne le code HTTP, ou 0 sans réponse
static int apiRequest(const char* verb, const String& path, const std::string& body) {
  static TlsClient api;
  gotBody = "";
  if (!api.connect("chat.signal.org", 443, SIGNAL_CA)) return 0;
  String cred = String(state.aci) + "." + String((unsigned)state.deviceId) + ":" + state.password;
  String head = String(verb) + " " + path + " HTTP/1.1\r\nHost: chat.signal.org\r\nAuthorization: Basic " +
                b64((const uint8_t*)cred.c_str(), cred.length()) +
                "\r\nX-Signal-Agent: signal-esp32\r\nUser-Agent: signal-esp32\r\nConnection: close\r\n";
  if (body.size())
    head += "Content-Type: application/json\r\nContent-Length: " + String((unsigned)body.size()) + "\r\n";
  head += "\r\n";
  api.write((const uint8_t*)head.c_str(), head.length());
  for (size_t off = 0; off < body.size(); off += 1024)
    api.write((const uint8_t*)body.data() + off, body.size() - off < 1024 ? body.size() - off : 1024);

  String raw;
  int headerEnd = -1;
  long length = -1;
  bool chunked = false;
  uint8_t buf[513];
  uint32_t t = millis();
  while (millis() - t < 20000 && raw.length() < 100000) {
    int r = api.read(buf, 512);
    if (r > 0) {
      raw.concat((const char*)buf, r);
      t = millis();
    } else if (!api.connected()) break;
    else delay(2);
    if (headerEnd < 0 && (headerEnd = raw.indexOf("\r\n\r\n")) >= 0) {
      String h = raw.substring(0, headerEnd);
      h.toLowerCase();
      int i = h.indexOf("content-length:");
      if (i >= 0) length = atol(h.c_str() + i + 15);
      chunked = h.indexOf("chunked") >= 0;
    }
    if (headerEnd >= 0 && length >= 0 && (long)raw.length() >= headerEnd + 4 + length) break;
    if (headerEnd >= 0 && chunked && raw.endsWith("0\r\n\r\n")) break;
  }
  api.stop();
  if (headerEnd < 0 || !raw.startsWith("HTTP/1.1 ")) return 0;
  gotBody = raw.substring(headerEnd + 4);
  if (chunked) gotBody = dechunk(gotBody);
  return atoi(raw.c_str() + 9);
}

// ---------- Envoi ----------
// Chiffre "content" pour tous les appareils d'un compte et le poste
static bool sendContent(const char* uuid, const std::string& content, unsigned long long ts) {
  int status = apiRequest("GET", String("/v2/keys/") + uuid + "/*", "");
  if (status != 200) {
    Serial.printf("[!] Clés introuvables (%d)\n", status);
    return false;
  }
  JsonDocument doc;
  auto err = deserializeJson(doc, gotBody.c_str());
  if (err) { Serial.printf("[!] Réponse illisible : %s\n", err.c_str()); return false; }
  uint8_t theirId[33];
  if (unb64(doc["identityKey"], theirId, 33) != 33) {
    Serial.println("[!] Clé d'identité illisible");
    return false;
  }

  std::string padded = content;  // bourrage Signal : 0x80 puis zéros
  padded += (char)0x80;
  while (padded.size() % 160) padded += (char)0;

  std::string json = "{\"messages\":[";
  int count = 0;
  bool self = !strcmp(uuid, state.aci);
  for (JsonObjectConst dev : doc["devices"].as<JsonArrayConst>()) {
    uint32_t id = dev["deviceId"].as<uint32_t>();
    if (self && id == state.deviceId) continue;
    Session* s = nullptr;
    for (Session& e : sessions)
      if (e.used && e.device == id && !strcmp(e.uuid, uuid)) s = &e;
    static int next = 0;
    if (!s) for (Session& e : sessions) if (!e.used) { s = &e; break; }
    if (!s) s = &sessions[next++ % 12];
    std::string cipher;
    s->used = false;
    if (!encryptFor(theirId, dev, padded, cipher, *s)) return false;
    strlcpy(s->uuid, uuid, sizeof s->uuid);
    s->device = id;
    s->used = true;
    char head[120];
    snprintf(head, sizeof head, "%s{\"type\":3,\"destinationDeviceId\":%u,\"destinationRegistrationId\":%u,\"content\":\"",
             count++ ? "," : "", (unsigned)id, (unsigned)dev["registrationId"].as<uint32_t>());
    json += head;
    json += b64((const uint8_t*)cipher.data(), cipher.size()).c_str();
    json += "\"}";
  }
  if (!count) { Serial.println("[!] Aucun appareil destinataire"); return false; }
  char tail[80];
  snprintf(tail, sizeof tail, "],\"online\":false,\"urgent\":true,\"timestamp\":%llu}", ts);
  json += tail;
  status = apiRequest("PUT", String("/v1/messages/") + uuid, json);
  if (status != 200) Serial.printf("[!] Envoi refusé (%d) %s\n", status, gotBody.c_str());
  return status == 200;
}

// Envoie un texte à uuid, avec copie pour tes autres appareils
static void sendText(const char* uuid, const String& text) {
  struct timeval tv;
  gettimeofday(&tv, nullptr);
  unsigned long long ts = (unsigned long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;

  std::string data, content, sent, sync, syncContent;
  pbBytes(data, 1, text.c_str(), text.length());
  pbBytes(data, 6, state.profileKey, 32);
  pbNum(data, 7, ts);

  bool self = !strcmp(uuid, state.aci);
  if (!self) {
    pbStr(content, 1, data);
    if (!sendContent(uuid, content, ts)) return;
  }
  pbNum(sent, 2, ts);
  pbStr(sent, 3, data);
  pbBytes(sent, 7, uuid, strlen(uuid));
  pbStr(sync, 1, sent);
  pbStr(syncContent, 2, sync);
  bool ok = sendContent(state.aci, syncContent, ts);
  if (self && !ok) return;
  Serial.printf("[envoyé] %s\n", text.c_str());
}

#include "signal_contacts.h"
