// Étape 2 : enregistrement comme appareil lié (PUT /v1/devices/link) + stockage chiffré
#pragma once
#include <Preferences.h>
#include <wolfssl.h>
#include <wolfssl/wolfcrypt/ge_operations.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/pwdbased.h>
#include "mbedtls/gcm.h"
#include "signal_prov.h"
#include "signal_ws.h"

#define KYBER_PUB 1568
#define KYBER_PRIV 3168
#define SIG_MAGIC 0x31474953u  // "SIG1"
#define PBKDF2_ITER 100000

struct PreKeys {
  uint32_t ecId, kyberId;
  uint8_t ecPriv[32];
  uint8_t kyberPriv[KYBER_PRIV];
};

struct SignalState {
  uint32_t magic, deviceId, regId, pniRegId;  // deviceId 0 = liaison non confirmée
  char number[24], aci[40], pni[48], password[40];
  uint8_t aciPub[33], aciPriv[32], pniPub[33], pniPriv[32], profileKey[32];
  PreKeys aciKeys, pniKeys;
};

static SignalState state;

static int sigRng(void*, unsigned char* buf, size_t len) {
  esp_fill_random(buf, len);
  return 0;
}

static String b64(const uint8_t* d, size_t n, bool pad = true) {
  size_t cap = 4 * ((n + 2) / 3) + 1, len = 0;
  unsigned char* out = (unsigned char*)malloc(cap);
  String s;
  if (out && !mbedtls_base64_encode(out, cap, &len, d, n)) {
    out[len] = 0;
    while (!pad && len && out[len - 1] == '=') out[--len] = 0;
    s = (const char*)out;
  }
  free(out);
  return s;
}

// ---------- XEdDSA (signature avec une clé X25519), comme libsignal ----------
static bool sha512Parts(uint8_t out[64], const uint8_t* const* p, const size_t* n, int count) {
  wc_Sha512 h;
  if (wc_InitSha512(&h)) return false;
  bool ok = true;
  for (int i = 0; i < count; i++) ok = ok && !wc_Sha512Update(&h, p[i], n[i]);
  ok = ok && !wc_Sha512Final(&h, out);
  wc_Sha512Free(&h);
  return ok;
}

static bool xeddsaSign(const uint8_t priv[32], const uint8_t* msg, size_t len, uint8_t sig[64]) {
  uint8_t a[32], A[32], r[64], h[64], pre[32], Z[64];
  memcpy(a, priv, 32);
  a[0] &= 248; a[31] &= 127; a[31] |= 64;
  ge_p3 P;
  ge_scalarmult_base(&P, a);
  ge_p3_tobytes(A, &P);
  uint8_t signBit = A[31] & 0x80;
  memset(pre, 0xFF, 32); pre[0] = 0xFE;
  esp_fill_random(Z, sizeof Z);

  const uint8_t* p1[] = {pre, a, msg, Z};
  const size_t n1[] = {32, 32, len, 64};
  if (!sha512Parts(r, p1, n1, 4)) return false;
  sc_reduce(r);
  ge_scalarmult_base(&P, r);
  ge_p3_tobytes(sig, &P);

  const uint8_t* p2[] = {sig, A, msg};
  const size_t n2[] = {32, 32, len};
  if (!sha512Parts(h, p2, n2, 3)) return false;
  sc_reduce(h);
  sc_muladd(sig + 32, h, a, r);
  sig[63] &= 0x7F;
  sig[63] |= signBit;
  mbedtls_platform_zeroize(a, sizeof a);
  mbedtls_platform_zeroize(r, sizeof r);
  return true;
}

static bool x25519Public(const uint8_t priv[32], uint8_t pub33[33]) {
  uint8_t base[32] = {9};
  pub33[0] = 0x05;
  return x25519(priv, base, pub33 + 1, sigRng) == 0;
}

// ---------- Prékeys ----------
static String preKeyJson(uint32_t id, const uint8_t* pub, size_t pubLen, const uint8_t* idPriv) {
  uint8_t sig[64];
  if (!xeddsaSign(idPriv, pub, pubLen, sig)) return "";
  String j = "{\"keyId\":";
  j += String(id);
  j += ",\"publicKey\":\""; j += b64(pub, pubLen);
  j += "\",\"signature\":\""; j += b64(sig, 64);
  j += "\"}";
  return j;
}

// Génère la prékey signée (X25519) et la prékey Kyber-1024 de dernier recours
static bool makePreKeys(PreKeys& k, const uint8_t idPriv[32], String& ecJson, String& kyberJson) {
  uint8_t ecPub[33];
  k.ecId = 1 + (esp_random() & 0x7FFFFF);
  k.kyberId = 1 + (esp_random() & 0x7FFFFF);
  esp_fill_random(k.ecPriv, 32);
  if (!x25519Public(k.ecPriv, ecPub)) return false;
  ecJson = preKeyJson(k.ecId, ecPub, 33, idPriv);

  uint8_t* kpub = (uint8_t*)malloc(1 + KYBER_PUB);  // 0x08 = type Kyber-1024
  MlKemKey* key = (MlKemKey*)malloc(sizeof(MlKemKey));
  WC_RNG rng;
  bool ok = kpub && key && !wc_InitRng(&rng);
  if (ok) {
    ok = !wc_MlKemKey_Init(key, KYBER1024, nullptr, INVALID_DEVID);
    if (ok) {
      kpub[0] = 0x08;
      ok = !wc_MlKemKey_MakeKey(key, &rng) &&
           !wc_MlKemKey_EncodePublicKey(key, kpub + 1, KYBER_PUB) &&
           !wc_MlKemKey_EncodePrivateKey(key, k.kyberPriv, KYBER_PRIV);
      wc_MlKemKey_Free(key);
    }
    wc_FreeRng(&rng);
  }
  if (ok) kyberJson = preKeyJson(k.kyberId, kpub, 1 + KYBER_PUB, idPriv);
  free(kpub);
  free(key);
  return ok && ecJson.length() && kyberJson.length();
}

// ---------- Nom d'appareil chiffré (protobuf DeviceName) ----------
static String encryptDeviceName(const char* name, const uint8_t idPub[33]) {
  uint8_t eph[32], ephPub[33], master[32], k1[32], k2[32], cipherKey[32], siv[32];
  size_t n = strlen(name), off = 0;
  if (n > 40) return "";
  esp_fill_random(eph, 32);
  if (!x25519Public(eph, ephPub) || x25519(eph, idPub + 1, master, sigRng)) return "";
  hmac256(master, 32, (const uint8_t*)"auth", 4, k1);
  hmac256(k1, 32, (const uint8_t*)name, n, siv);
  hmac256(master, 32, (const uint8_t*)"cipher", 6, k2);
  hmac256(k2, 32, siv, 16, cipherKey);

  uint8_t m[128], ctr[16] = {0}, block[16];
  size_t k = 0;
  m[k++] = 0x0A; m[k++] = 33; memcpy(m + k, ephPub, 33); k += 33;
  m[k++] = 0x12; m[k++] = 16; memcpy(m + k, siv, 16); k += 16;
  m[k++] = 0x1A; m[k++] = n;
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  int rc = mbedtls_aes_setkey_enc(&aes, cipherKey, 256);
  if (!rc) rc = mbedtls_aes_crypt_ctr(&aes, n, &off, ctr, block, (const uint8_t*)name, m + k);
  mbedtls_aes_free(&aes);
  return rc ? String("") : b64(m, k + n);
}

// ---------- Stockage : PBKDF2 + AES-256-GCM, dans la partition "signal" ----------
// Format : sel(16) || nonce(12) || chiffré || tag(16)
#define BLOB_LEN (16 + 12 + sizeof(SignalState) + 16)
static uint8_t storeKey[32], storeSalt[16];

static bool deriveStoreKey(const char* pass) {
  return wc_PBKDF2(storeKey, (const byte*)pass, strlen(pass), storeSalt, sizeof storeSalt,
                   PBKDF2_ITER, 32, WC_SHA256) == 0;
}

static bool gcmRun(bool enc, uint8_t* nonce, const uint8_t* in, uint8_t* out, uint8_t* tag) {
  mbedtls_gcm_context g;
  mbedtls_gcm_init(&g);
  int rc = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, storeKey, 256);
  if (!rc && enc)
    rc = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, sizeof(SignalState), nonce, 12,
                                   nullptr, 0, in, out, 16, tag);
  else if (!rc)
    rc = mbedtls_gcm_auth_decrypt(&g, sizeof(SignalState), nonce, 12, nullptr, 0, tag, 16, in, out);
  mbedtls_gcm_free(&g);
  return rc == 0;
}

static bool saveState() {
  uint8_t* blob = (uint8_t*)malloc(BLOB_LEN);
  if (!blob) return false;
  memcpy(blob, storeSalt, 16);
  esp_fill_random(blob + 16, 12);
  bool ok = gcmRun(true, blob + 16, (const uint8_t*)&state, blob + 28, blob + 28 + sizeof(SignalState));
  Preferences p;
  if (ok && p.begin("sig", false, "signal")) {
    ok = p.putBytes("state", blob, BLOB_LEN) == BLOB_LEN;
    p.end();
  } else ok = false;
  free(blob);
  return ok;
}

static bool hasState() {
  Preferences p;
  if (!p.begin("sig", false, "signal")) return false;
  bool r = p.getBytesLength("state") == BLOB_LEN;
  p.end();
  return r;
}

static bool loadState(const char* pass) {
  uint8_t* blob = (uint8_t*)malloc(BLOB_LEN);
  Preferences p;
  bool ok = blob && p.begin("sig", true, "signal");
  if (ok) {
    ok = p.getBytes("state", blob, BLOB_LEN) == BLOB_LEN;
    p.end();
  }
  if (ok) {
    memcpy(storeSalt, blob, 16);
    ok = deriveStoreKey(pass) &&
         gcmRun(false, blob + 16, blob + 28, (uint8_t*)&state, blob + 28 + sizeof(SignalState)) &&
         state.magic == SIG_MAGIC;
  }
  free(blob);
  return ok;
}

static void eraseState() {
  Preferences p;
  if (p.begin("sig", false, "signal")) { p.clear(); p.end(); }
}

// ---------- ProvisionMessage -> state ----------
static bool copyText(const uint8_t* m, size_t n, uint32_t num, char* out, size_t cap) {
  PbField f;
  if (!pbFind(m, n, num, f) || f.wire != 2 || f.len >= cap) return false;
  memcpy(out, f.data, f.len);
  out[f.len] = 0;
  return true;
}

static bool copyBytes(const uint8_t* m, size_t n, uint32_t num, uint8_t* out, size_t len) {
  PbField f;
  if (!pbFind(m, n, num, f) || f.wire != 2 || f.len != len) return false;
  memcpy(out, f.data, len);
  return true;
}

// ---------- Liaison ----------
static bool linkDevice(const uint8_t* msg, size_t n, const char* deviceName) {
  char code[128];
  uint8_t check[33], pw[24];
  memset(&state, 0, sizeof state);
  state.magic = SIG_MAGIC;
  if (!copyText(msg, n, 3, state.number, sizeof state.number) ||
      !copyText(msg, n, 4, code, sizeof code) ||
      !copyText(msg, n, 8, state.aci, sizeof state.aci) ||
      !copyText(msg, n, 10, state.pni, sizeof state.pni) ||
      !copyBytes(msg, n, 1, state.aciPub, 33) || !copyBytes(msg, n, 2, state.aciPriv, 32) ||
      !copyBytes(msg, n, 11, state.pniPub, 33) || !copyBytes(msg, n, 12, state.pniPriv, 32)) {
    Serial.println("[!] ProvisionMessage incomplet (ACI/PNI au format texte attendus)");
    return false;
  }
  copyBytes(msg, n, 6, state.profileKey, 32);
  if (!x25519Public(state.aciPriv, check) || memcmp(check, state.aciPub, 33)) {
    Serial.println("[!] Paire de clés d'identité incohérente");
    return false;
  }
  state.regId = 1 + esp_random() % 16380;
  state.pniRegId = 1 + esp_random() % 16380;
  esp_fill_random(pw, sizeof pw);
  strlcpy(state.password, b64(pw, sizeof pw).c_str(), sizeof state.password);

  Serial.println("Génération des prékeys (X25519 + Kyber-1024)...");
  String aEc, aKy, pEc, pKy;
  if (!makePreKeys(state.aciKeys, state.aciPriv, aEc, aKy) ||
      !makePreKeys(state.pniKeys, state.pniPriv, pEc, pKy)) {
    Serial.println("[!] Génération des clés impossible (mémoire ?)");
    return false;
  }
  String name = encryptDeviceName(deviceName, state.aciPub);
  if (!name.length()) return false;

  String body;
  body.reserve(7000);
  body += "{\"verificationCode\":\""; body += code;
  body += "\",\"accountAttributes\":{\"fetchesMessages\":true,\"name\":\""; body += name;
  body += "\",\"registrationId\":"; body += String(state.regId);
  body += ",\"pniRegistrationId\":"; body += String(state.pniRegId);
  body += ",\"capabilities\":{\"attachmentBackfill\":true,\"replyPrivately\":true,"
          "\"usernameChangeSyncMessage\":true,\"adminRemoveAndDelete\":true,"
          "\"optionalPhoneNumber\":false,\"storage\":false}},";
  body += "\"aciSignedPreKey\":"; body += aEc;
  body += ",\"aciPqLastResortPreKey\":"; body += aKy;
  body += ",\"pniSignedPreKey\":"; body += pEc;
  body += ",\"pniPqLastResortPreKey\":"; body += pKy;
  body += "}";

  // Sauvegarde AVANT l'envoi : une coupure ne doit pas faire perdre les clés
  if (!saveState()) {
    Serial.println("[!] Écriture NVS impossible, liaison abandonnée");
    return false;
  }

  String cred = String(state.aci) + ":" + state.password;
  String head = "PUT /v1/devices/link HTTP/1.1\r\nHost: chat.signal.org\r\n"
                "Authorization: Basic " + b64((const uint8_t*)cred.c_str(), cred.length()) +
                "\r\nContent-Type: application/json\r\nX-Signal-Agent: signal-esp32\r\n"
                "User-Agent: signal-esp32\r\nConnection: close\r\nContent-Length: " +
                String((unsigned)body.length()) + "\r\n\r\n";
  if (!tls.connect("chat.signal.org", 443, SIGNAL_CA)) { eraseState(); return false; }
  tls.write((const uint8_t*)head.c_str(), head.length());
  for (size_t off = 0; off < body.length(); off += 1024) {
    size_t c = body.length() - off < 1024 ? body.length() - off : 1024;
    tls.write((const uint8_t*)body.c_str() + off, c);
  }

  String status = readLine();
  while (readLine().length()) {}
  String resp;
  uint8_t ch;
  while (resp.length() < 600 && readExact(&ch, 1, 3000)) {
    resp += (char)ch;
    if (ch == '}') break;
  }
  tls.stop();

  if (!status.startsWith("HTTP/1.1 200")) {
    Serial.printf("[!] Liaison refusée : %s\n%s\n",
                  status.length() ? status.c_str() : "(pas de réponse)", resp.c_str());
    if (status.length()) eraseState();
    else Serial.println("Résultat inconnu : vérifie la liste des appareils liés.");
    return false;
  }
  const char* d = strstr(resp.c_str(), "\"deviceId\"");
  if (d) d = strchr(d, ':');
  state.deviceId = d ? atoi(d + 1) : 0;
  return saveState() && state.deviceId > 1;
}
