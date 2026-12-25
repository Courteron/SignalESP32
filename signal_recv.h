// Étape 3a : réception des enveloppes et déchiffrement de la couche Sealed Sender.
// Référence : libsignal rust/protocol/src/sealed_sender.rs
// RIEN n'est acquitté : le serveur conserve les messages pour les étapes suivantes.
#pragma once
#include <wolfssl.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/hash.h>
#include "mbedtls/aes.h"
#include "signal_prov.h"
#include "signal_link.h"

static bool hkdfN(const uint8_t* salt, size_t sl, const uint8_t* ikm, size_t il,
                  const char* info, uint8_t* out, size_t ol) {
  return wc_HKDF(WC_SHA256, ikm, il, salt, sl, (const byte*)info, strlen(info), out, ol) == 0;
}

static bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

// AES-256-CTR (IV nul) + HMAC-SHA256 tronqué à 10 octets. Retourne la taille ou -1.
static int ctrHmacOpen(const uint8_t ck[32], const uint8_t mk[32],
                       const uint8_t* in, size_t n, uint8_t* out) {
  uint8_t mac[32], ctr[16] = {0}, blk[16];
  if (n < 10 || !hmac256(mk, 32, in, n - 10, mac) || !ctEqual(mac, in + n - 10, 10)) return -1;
  size_t off = 0;
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  int rc = mbedtls_aes_setkey_enc(&aes, ck, 256);
  if (!rc) rc = mbedtls_aes_crypt_ctr(&aes, n - 10, &off, ctr, blk, in, out);
  mbedtls_aes_free(&aes);
  return rc ? -1 : (int)(n - 10);
}

// ---------- AES-256-GCM-SIV (RFC 8452), nonce nul, sans données associées ----------
struct U128 { uint64_t lo, hi; };

static U128 load128(const uint8_t* p) {
  U128 r = {0, 0};
  for (int i = 7; i >= 0; i--) { r.lo = (r.lo << 8) | p[i]; r.hi = (r.hi << 8) | p[8 + i]; }
  return r;
}

static U128 polyvalMul(U128 a, U128 b) {  // a * b * x^-128
  U128 r = {0, 0};
  for (int i = 0; i < 128; i++) {
    if (((i < 64 ? a.lo >> i : a.hi >> (i - 64)) & 1)) { r.lo ^= b.lo; r.hi ^= b.hi; }
    bool low = r.lo & 1;
    r.lo = (r.lo >> 1) | (r.hi << 63);
    r.hi >>= 1;
    if (low) r.hi ^= 0xE100000000000000ULL;
  }
  return r;
}

static int gcmSivOpen(const uint8_t key[32], const uint8_t* in, size_t n, uint8_t* out) {
  if (n < 16) return -1;
  size_t len = n - 16;
  const uint8_t* tag = in + len;
  uint8_t block[16] = {0}, enc[16], derived[48];
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, key, 256);
  for (int i = 0; i < 6; i++) {
    block[0] = i;
    mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, block, enc);
    memcpy(derived + 8 * i, enc, 8);
  }
  mbedtls_aes_setkey_enc(&aes, derived + 16, 256);
  uint8_t ctr[16], ks[16];
  memcpy(ctr, tag, 16);
  ctr[15] |= 0x80;
  for (size_t off = 0; off < len; off += 16) {
    mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, ctr, ks);
    for (size_t i = 0; i < 16 && off + i < len; i++) out[off + i] = in[off + i] ^ ks[i];
    for (int i = 0; i < 4; i++) if (++ctr[i]) break;
  }
  U128 h = load128(derived), s = {0, 0};
  for (size_t off = 0; off < len; off += 16) {
    uint8_t b[16] = {0};
    memcpy(b, out + off, len - off < 16 ? len - off : 16);
    U128 x = load128(b);
    s.lo ^= x.lo; s.hi ^= x.hi;
    s = polyvalMul(s, h);
  }
  s.hi ^= (uint64_t)len * 8;
  s = polyvalMul(s, h);
  for (int i = 0; i < 8; i++) { block[i] = s.lo >> (8 * i); block[8 + i] = s.hi >> (8 * i); }
  block[15] &= 0x7F;
  mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, block, enc);
  mbedtls_aes_free(&aes);
  return ctEqual(enc, tag, 16) ? (int)len : -1;
}

// ---------- Sealed Sender ----------
struct SenderInfo {
  uint32_t type, device;
  char uuid[40];
  uint8_t identity[33];
  const uint8_t* content;
  size_t contentLen;
};

static void formatUuid(const uint8_t* u, char out[40]) {
  char* p = out;
  for (int i = 0; i < 16; i++) {
    if (i == 4 || i == 6 || i == 8 || i == 10) *p++ = '-';
    p += sprintf(p, "%02x", u[i]);
  }
}

static bool parseUsmc(const uint8_t* m, size_t n, SenderInfo& s) {
  PbField type, cert, content, inner, f;
  if (!pbFind(m, n, 1, type) || !pbFind(m, n, 2, cert) || !pbFind(m, n, 3, content)) return false;
  if (!pbFind(cert.data, cert.len, 1, inner)) return false;
  s.type = type.val;
  s.content = content.data;
  s.contentLen = content.len;
  if (!pbFind(inner.data, inner.len, 4, f) || f.len != 33) return false;
  memcpy(s.identity, f.data, 33);
  s.device = pbFind(inner.data, inner.len, 2, f) ? f.val : 0;
  if (pbFind(inner.data, inner.len, 6, f) && f.len < sizeof s.uuid) {
    memcpy(s.uuid, f.data, f.len);
    s.uuid[f.len] = 0;
  } else if (pbFind(inner.data, inner.len, 7, f) && f.len == 16) {
    formatUuid(f.data, s.uuid);
  } else return false;
  return true;
}

// work doit faire au moins n octets. s.content pointe dans work.
static bool sealedDecrypt(const uint8_t* msg, size_t n, const uint8_t priv[32],
                          const uint8_t pub[33], uint8_t* work, SenderInfo& s) {
  if (n < 2) return false;
  uint8_t major = msg[0] >> 4;
  if (major <= 1) {
    PbField eph, encStatic, encMsg;
    if (!pbFind(msg + 1, n - 1, 1, eph) || !pbFind(msg + 1, n - 1, 2, encStatic) ||
        !pbFind(msg + 1, n - 1, 3, encMsg) || eph.len != 33 || encStatic.len != 43 || encMsg.len > n)
      return false;
    uint8_t salt[20 + 66], shared[32], keys[96], senderStatic[33], salt2[32 + 43];
    memcpy(salt, "UnidentifiedDelivery", 20);
    memcpy(salt + 20, pub, 33);
    memcpy(salt + 53, eph.data, 33);
    if (x25519(priv, eph.data + 1, shared, sigRng) ||
        !hkdfN(salt, sizeof salt, shared, 32, "", keys, 96)) return false;
    if (ctrHmacOpen(keys + 32, keys + 64, encStatic.data, encStatic.len, senderStatic) != 33) return false;
    memcpy(salt2, keys, 32);
    memcpy(salt2 + 32, encStatic.data, 43);
    if (x25519(priv, senderStatic + 1, shared, sigRng) ||
        !hkdfN(salt2, sizeof salt2, shared, 32, "", keys, 96)) return false;
    int len = ctrHmacOpen(keys + 32, keys + 64, encMsg.data, encMsg.len, work);
    return len > 0 && parseUsmc(work, len, s) && ctEqual(senderStatic, s.identity, 33);
  }
  if (major != 2 || n < 1 + 32 + 16 + 32 + 16) return false;
  const uint8_t *c = msg + 1, *at = msg + 33, *e = msg + 49, *body = msg + 81;
  uint8_t shared[32], ikm[32 + 33 + 32 + 33], m[32], r[32], k[32], ePub[33], tag[16];
  if (x25519(priv, e, shared, sigRng)) return false;
  memcpy(ikm, shared, 32);
  ikm[32] = 0x05; memcpy(ikm + 33, e, 32);
  memcpy(ikm + 65, pub, 33);
  if (!hkdfN(nullptr, 0, ikm, 98, "Sealed Sender v2: DH", m, 32)) return false;
  for (int i = 0; i < 32; i++) m[i] ^= c[i];
  if (!hkdfN(nullptr, 0, m, 32, "Sealed Sender v2: r (2023-08)", r, 32) ||
      !hkdfN(nullptr, 0, m, 32, "Sealed Sender v2: K", k, 32) ||
      !x25519Public(r, ePub) || !ctEqual(ePub + 1, e, 32)) return false;
  int len = gcmSivOpen(k, body, n - 81, work);
  if (len <= 0 || !parseUsmc(work, len, s)) return false;
  // Étiquette d'authentification : lie le message à la clé d'identité de l'expéditeur
  if (x25519(priv, s.identity + 1, shared, sigRng)) return false;
  memcpy(ikm, shared, 32);
  ikm[32] = 0x05; memcpy(ikm + 33, e, 32);
  memcpy(ikm + 65, c, 32);
  memcpy(ikm + 97, s.identity, 33);
  // shared(32) || E(33) || C(32) || expéditeur(33) || destinataire(33)
  uint8_t full[32 + 33 + 32 + 33 + 33];
  memcpy(full, ikm, 130);
  memcpy(full + 130, pub, 33);
  return hkdfN(nullptr, 0, full, sizeof full, "Sealed Sender v2: DH-sender", tag, 16) &&
         ctEqual(tag, at, 16);
}

#include "signal_session.h"

// ---------- Enveloppe ----------
static const char* innerName(uint32_t t) {
  switch (t) {
    case 1: return "PreKeySignalMessage (nouvelle session)";
    case 2: return "SignalMessage (session existante)";
    case 7: return "SenderKey (groupe)";
    case 8: return "PlaintextContent";
    default: return "inconnu";
  }
}

static void handleEnvelope(const uint8_t* env, size_t n, uint8_t* work) {
  PbField type, content, f;
  uint32_t t = pbFind(env, n, 1, type) ? type.val : 0;
  unsigned long long ts = pbFind(env, n, 5, f) ? f.val : 0;
  bool hasContent = pbFind(env, n, 8, content);
  Serial.printf("\n--- Enveloppe type %u, %u octets, horodatage %llu\n",
                (unsigned)t, hasContent ? (unsigned)content.len : 0, ts);
  if (!hasContent) return;
  if (t == 3) {  // PreKeySignalMessage non scellé (souvent ton propre téléphone)
    showPreKey(content.data, content.len);
    return;
  }
  if (t == 1) {
    showReply(content.data, content.len);
    return;
  }
  if (t != 6) {
    Serial.println("Type pas encore pris en charge (session établie)");
    return;
  }
  SenderInfo s;
  const char* who = "ACI";
  bool ok = sealedDecrypt(content.data, content.len, state.aciPriv, state.aciPub, work, s);
  if (!ok) {
    who = "PNI";
    ok = sealedDecrypt(content.data, content.len, state.pniPriv, state.pniPub, work, s);
  }
  if (!ok) {
    Serial.printf("[!] Sealed Sender illisible (version 0x%02X)\n", content.data[0]);
    return;
  }
  // La signature du certificat d'expéditeur n'est pas encore vérifiée
  Serial.printf("[OK] Sealed Sender (%s) de %s, appareil %u (certificat non vérifié)\n",
                who, s.uuid, (unsigned)s.device);
  if (s.type == 1) showPreKey(s.content, s.contentLen);
  else if (s.type == 2) showReply(s.content, s.contentLen);
  else Serial.printf("     contenu : %s, pas encore pris en charge\n", innerName(s.type));
}
