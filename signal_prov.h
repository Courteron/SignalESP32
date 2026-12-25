// Briques du protocole de liaison Signal : protobuf minimal + déchiffrement ProvisionEnvelope.
// Références : libsignal rust/provisioning/src/v1.rs, chat_websocket.proto
#pragma once
#include <stdint.h>
#include <string.h>
#include "mbedtls/aes.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

typedef int (*rng_t)(void*, unsigned char*, size_t);

// ---------- Protobuf ----------
struct PbField { uint32_t num; uint8_t wire; uint64_t val; const uint8_t* data; size_t len; };

static bool pbVarint(const uint8_t*& p, const uint8_t* end, uint64_t& v) {
  v = 0;
  for (int s = 0; s < 64 && p < end; s += 7) {
    uint8_t b = *p++;
    v |= (uint64_t)(b & 0x7F) << s;
    if (!(b & 0x80)) return true;
  }
  return false;
}

// Lit le champ suivant (varint, longueur délimitée, fixed64 et fixed32)
static bool pbNext(const uint8_t*& p, const uint8_t* end, PbField& f) {
  uint64_t key, v;
  if (p >= end || !pbVarint(p, end, key)) return false;
  f.num = key >> 3; f.wire = key & 7; f.val = 0; f.data = nullptr; f.len = 0;
  if (f.wire == 1 || f.wire == 5) {
    int size = f.wire == 1 ? 8 : 4;
    if (end - p < size) return false;
    for (int i = size - 1; i >= 0; i--) f.val = (f.val << 8) | p[i];
    p += size;
    return true;
  }
  if ((f.wire != 0 && f.wire != 2) || !pbVarint(p, end, v)) return false;
  f.val = v;
  if (f.wire == 0) return true;
  if (v > (uint64_t)(end - p)) return false;
  f.data = p; f.len = (size_t)v; p += f.len;
  return true;
}

static bool pbFind(const uint8_t* msg, size_t n, uint32_t num, PbField& out) {
  const uint8_t* p = msg;
  while (pbNext(p, msg + n, out)) if (out.num == num) return true;
  return false;
}

// ---------- X25519 ----------
static int x25519(const uint8_t scalar[32], const uint8_t point[32], uint8_t out[32], rng_t rng) {
  uint8_t k[32];
  memcpy(k, scalar, 32);
  k[0] &= 248; k[31] &= 127; k[31] |= 64;
  mbedtls_ecp_group g; mbedtls_ecp_point P, R; mbedtls_mpi d;
  mbedtls_ecp_group_init(&g); mbedtls_ecp_point_init(&P); mbedtls_ecp_point_init(&R); mbedtls_mpi_init(&d);
  size_t olen = 0;
  int rc = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_CURVE25519);
  if (!rc) rc = mbedtls_mpi_read_binary_le(&d, k, 32);
  if (!rc) rc = mbedtls_ecp_point_read_binary(&g, &P, point, 32);
  if (!rc) rc = mbedtls_ecp_mul(&g, &R, &d, &P, rng, nullptr);
  if (!rc) rc = mbedtls_ecp_point_write_binary(&g, &R, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out, 32);
  mbedtls_ecp_group_free(&g); mbedtls_ecp_point_free(&P); mbedtls_ecp_point_free(&R); mbedtls_mpi_free(&d);
  mbedtls_platform_zeroize(k, sizeof k);
  return rc;
}

// ---------- HMAC / HKDF ----------
static bool hmac256(const uint8_t* key, size_t klen, const uint8_t* in, size_t n, uint8_t out[32]) {
  return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, klen, in, n, out) == 0;
}

// HKDF-SHA256, sel nul, 64 octets (RFC 5869)
static bool hkdf64(const uint8_t ikm[32], const char* info, uint8_t out[64]) {
  uint8_t salt[32] = {0}, prk[32], buf[32 + 128 + 1];
  size_t il = strlen(info);
  if (il > 128 || !hmac256(salt, 32, ikm, 32, prk)) return false;
  memcpy(buf, info, il); buf[il] = 1;
  if (!hmac256(prk, 32, buf, il + 1, out)) return false;
  memcpy(buf, out, 32); memcpy(buf + 32, info, il); buf[32 + il] = 2;
  bool ok = hmac256(prk, 32, buf, 32 + il + 1, out + 32);
  mbedtls_platform_zeroize(prk, sizeof prk);
  return ok;
}

// ---------- ProvisionEnvelope { 1: publicKey, 2: body } ----------
// body = 0x01 || IV(16) || AES-256-CBC || HMAC-SHA256(32)
// Retourne la taille du ProvisionMessage, ou -1.
static int decryptEnvelope(const uint8_t priv[32], const uint8_t* env, size_t n,
                           uint8_t* out, size_t cap, rng_t rng) {
  PbField pk, body;
  if (!pbFind(env, n, 1, pk) || !pbFind(env, n, 2, body)) return -1;
  if (pk.len != 33 || pk.data[0] != 0x05) return -1;
  if (body.len < 1 + 16 + 16 + 32 || body.data[0] != 0x01) return -1;
  size_t ctLen = body.len - 49;
  if (ctLen % 16 || ctLen > cap) return -1;

  uint8_t shared[32], keys[64], mac[32], iv[16];
  int result = -1;
  do {
    if (x25519(priv, pk.data + 1, shared, rng)) break;
    uint8_t nz = 0;
    for (int i = 0; i < 32; i++) nz |= shared[i];
    if (!nz || !hkdf64(shared, "TextSecure Provisioning Message", keys)) break;
    if (!hmac256(keys + 32, 32, body.data, body.len - 32, mac)) break;
    uint8_t diff = 0;  // comparaison en temps constant
    for (int i = 0; i < 32; i++) diff |= mac[i] ^ body.data[body.len - 32 + i];
    if (diff) break;
    memcpy(iv, body.data + 1, 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = mbedtls_aes_setkey_dec(&aes, keys, 256);
    if (!rc) rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ctLen, iv, body.data + 17, out);
    mbedtls_aes_free(&aes);
    if (rc) break;
    uint8_t pad = out[ctLen - 1];  // PKCS#7
    if (pad < 1 || pad > 16) break;
    bool good = true;
    for (int i = 0; i < pad; i++) good &= out[ctLen - 1 - i] == pad;
    if (good) result = (int)(ctLen - pad);
  } while (false);
  mbedtls_platform_zeroize(shared, sizeof shared);
  mbedtls_platform_zeroize(keys, sizeof keys);
  return result;
}
