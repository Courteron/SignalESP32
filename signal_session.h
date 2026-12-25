// Étape 3b : ouverture d'un PreKeySignalMessage (PQXDH + ratchet + SPQR époque 0).
// Sans état : suffisant tant que l'expéditeur n'a pas reçu de réponse.
#pragma once

// Pointeur vers la liste de contacts envoyée par le téléphone (téléchargée ensuite)
static struct {
  bool pending;
  uint8_t key[64];
  char cdnKey[128];
  uint32_t cdn, size;
} contactSync;

static bool noteContacts(const uint8_t* sync, size_t n) {
  PbField contacts, blob, f;
  if (!pbFind(sync, n, 2, contacts) || !pbFind(contacts.data, contacts.len, 1, blob)) return false;
  if (!pbFind(blob.data, blob.len, 3, f) || f.len != 64) return false;
  memcpy(contactSync.key, f.data, 64);
  contactSync.cdn = pbFind(blob.data, blob.len, 14, f) ? f.val : 0;
  contactSync.size = pbFind(blob.data, blob.len, 4, f) ? f.val : 0;
  if (pbFind(blob.data, blob.len, 15, f) && f.wire == 2 && f.len < sizeof contactSync.cdnKey) {
    memcpy(contactSync.cdnKey, f.data, f.len);
    contactSync.cdnKey[f.len] = 0;
  } else if (pbFind(blob.data, blob.len, 1, f)) {
    snprintf(contactSync.cdnKey, sizeof contactSync.cdnKey, "%llu", (unsigned long long)f.val);
  } else return false;
  contactSync.pending = true;
  Serial.println("[contacts] liste reçue du téléphone");
  return true;
}

static void printText(const uint8_t* m, size_t n) {
  while (n && m[n - 1] == 0) n--;          // bourrage : 0x80 puis des zéros
  if (n && m[n - 1] == 0x80) n--;
  PbField data, sync, sent, body;
  const char* label = "TEXTE";
  bool found = pbFind(m, n, 1, data) && data.wire == 2;
  if (!found && pbFind(m, n, 2, sync) && noteContacts(sync.data, sync.len)) return;
  if (!found && pbFind(m, n, 2, sync) && pbFind(sync.data, sync.len, 1, sent) &&
      pbFind(sent.data, sent.len, 3, data)) {
    found = true;
    label = "ENVOYÉ depuis ton téléphone";
  }
  if (found && pbFind(data.data, data.len, 1, body) && body.wire == 2)
    Serial.printf("[%s] %.*s\n", label, (int)body.len, (const char*)body.data);
  else
    Serial.println("[OK] déchiffré, message sans texte (synchro, accusé, pièce jointe...)");
}

// out doit faire au moins n octets. Retourne la taille du texte en clair ou -1.
static int openPreKeyMessage(const uint8_t* msg, size_t n, uint8_t* out) {
  PbField base, ident, inner, spkId, kct;
  if (n < 2 || !pbFind(msg + 1, n - 1, 2, base) || !pbFind(msg + 1, n - 1, 3, ident) ||
      !pbFind(msg + 1, n - 1, 4, inner) || !pbFind(msg + 1, n - 1, 6, spkId) ||
      !pbFind(msg + 1, n - 1, 8, kct) || base.len != 33 || ident.len != 33 ||
      inner.len < 10 || kct.len != 1 + 1568 || kct.data[0] != 0x08) return -1;

  bool pni = spkId.val == state.pniKeys.ecId;
  const PreKeys& pk = pni ? state.pniKeys : state.aciKeys;
  if (spkId.val != pk.ecId) return -1;
  const uint8_t* idPriv = pni ? state.pniPriv : state.aciPriv;
  const uint8_t* idPub = pni ? state.pniPub : state.aciPub;

  // PQXDH : 0xFF*32 || DH1 || DH2 || DH3 || Kyber
  uint8_t secret[160], keys[96];
  memset(secret, 0xFF, 32);
  if (x25519(pk.ecPriv, ident.data + 1, secret + 32, sigRng) ||
      x25519(idPriv, base.data + 1, secret + 64, sigRng) ||
      x25519(pk.ecPriv, base.data + 1, secret + 96, sigRng)) return -1;
  MlKemKey* kem = (MlKemKey*)malloc(sizeof(MlKemKey));
  if (!kem || wc_MlKemKey_Init(kem, KYBER1024, nullptr, INVALID_DEVID)) { free(kem); return -1; }
  int rc = wc_MlKemKey_DecodePrivateKey(kem, pk.kyberPriv, KYBER_PRIV);
  if (!rc) rc = wc_MlKemKey_Decapsulate(kem, secret + 128, kct.data + 1, 1568);
  wc_MlKemKey_Free(kem);
  free(kem);
  if (rc || !hkdfN(nullptr, 0, secret, 160, "WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024", keys, 96))
    return -1;

  // SignalMessage = version || protobuf || MAC(8)
  const uint8_t* sm = inner.data;
  size_t plen = inner.len - 9;
  PbField ratchet, counter, ct, pq;
  if (!pbFind(sm + 1, plen, 1, ratchet) || ratchet.len != 33 || !pbFind(sm + 1, plen, 4, ct) ||
      !ct.len || ct.len % 16) return -1;
  uint32_t index = pbFind(sm + 1, plen, 2, counter) ? counter.val : 0;
  if (index > 2000) return -1;

  // Chaîne de réception
  uint8_t dh[32], rk[64], chain[32], seed[32], one = 1, two = 2;
  if (x25519(pk.ecPriv, ratchet.data + 1, dh, sigRng) ||
      !hkdfN(keys, 32, dh, 32, "WhisperRatchet", rk, 64)) return -1;
  memcpy(chain, rk + 32, 32);
  for (uint32_t i = 0; i < index; i++) {
    hmac256(chain, 32, &two, 1, seed);
    memcpy(chain, seed, 32);
  }
  hmac256(chain, 32, &one, 1, seed);

  // Clé SPQR (époque 0), dérivée de la 3e sortie de PQXDH
  uint8_t pqKey[32];
  bool hasPq = false;
  if (pbFind(sm + 1, plen, 5, pq) && pq.len > 2 && pq.data[0] == 1) {
    const uint8_t* p = pq.data + 1;
    const uint8_t* end = pq.data + pq.len;
    uint64_t epoch, pqIndex;
    if (!pbVarint(p, end, epoch) || !pbVarint(p, end, pqIndex) || epoch != 1 || pqIndex > 2000)
      return -1;
    if (pqIndex) {
      uint8_t start[96], next[32], block[64], info[64];
      if (!hkdfN(nullptr, 0, keys + 64, 32, "Signal PQ Ratchet V1 Chain  Start", start, 96)) return -1;
      memcpy(next, start + 32, 32);
      const char* label = "Signal PQ Ratchet V1 Chain Next";
      size_t ll = strlen(label);
      for (uint32_t c = 1; c <= pqIndex; c++) {
        info[0] = c >> 24; info[1] = c >> 16; info[2] = c >> 8; info[3] = c;
        memcpy(info + 4, label, ll);
        if (wc_HKDF(WC_SHA256, next, 32, nullptr, 0, info, 4 + ll, block, 64)) return -1;
        memcpy(next, block, 32);
      }
      memcpy(pqKey, block + 32, 32);
      hasPq = true;
    }
  }

  uint8_t mk[80];  // chiffrement(32) || MAC(32) || IV(16)
  if (!hkdfN(hasPq ? pqKey : nullptr, hasPq ? 32 : 0, seed, 32, "WhisperMessageKeys", mk, 80)) return -1;

  uint8_t mac[32];
  Hmac h;
  if (wc_HmacInit(&h, nullptr, INVALID_DEVID)) return -1;
  int bad = wc_HmacSetKey(&h, WC_SHA256, mk + 32, 32);
  bad |= wc_HmacUpdate(&h, ident.data, 33);
  bad |= wc_HmacUpdate(&h, idPub, 33);
  bad |= wc_HmacUpdate(&h, sm, inner.len - 8);
  bad |= wc_HmacFinal(&h, mac);
  wc_HmacFree(&h);
  if (bad || !ctEqual(mac, sm + inner.len - 8, 8)) return -1;

  uint8_t iv[16];
  memcpy(iv, mk + 64, 16);
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  rc = mbedtls_aes_setkey_dec(&aes, mk, 256);
  if (!rc) rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ct.len, iv, ct.data, out);
  mbedtls_aes_free(&aes);
  mbedtls_platform_zeroize(secret, sizeof secret);
  mbedtls_platform_zeroize(keys, sizeof keys);
  mbedtls_platform_zeroize(mk, sizeof mk);
  uint8_t pad = rc ? 0 : out[ct.len - 1];
  return pad >= 1 && pad <= 16 ? (int)(ct.len - pad) : -1;
}

static void showPreKey(const uint8_t* msg, size_t n) {
  static uint8_t* plain = nullptr;
  if (!plain) plain = (uint8_t*)(ESP.getPsramSize() ? ps_malloc(wsCap) : malloc(16384));
  if (!plain || (!ESP.getPsramSize() && n > 16384)) return;
  int len = openPreKeyMessage(msg, n, plain);
  if (len < 0) Serial.println("[!] Déchiffrement de session impossible");
  else printText(plain, len);
}

// ---------- Sessions ouvertes par nous (en RAM, perdues au redémarrage) ----------
struct Session {
  bool used;
  char uuid[40];
  uint32_t device;
  uint8_t root[32], ratchetPriv[32], pqr[32], peer[33];
};
static Session sessions[12];

// Clé n° index d'une chaîne SPQR d'époque 0. offset 32 : initiateur -> répondeur, 64 : retour
static bool spqrKey(const uint8_t pqr[32], int offset, uint32_t index, uint8_t out[32]) {
  uint8_t start[96], next[32], block[64], info[40];
  if (!index || index > 2000 ||
      !hkdfN(nullptr, 0, pqr, 32, "Signal PQ Ratchet V1 Chain  Start", start, 96)) return false;
  memcpy(next, start + offset, 32);
  for (uint32_t c = 1; c <= index; c++) {
    info[0] = c >> 24; info[1] = c >> 16; info[2] = c >> 8; info[3] = c;
    memcpy(info + 4, "Signal PQ Ratchet V1 Chain Next", 31);
    if (wc_HKDF(WC_SHA256, next, 32, nullptr, 0, info, 35, block, 64)) return false;
    memcpy(next, block, 32);
  }
  memcpy(out, block + 32, 32);
  return true;
}

// Clé de chaîne -> chiffrement(32) || MAC(32) || IV(16)
static bool messageKeys(const uint8_t chainKey[32], uint32_t counter, const uint8_t* pqKey, uint8_t mk[80]) {
  uint8_t chain[32], tmp[32], one = 1, two = 2;
  memcpy(chain, chainKey, 32);
  for (uint32_t i = 0; i < counter; i++) {
    hmac256(chain, 32, &two, 1, tmp);
    memcpy(chain, tmp, 32);
  }
  hmac256(chain, 32, &one, 1, tmp);
  return hkdfN(pqKey, pqKey ? 32 : 0, tmp, 32, "WhisperMessageKeys", mk, 80);
}

static bool messageMac(const uint8_t* key, const uint8_t* from, const uint8_t* to,
                       const uint8_t* m, size_t n, uint8_t mac[32]) {
  uint8_t* all = (uint8_t*)malloc(66 + n);
  if (!all) return false;
  memcpy(all, from, 33);
  memcpy(all + 33, to, 33);
  memcpy(all + 66, m, n);
  bool ok = hmac256(key, 32, all, 66 + n, mac);
  free(all);
  return ok;
}

// Réponse (SignalMessage) à une session que nous avons ouverte. Retourne la taille ou -1.
static int openReply(const uint8_t* sm, size_t n, uint8_t* out) {
  PbField ratchet, counter, ct, pq;
  if (n < 10) return -1;
  size_t plen = n - 9;
  if (!pbFind(sm + 1, plen, 1, ratchet) || ratchet.len != 33 || !pbFind(sm + 1, plen, 4, ct) ||
      !ct.len || ct.len % 16 || !pbFind(sm + 1, plen, 5, pq) || pq.len < 3 || pq.data[0] != 1)
    return -1;
  uint32_t index = pbFind(sm + 1, plen, 2, counter) ? counter.val : 0;
  const uint8_t* p = pq.data + 1;
  uint64_t epoch, pqIndex;
  if (index > 2000 || !pbVarint(p, pq.data + pq.len, epoch) ||
      !pbVarint(p, pq.data + pq.len, pqIndex) || epoch != 1) return -1;

  for (Session& s : sessions) {
    if (!s.used) continue;
    uint8_t dh[32], rk[64], pqKey[32], mk[80], mac[32], iv[16];
    if (x25519(s.ratchetPriv, ratchet.data + 1, dh, sigRng) ||
        !hkdfN(s.root, 32, dh, 32, "WhisperRatchet", rk, 64) ||
        !spqrKey(s.pqr, 64, pqIndex, pqKey) || !messageKeys(rk + 32, index, pqKey, mk) ||
        !messageMac(mk + 32, s.peer, state.aciPub, sm, n - 8, mac) || !ctEqual(mac, sm + n - 8, 8))
      continue;
    memcpy(iv, mk + 64, 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = mbedtls_aes_setkey_dec(&aes, mk, 256);
    if (!rc) rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, ct.len, iv, ct.data, out);
    mbedtls_aes_free(&aes);
    uint8_t pad = rc ? 0 : out[ct.len - 1];
    if (pad < 1 || pad > 16) return -1;
    Serial.printf("(réponse de %s, appareil %u)\n", s.uuid, (unsigned)s.device);
    return ct.len - pad;
  }
  return -1;
}

static void showReply(const uint8_t* msg, size_t n) {
  uint8_t* plain = (uint8_t*)malloc(n);
  if (!plain) return;
  int len = openReply(msg, n, plain);
  if (len < 0) Serial.println("[i] Message d'une session inconnue (ouverte avant ce démarrage)");
  else printText(plain, len);
  free(plain);
}
