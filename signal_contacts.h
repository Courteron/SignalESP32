// Contacts (synchronisés depuis le téléphone, gardés en RAM) et commandes série
#pragma once

struct Contact { char name[48]; char number[20]; char aci[37]; };
#define MAX_CONTACTS 600
static Contact* contacts = nullptr;
static int contactCount = 0;

// Flux : [varint taille][ContactDetails][octets de l'avatar] ...
static void parseContacts(const uint8_t* d, size_t n) {
  if (!contacts) contacts = (Contact*)ps_malloc(MAX_CONTACTS * sizeof(Contact));
  if (!contacts) { Serial.println("[!] PSRAM requise pour les contacts"); return; }
  contactCount = 0;
  const uint8_t *p = d, *end = d + n;
  uint64_t len;
  while (p < end && contactCount < MAX_CONTACTS && pbVarint(p, end, len) && len && len <= (uint64_t)(end - p)) {
    const uint8_t* m = p;
    p += len;
    Contact c = {};
    PbField f, avatar, size;
    if (pbFind(m, len, 1, f) && f.len < sizeof c.number) memcpy(c.number, f.data, f.len);
    if (pbFind(m, len, 2, f)) memcpy(c.name, f.data, f.len < sizeof c.name ? f.len : sizeof c.name - 1);
    if (pbFind(m, len, 9, f) && f.len == 36) memcpy(c.aci, f.data, 36);
    else if (pbFind(m, len, 13, f) && f.len == 16) {
      char u[40];
      formatUuid(f.data, u);
      memcpy(c.aci, u, 36);
    }
    if (pbFind(m, len, 3, avatar) && pbFind(avatar.data, avatar.len, 2, size)) {
      if (size.val > (uint64_t)(end - p)) break;
      p += size.val;
    }
    if (c.aci[0]) contacts[contactCount++] = c;
  }
  Serial.printf("[contacts] %d contacts chargés. /contacts pour la liste\n", contactCount);
}

static void downloadContacts() {
  contactSync.pending = false;
  char host[24];
  if (contactSync.cdn) snprintf(host, sizeof host, "cdn%u.signal.org", (unsigned)contactSync.cdn);
  else strcpy(host, "cdn.signal.org");

  static TlsClient cdn;
  uint8_t* data = nullptr;
  size_t total = 0, got = 0;
  if (!cdn.connect(host, 443, SIGNAL_CA)) return;
  String req = String("GET /attachments/") + contactSync.cdnKey + " HTTP/1.1\r\nHost: " + host +
               "\r\nUser-Agent: signal-esp32\r\nConnection: close\r\n\r\n";
  cdn.write((const uint8_t*)req.c_str(), req.length());

  String line, status;
  uint32_t t = millis();
  while (cdn.connected() && millis() - t < 15000) {  // en-têtes
    uint8_t c;
    if (cdn.read(&c, 1) != 1) { delay(2); continue; }
    if (c == '\r') continue;
    if (c != '\n') { if (line.length() < 200) line += (char)c; continue; }
    if (!line.length()) break;
    if (!status.length()) status = line;
    line.toLowerCase();
    if (line.startsWith("content-length:")) total = atol(line.c_str() + 15);
    line = "";
  }
  if (status.startsWith("HTTP/1.1 200") && total > 48 && total < 4000000) data = (uint8_t*)ps_malloc(total);
  t = millis();
  while (data && got < total && cdn.connected() && millis() - t < 15000) {
    int r = cdn.read(data + got, total - got);
    if (r > 0) { got += r; t = millis(); } else delay(2);
  }
  cdn.stop();

  uint8_t mac[32], iv[16];
  size_t clen = got >= 48 ? got - 48 : 0;
  bool ok = data && got == total && clen && !(clen % 16) &&
            hmac256(contactSync.key + 32, 32, data, got - 32, mac) && ctEqual(mac, data + got - 32, 32);
  if (ok) {
    memcpy(iv, data, 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    ok = !mbedtls_aes_setkey_dec(&aes, contactSync.key, 256) &&
         !mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, clen, iv, data + 16, data + 16);
    mbedtls_aes_free(&aes);
  }
  if (ok) parseContacts(data + 16, contactSync.size && contactSync.size <= clen ? contactSync.size : clen);
  else Serial.printf("[!] Téléchargement des contacts impossible (%s, %u/%u octets)\n",
                     status.c_str(), (unsigned)got, (unsigned)total);
  free(data);
}

static void requestContacts() {
  std::string request, sync, content;
  pbNum(request, 1, 1);  // type CONTACTS
  pbStr(sync, 4, request);
  pbStr(content, 2, sync);
  struct timeval tv;
  gettimeofday(&tv, nullptr);
  if (sendContent(state.aci, content, (unsigned long long)tv.tv_sec * 1000))
    Serial.println("[contacts] demande envoyée, garde Signal ouvert sur le téléphone");
}

static void listContacts(String filter) {
  filter.toLowerCase();
  int shown = 0;
  for (int i = 0; i < contactCount; i++) {
    String hay = String(contacts[i].name) + " " + contacts[i].number;
    hay.toLowerCase();
    if (filter.length() && hay.indexOf(filter) < 0) continue;
    Serial.printf("  %s  %s  %s\n", contacts[i].name, contacts[i].number, contacts[i].aci);
    shown++;
  }
  Serial.printf("%d résultat(s)%s\n", shown, contactCount ? "" : " : tape /sync d'abord");
}

// Nom, numéro ou UUID -> UUID (correspondance unique)
static bool resolve(String d, char out[40]) {
  d.trim();
  if (d == "moi") { strlcpy(out, state.aci, 40); return true; }
  String low = d;
  low.toLowerCase();
  if (low.length() == 36 && low[8] == '-' && low[23] == '-') { strlcpy(out, low.c_str(), 40); return true; }
  int found = -1, hits = 0;
  for (int i = 0; i < contactCount; i++) {
    String name = contacts[i].name;
    name.toLowerCase();
    if (name == low || d == contacts[i].number) { found = i; hits = 1; break; }
    if (name.indexOf(low) >= 0) { found = i; hits++; }
  }
  if (hits == 1) { strlcpy(out, contacts[found].aci, 40); return true; }
  if (hits) listContacts(d);
  else Serial.println("Contact introuvable (/sync puis /contacts)");
  return false;
}

static void runCommand(String l) {
  static char to[40] = "";
  l.trim();
  if (!l.length()) return;
  Serial.printf("> %s\n", l.c_str());
  if (l == "/sync") requestContacts();
  else if (l == "/contacts") listContacts("");
  else if (l.startsWith("/find ")) listContacts(l.substring(6));
  else if (l.startsWith("/to ")) {
    if (resolve(l.substring(4), to)) Serial.printf("Destinataire : %s\n", to);
  } else if (l[0] == '/') Serial.println("/sync  /contacts  /find <texte>  /to <nom|numéro|uuid|moi>");
  else if (!to[0]) Serial.println("Choisis d'abord : /to moi");
  else {
    Serial.println("Envoi...");
    sendText(to, l);
  }
}

// Fin de ligne : NL, CR, ou 1 s sans caractère si le moniteur n'envoie aucune fin de ligne
static void readCommands() {
  static String line;
  static uint32_t last = 0;
  if (contactSync.pending) downloadContacts();
  bool complete = false;
  while (!complete && Serial.available()) {
    char c = Serial.read();
    last = millis();
    if (c == '\n' || c == '\r') complete = true;
    else if (line.length() < 1000) line += c;
  }
  if (!complete && (!line.length() || millis() - last < 1000)) return;
  String l = line;
  line = "";
  runCommand(l);
}
