/* Configuration wolfSSL pour le client Signal (ESP32-S3).
   À copier dans Arduino/libraries/wolfssl/src/ à la place du fichier d'origine. */
#ifndef SIGNAL_USER_SETTINGS_H
#define SIGNAL_USER_SETTINGS_H

#define NO_FILESYSTEM
#define NO_OLD_TLS
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_PSK
#define NO_DES3
#define NO_MAIN_DRIVER
#define NO_WRITEV
#define NO_WOLFSSL_SERVER
#define WOLFSSL_USER_IO          /* le sketch fournit le transport TCP */
#define WOLFSSL_SMALL_STACK

#define WOLFSSL_TLS13
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_SNI
#define HAVE_HKDF
#define HAVE_AEAD
#define HAVE_AESGCM
#define HAVE_CHACHA
#define HAVE_POLY1305
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define HAVE_ECC
#define ECC_TIMING_RESISTANT
#define HAVE_CURVE25519
#define HAVE_ED25519             /* certificat de chat.signal.org */
#define WC_RSA_PSS
#define WC_RSA_BLINDING

#define WOLFSSL_HAVE_MLKEM       /* prekeys post-quantiques */
#define WOLFSSL_WC_MLKEM
#define WOLFSSL_MLKEM_KYBER      /* Signal PQXDH : Kyber-1024 (round 3) */
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256

#define WOLFSSL_SP_MATH_ALL      /* la racine Signal est en RSA 4096 */
#define SP_INT_BITS 4096

#if defined(ARDUINO_ARCH_ESP32) || defined(ESP_PLATFORM)
  #define NO_ESP32_CRYPT         /* crypto logicielle */
  #include "esp_random.h"
  static inline int signal_rng_block(unsigned char* out, unsigned int n) {
      esp_fill_random(out, n);
      return 0;
  }
  #define CUSTOM_RAND_GENERATE_BLOCK signal_rng_block
#endif
#endif
