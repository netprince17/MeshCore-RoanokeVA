#pragma once

#include <stdint.h>
#include <string.h>
#include <SHA256.h>

// Channel secrets, shared by the firewall's ch: field (FirewallTable) and the channel policy (ChannelPolicy).
// A #name channel's secret is sha256 of the name's text, first 16 bytes (as the apps make it), so the case
// matters. The Public channel has a well-known secret. A private channel's secret is 16 or 32 bytes; kept in 32
// bytes, a 16-byte secret has its second half zero, as companions keep it. A channel's hash (payload[0] of
// GRP_TXT / GRP_DATA) is the first byte of sha256 of its secret. Expects MeshCore.h, Packet.h and Utils.h to be
// included first, as MyMesh.h does.

#define CHANNEL_KEY_SIZE      16    // a #name or Public channel's secret, and a 16-byte private key
#define CHANNEL_KEY_MAX_SIZE  32    // a 32-byte private key

// the Public channel's well-known secret
static const uint8_t CHANNEL_PUBLIC_KEY[CHANNEL_KEY_SIZE] = {
  0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72 };

// true if 'name' ('len' characters) is a #name channel or public: its secret comes from the name
static inline bool isSecretFromName(const char* name, int len) {
  if (len >= 2 && name[0] == '#') return true;
  return len == 6 && memcmp(name, "public", 6) == 0;
}

// The secret (CHANNEL_KEY_SIZE bytes) of a #name channel or public, into 'secret'
static inline void channelSecretFromName(const char* name, int len, uint8_t* secret) {
  if (name[0] == '#') {
    mesh::Utils::sha256(secret, CHANNEL_KEY_SIZE, (const uint8_t*)name, len);
  } else {
    memcpy(secret, CHANNEL_PUBLIC_KEY, CHANNEL_KEY_SIZE);
  }
}

// The length of a secret kept in CHANNEL_KEY_MAX_SIZE bytes: 16 if its second half is zero, else 32
static inline int channelSecretLength(const uint8_t* secret) {
  for (int i = CHANNEL_KEY_SIZE; i < CHANNEL_KEY_MAX_SIZE; i++) {
    if (secret[i] != 0) return CHANNEL_KEY_MAX_SIZE;
  }
  return CHANNEL_KEY_SIZE;
}

// The channel hash of a 'len'-byte secret: sha256(secret)[0]
static inline uint8_t channelHash(const uint8_t* secret, int len) {
  uint8_t hash;
  mesh::Utils::sha256(&hash, 1, secret, len);
  return hash;
}

// A channel message is the channel hash, a MAC (CIPHER_MAC_SIZE bytes) and the encrypted text (whole blocks).
// The MAC is HMAC-SHA256 of the encrypted text with the secret (zero-padded to PUB_KEY_SIZE), as
// mesh::Utils::MACThenDecrypt() checks it. True if it matches the 'len'-byte secret. Nothing is decrypted.
static inline bool hasChannelMac(const mesh::Packet* packet, const uint8_t* secret, int len) {
  int enc_len = (int)packet->payload_len - 1 - CIPHER_MAC_SIZE;
  if (enc_len <= 0 || enc_len % CIPHER_BLOCK_SIZE != 0) return false;
  uint8_t padded[PUB_KEY_SIZE];
  memset(padded, 0, sizeof(padded));
  memcpy(padded, secret, len);
  uint8_t mac[CIPHER_MAC_SIZE];
  SHA256 sha;
  sha.resetHMAC(padded, PUB_KEY_SIZE);
  sha.update(&packet->payload[1 + CIPHER_MAC_SIZE], enc_len);
  sha.finalizeHMAC(padded, PUB_KEY_SIZE, mac, CIPHER_MAC_SIZE);
  return memcmp(mac, &packet->payload[1], CIPHER_MAC_SIZE) == 0;
}
