/*
 * crypto.h -- all cryptography for secure-chat, wrapped around OpenSSL 3 EVP.
 *
 * Each user owns ONE X25519 keypair, and so does the server.
 *
 * Messaging:
 *   user_priv + peer_pub -> X25519 -> HKDF -> 32-byte AES-256-GCM key K.
 *   Wire record: sender | recipient | timestamp | msg_id | nonce | ciphertext | tag
 *   with sender|recipient|timestamp|msg_id passed in as AAD.
 *
 * Login:
 *   The server's public key is hardcoded in the client. The server sends a
 *   random challenge; the client returns HMAC(K_auth, challenge) where
 *   K_auth = HKDF(X25519(user_priv, server_pub), username). The server computes
 *   the same K_auth from server_priv + the user's stored public key and compares.
 *   Only the holder of the user's private key can produce the response.
 *   Login keys and message keys use different HKDF labels, so one can never be
 *   confused for the other.
 */
#ifndef SECURE_CHAT_CRYPTO_H
#define SECURE_CHAT_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define CRYPTO_PUBKEY_LEN    32  /* raw X25519 public key            */
#define CRYPTO_KEY_LEN       32  /* AES-256 key                      */
#define CRYPTO_NONCE_LEN     12  /* GCM nonce (IV)                   */
#define CRYPTO_TAG_LEN       16  /* GCM authentication tag           */
#define CRYPTO_CHALLENGE_LEN 32  /* login challenge the server sends */
#define CRYPTO_AUTH_LEN      32  /* login response (HMAC-SHA256)     */


/* Fill buf with len cryptographically secure random bytes.
 * The server uses this to make login challenges.
 * AKA: nonce                                    */
int crypto_random(uint8_t *buf, size_t len);


/* Generate a fresh X25519 keypair (user or server).
 * Returns NULL on failure. Free with EVP_PKEY_free. */
EVP_PKEY *crypto_keypair_generate(void);

/* Write the private key to `path` as PEM with file mode 0600.
 * If passphrase is non-NULL the PEM is encrypted with AES-256-CBC. */
int crypto_privkey_save(EVP_PKEY *key, const char *path, const char *passphrase);

/* Load a private key saved by crypto_privkey_save. passphrase may be NULL.
 * Returns NULL on failure. */
EVP_PKEY *crypto_privkey_load(const char *path, const char *passphrase);

/* Export the raw 32-byte public key (sent to / stored on the server, or the
 * server's key to hardcode into the client). */
int crypto_pubkey_export(EVP_PKEY *key, uint8_t out[CRYPTO_PUBKEY_LEN]);

/* Rebuild a public key object from 32 raw bytes. Returns NULL on failure. */
EVP_PKEY *crypto_pubkey_import(const uint8_t in[CRYPTO_PUBKEY_LEN]);


/* X25519(my_priv, peer_pub) -> HKDF-SHA256 -> 32-byte AES key.
 * The two usernames are bound into the HKDF info (sorted, so both sides agree
 * regardless of who is "me"). Both users compute the identical key. */
int crypto_derive_key(EVP_PKEY *my_priv, EVP_PKEY *peer_pub,
                      const char *name_a, const char *name_b,
                      uint8_t out_key[CRYPTO_KEY_LEN]);

/* Encrypt pt. A fresh random nonce is generated and written to nonce_out.
 * ct_out must have room for pt_len bytes (GCM ciphertext == plaintext length).
 * aad may be NULL if aad_len == 0. */
int crypto_encrypt(const uint8_t key[CRYPTO_KEY_LEN],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *pt, size_t pt_len,
                   uint8_t nonce_out[CRYPTO_NONCE_LEN],
                   uint8_t *ct_out,
                   uint8_t tag_out[CRYPTO_TAG_LEN]);

/* Decrypt and authenticate. pt_out must have room for ct_len bytes.
 * Returns -1 and zeroes pt_out if the tag check fails (tampered ciphertext,
 * wrong key, or altered AAD) -- never trust pt_out unless this returns 0. */
int crypto_decrypt(const uint8_t key[CRYPTO_KEY_LEN],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t nonce[CRYPTO_NONCE_LEN],
                   const uint8_t *ct, size_t ct_len,
                   const uint8_t tag[CRYPTO_TAG_LEN],
                   uint8_t *pt_out);


/* Client: answer the server's challenge using the user's private key and the
 * server's (hardcoded) public key. */
int crypto_auth_response(EVP_PKEY *user_priv, EVP_PKEY *server_pub,
                         const char *username,
                         const uint8_t challenge[CRYPTO_CHALLENGE_LEN],
                         uint8_t response_out[CRYPTO_AUTH_LEN]);

/* Server: returns 0 if response proves the client holds the private key for
 * user_pub (the key stored at registration), -1 otherwise.
 * The comparison is constant-time. */
int crypto_auth_verify(EVP_PKEY *server_priv, EVP_PKEY *user_pub,
                       const char *username,
                       const uint8_t challenge[CRYPTO_CHALLENGE_LEN],
                       const uint8_t response[CRYPTO_AUTH_LEN]);

/* Wipe secret material (keys, plaintext) so the compiler can't optimize it out. */
void crypto_wipe(void *buf, size_t len);

/* Print the OpenSSL error queue to stderr (useful after a -1 return). */
void crypto_print_errors(void);

#endif /* SECURE_CHAT_CRYPTO_H */
