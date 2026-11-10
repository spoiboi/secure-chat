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
 *
 * How to read the function comments below:
 *   Used by:  CLIENT, SERVER, or BOTH.
 *   Does:     what the function does, in plain language.
 *   Returns:  what comes back. Unless stated otherwise, 0 means success and
 *             -1 means failure.
 *   Notes:    (optional) details the caller must get right.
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


/* ------------------------------------------------------------------ *
 * Randomness
 * ------------------------------------------------------------------ */

/* crypto_random
 *   Used by: SERVER (to make login challenges). Also used inside
 *            crypto_encrypt to make each message's nonce.
 *   Does:    Fills a buffer with unpredictable random bytes that are safe to
 *            use for security. A random value used once like this is often
 *            called a "nonce".
 *   Returns: 0 on success, -1 on failure.
 */
int crypto_random(uint8_t *buf, size_t len);


/* ------------------------------------------------------------------ *
 * Key management
 * ------------------------------------------------------------------ */

/* crypto_keypair_generate
 *   Used by: BOTH. The client calls it once when a user runs `newuser`.
 *            The server calls it once, at setup, to make its own keypair.
 *   Does:    Creates a brand-new private/public key pair.
 *   Returns: The new key pair, or NULL on failure.
 *   Notes:   Free it with EVP_PKEY_free when done.
 */
EVP_PKEY *crypto_keypair_generate(void);

/* crypto_privkey_save
 *   Used by: BOTH. The client saves the user's private key; the server saves
 *            its own.
 *   Does:    Writes a private key to a file that only the owner can read
 *            (permissions 0600). If a passphrase is given, the file is also
 *            encrypted with it.
 *   Returns: 0 on success, -1 on failure.
 *   Notes:   passphrase may be NULL for no passphrase.
 */
int crypto_privkey_save(EVP_PKEY *key, const char *path, const char *passphrase);

/* crypto_privkey_load
 *   Used by: BOTH. Reads back a key saved with crypto_privkey_save.
 *   Does:    Loads a private key from a file, unlocking it with the
 *            passphrase if it has one.
 *   Returns: The key, or NULL on failure (missing file, wrong passphrase...).
 */
EVP_PKEY *crypto_privkey_load(const char *path, const char *passphrase);

/* crypto_pubkey_export
 *   Used by: CLIENT, when registering: the 32 bytes are sent to the server.
 *            Also run once on the server's key to get the bytes that get
 *            hardcoded into the client.
 *   Does:    Turns a key into its 32-byte public part, ready to send over the
 *            network or store in the database. The private part never leaves.
 *   Returns: 0 on success, -1 on failure.
 */
int crypto_pubkey_export(EVP_PKEY *key, uint8_t out[CRYPTO_PUBKEY_LEN]);

/* crypto_pubkey_import
 *   Used by: BOTH. The client imports a chat partner's public key (fetched
 *            from the server) and the hardcoded server key. The server imports
 *            a user's stored public key to check their login.
 *   Does:    Turns 32 raw public-key bytes back into a key object the other
 *            functions can use.
 *   Returns: The key, or NULL on failure. Free it with EVP_PKEY_free.
 */
EVP_PKEY *crypto_pubkey_import(const uint8_t in[CRYPTO_PUBKEY_LEN]);


/* ------------------------------------------------------------------ *
 * Messaging (client only -- the server never has these keys)
 * ------------------------------------------------------------------ */

/* crypto_derive_key
 *   Used by: CLIENT, before sending to or reading messages from a chat partner.
 *   Does:    Combines my private key with my partner's public key to get a
 *            secret 32-byte key that only the two of us can compute. Alice
 *            (her private + Bob's public) and Bob (his private + Alice's
 *            public) end up with exactly the same key, without ever sending it.
 *   Returns: 0 on success, -1 on failure.
 *   Notes:   The two usernames are mixed in; their order doesn't matter.
 */
int crypto_derive_key(EVP_PKEY *my_priv, EVP_PKEY *peer_pub,
                      const char *name_a, const char *name_b,
                      uint8_t out_key[CRYPTO_KEY_LEN]);

/* crypto_encrypt
 *   Used by: CLIENT, when sending a message.
 *   Does:    Scrambles the message with the shared key so only the partner
 *            can read it. Produces three things to send: a random nonce, the
 *            scrambled text (ciphertext), and a tag that proves nobody changed
 *            it. The AAD (sender, recipient, timestamp, id) is not hidden, but
 *            the tag also covers it, so it can't be changed either.
 *   Returns: 0 on success, -1 on failure.
 *   Notes:   ct_out must have room for pt_len bytes (the ciphertext is the
 *            same length as the message). aad may be NULL if aad_len is 0.
 */
int crypto_encrypt(const uint8_t key[CRYPTO_KEY_LEN],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *pt, size_t pt_len,
                   uint8_t nonce_out[CRYPTO_NONCE_LEN],
                   uint8_t *ct_out,
                   uint8_t tag_out[CRYPTO_TAG_LEN]);

/* crypto_decrypt
 *   Used by: CLIENT, when reading messages from `chat history`.
 *   Does:    Checks that the message and its AAD were not changed, then
 *            unscrambles it back into the original text.
 *   Returns: 0 if the message is genuine. -1 if anything was changed, or the
 *            key is wrong; in that case the output is blanked out.
 *   Notes:   Never show or use pt_out unless this returned 0.
 *            pt_out must have room for ct_len bytes.
 */
int crypto_decrypt(const uint8_t key[CRYPTO_KEY_LEN],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t nonce[CRYPTO_NONCE_LEN],
                   const uint8_t *ct, size_t ct_len,
                   const uint8_t tag[CRYPTO_TAG_LEN],
                   uint8_t *pt_out);


/* ------------------------------------------------------------------ *
 * Login challenge-response
 * ------------------------------------------------------------------ */

/* crypto_auth_response
 *   Used by: CLIENT, during login, after the server sends a challenge.
 *   Does:    Computes the answer to the server's challenge. Only someone who
 *            has the user's private key can compute the right answer, so
 *            sending it back proves who you are without sending the key.
 *   Returns: 0 on success, -1 on failure.
 *   Notes:   server_pub is the server's hardcoded public key.
 */
int crypto_auth_response(EVP_PKEY *user_priv, EVP_PKEY *server_pub,
                         const char *username,
                         const uint8_t challenge[CRYPTO_CHALLENGE_LEN],
                         uint8_t response_out[CRYPTO_AUTH_LEN]);

/* crypto_auth_verify
 *   Used by: SERVER, during login, when the client's answer arrives.
 *   Does:    Works out what the right answer should be, using the server's
 *            private key and the public key the user registered with, and
 *            checks the client's answer against it.
 *   Returns: 0 if the answer is right (log them in), -1 otherwise (reject).
 *   Notes:   Use a new random challenge (crypto_random) for every login
 *            attempt, or an old answer could be replayed.
 */
int crypto_auth_verify(EVP_PKEY *server_priv, EVP_PKEY *user_pub,
                       const char *username,
                       const uint8_t challenge[CRYPTO_CHALLENGE_LEN],
                       const uint8_t response[CRYPTO_AUTH_LEN]);


/* ------------------------------------------------------------------ *
 * Helpers
 * ------------------------------------------------------------------ */

/* crypto_wipe
 *   Used by: BOTH.
 *   Does:    Overwrites secret data in memory (keys, decrypted messages) with
 *            zeros once you are done with it, so it doesn't linger.
 *   Returns: Nothing.
 */
void crypto_wipe(void *buf, size_t len);

/* crypto_print_errors
 *   Used by: BOTH, for debugging.
 *   Does:    Prints OpenSSL's explanation of what went wrong after one of
 *            these functions fails.
 *   Returns: Nothing.
 */
void crypto_print_errors(void);

#endif /* SECURE_CHAT_CRYPTO_H */
