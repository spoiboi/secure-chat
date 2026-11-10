/*
 * crypto.c -- implementation of crypto.h using the OpenSSL 3 EVP API.
 * Build: gcc -c crypto.c   (link with -lcrypto)
 */
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

/* Domain-separation strings for HKDF. Bump "v1" if the derivation ever changes.
 * Message keys and login keys use different labels so they can never collide,
 * even if someone registers a username like "server". */
#define HKDF_SALT       "secure-chat v1 salt"
#define HKDF_MSG_LABEL  "secure-chat v1 message key"
#define HKDF_AUTH_LABEL "secure-chat v1 login key"

/* ======================================================================
 * Randomness
 * ====================================================================== */
int crypto_random(uint8_t *buf, size_t len)
{
    if (buf == NULL || len > INT32_MAX)
        return -1;
    return RAND_bytes(buf, (int)len) == 1 ? 0 : -1;
}

/* ======================================================================
 * Key management
 * ====================================================================== */
EVP_PKEY *crypto_keypair_generate(void)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (ctx == NULL)
        return NULL;

    if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &key) <= 0)
        key = NULL;

    EVP_PKEY_CTX_free(ctx);
    return key;
}

int crypto_privkey_save(EVP_PKEY *key, const char *path, const char *passphrase)
{
    if (key == NULL || path == NULL)
        return -1;

    /* Create with 0600 from the start so the key is never world-readable,
     * and fchmod in case the file already existed with looser permissions. */
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        return -1;
    }

    FILE *f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        return -1;
    }

    const EVP_CIPHER *cipher = passphrase ? EVP_aes_256_cbc() : NULL;
    int ok = PEM_write_PrivateKey(f, key, cipher,
                                  (unsigned char *)passphrase,
                                  passphrase ? (int)strlen(passphrase) : 0,
                                  NULL, NULL);
    if (fclose(f) != 0)
        ok = 0;
    return ok == 1 ? 0 : -1;
}

EVP_PKEY *crypto_privkey_load(const char *path, const char *passphrase)
{
    if (path == NULL)
        return NULL;
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return NULL;

    /* With a NULL callback, OpenSSL treats the u argument as the passphrase. */
    EVP_PKEY *key = PEM_read_PrivateKey(f, NULL, NULL, (void *)passphrase);
    fclose(f);
    return key;
}

int crypto_pubkey_export(EVP_PKEY *key, uint8_t out[CRYPTO_PUBKEY_LEN])
{
    size_t len = CRYPTO_PUBKEY_LEN;
    if (key == NULL || out == NULL)
        return -1;
    if (EVP_PKEY_get_raw_public_key(key, out, &len) != 1 || len != CRYPTO_PUBKEY_LEN)
        return -1;
    return 0;
}

EVP_PKEY *crypto_pubkey_import(const uint8_t in[CRYPTO_PUBKEY_LEN])
{
    if (in == NULL)
        return NULL;
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, in, CRYPTO_PUBKEY_LEN);
}

/* Raw X25519 shared secret. Must never be used directly as an AES key. */
static int x25519_shared_secret(EVP_PKEY *my_priv, EVP_PKEY *peer_pub,
                                uint8_t *secret, size_t *secret_len)
{
    int ret = -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(my_priv, NULL);
    if (ctx == NULL)
        return -1;

    if (EVP_PKEY_derive_init(ctx) <= 0)
        goto done;
    if (EVP_PKEY_derive_set_peer(ctx, peer_pub) <= 0)
        goto done;
    if (EVP_PKEY_derive(ctx, secret, secret_len) <= 0)
        goto done;
    ret = 0;
done:
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static int hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                       const uint8_t *salt, size_t salt_len,
                       const uint8_t *info, size_t info_len,
                       uint8_t *out, size_t out_len)
{
    int ret = -1;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    if (kctx == NULL)
        goto done;

    OSSL_PARAM params[5], *p = params;
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, info_len);
    *p = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, out, out_len, params) == 1)
        ret = 0;
done:
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ret;
}

/* X25519 + HKDF with info = label \0 name1 [\0 name2].
 * NUL separators are unambiguous because names are C strings.
 * name2 may be NULL (used by login, which only binds one username). */
static int dh_kdf(EVP_PKEY *my_priv, EVP_PKEY *peer_pub, const char *label,
                  const char *name1, const char *name2,
                  uint8_t out_key[CRYPTO_KEY_LEN])
{
    int ret = -1;
    uint8_t secret[32];
    size_t secret_len = sizeof(secret);
    uint8_t *info = NULL;

    if (x25519_shared_secret(my_priv, peer_pub, secret, &secret_len) != 0)
        goto done;

    size_t l0 = strlen(label) + 1, l1 = strlen(name1);
    size_t l2 = name2 ? strlen(name2) + 1 : 0;  /* +1 for the separator before it */
    size_t info_len = l0 + l1 + l2;

    info = malloc(info_len);
    if (info == NULL)
        goto done;
    memcpy(info, label, l0);
    memcpy(info + l0, name1, l1);
    if (name2) {
        info[l0 + l1] = '\0';
        memcpy(info + l0 + l1 + 1, name2, l2 - 1);
    }

    if (hkdf_sha256(secret, secret_len,
                    (const uint8_t *)HKDF_SALT, strlen(HKDF_SALT),
                    info, info_len, out_key, CRYPTO_KEY_LEN) != 0)
        goto done;
    ret = 0;
done:
    crypto_wipe(secret, sizeof(secret));
    free(info);
    if (ret != 0)
        crypto_wipe(out_key, CRYPTO_KEY_LEN);
    return ret;
}

int crypto_derive_key(EVP_PKEY *my_priv, EVP_PKEY *peer_pub,
                      const char *name_a, const char *name_b,
                      uint8_t out_key[CRYPTO_KEY_LEN])
{
    if (!my_priv || !peer_pub || !name_a || !name_b || !out_key)
        return -1;

    /* Sort the names so Alice and Bob build the same info string. */
    const char *lo = strcmp(name_a, name_b) <= 0 ? name_a : name_b;
    const char *hi = (lo == name_a) ? name_b : name_a;
    return dh_kdf(my_priv, peer_pub, HKDF_MSG_LABEL, lo, hi, out_key);
}

/* ======================================================================
 * AES-256-GCM
 * ====================================================================== */

int crypto_encrypt(const uint8_t key[CRYPTO_KEY_LEN],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *pt, size_t pt_len,
                   uint8_t nonce_out[CRYPTO_NONCE_LEN],
                   uint8_t *ct_out,
                   uint8_t tag_out[CRYPTO_TAG_LEN])
{
    if (!key || !nonce_out || !tag_out || (pt_len && (!pt || !ct_out)) ||
        (aad_len && !aad) || pt_len > INT32_MAX || aad_len > INT32_MAX)
        return -1;

    int ret = -1, len;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1;

    /* Fresh random nonce every message. Never reuse a nonce with the same key. */
    if (crypto_random(nonce_out, CRYPTO_NONCE_LEN) != 0)
        goto done;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CRYPTO_NONCE_LEN, NULL) != 1)
        goto done;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce_out) != 1)
        goto done;

    if (aad_len && EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1)
        goto done;
    if (pt_len && EVP_EncryptUpdate(ctx, ct_out, &len, pt, (int)pt_len) != 1)
        goto done;
    if (EVP_EncryptFinal_ex(ctx, ct_out + (pt_len ? len : 0), &len) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, CRYPTO_TAG_LEN, tag_out) != 1)
        goto done;
    ret = 0;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

int crypto_decrypt(const uint8_t key[CRYPTO_KEY_LEN],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t nonce[CRYPTO_NONCE_LEN],
                   const uint8_t *ct, size_t ct_len,
                   const uint8_t tag[CRYPTO_TAG_LEN],
                   uint8_t *pt_out)
{
    if (!key || !nonce || !tag || (ct_len && (!ct || !pt_out)) ||
        (aad_len && !aad) || ct_len > INT32_MAX || aad_len > INT32_MAX)
        return -1;

    int ret = -1, len;
    uint8_t final_buf[16];
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CRYPTO_NONCE_LEN, NULL) != 1)
        goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto done;

    if (aad_len && EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1)
        goto done;
    if (ct_len && EVP_DecryptUpdate(ctx, pt_out, &len, ct, (int)ct_len) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, CRYPTO_TAG_LEN, (void *)tag) != 1)
        goto done;

    /* This is the tag check. If it fails the plaintext is attacker-controlled. */
    if (EVP_DecryptFinal_ex(ctx, final_buf, &len) != 1)
        goto done;
    ret = 0;
done:
    EVP_CIPHER_CTX_free(ctx);
    if (ret != 0 && ct_len && pt_out)
        crypto_wipe(pt_out, ct_len);  /* refuse to output anything unauthenticated */
    return ret;
}

/* ======================================================================
 * Login challenge-response: X25519 with the server key + HMAC-SHA256
 * ====================================================================== */

/* HMAC-SHA256(K_auth, challenge), where K_auth = dh_kdf(priv, pub, username).
 * Client and server get the same result from opposite halves of the keypairs. */
static int auth_mac(EVP_PKEY *priv, EVP_PKEY *pub, const char *username,
                    const uint8_t challenge[CRYPTO_CHALLENGE_LEN],
                    uint8_t out[CRYPTO_AUTH_LEN])
{
    int ret = -1;
    uint8_t k_auth[CRYPTO_KEY_LEN];
    size_t out_len = 0;

    if (dh_kdf(priv, pub, HKDF_AUTH_LABEL, username, NULL, k_auth) != 0)
        goto done;
    if (EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL,
                  k_auth, sizeof(k_auth), challenge, CRYPTO_CHALLENGE_LEN,
                  out, CRYPTO_AUTH_LEN, &out_len) == NULL ||
        out_len != CRYPTO_AUTH_LEN)
        goto done;
    ret = 0;
done:
    crypto_wipe(k_auth, sizeof(k_auth));
    return ret;
}

int crypto_auth_response(EVP_PKEY *user_priv, EVP_PKEY *server_pub,
                         const char *username,
                         const uint8_t challenge[CRYPTO_CHALLENGE_LEN],
                         uint8_t response_out[CRYPTO_AUTH_LEN])
{
    if (!user_priv || !server_pub || !username || !challenge || !response_out)
        return -1;
    if (auth_mac(user_priv, server_pub, username, challenge, response_out) != 0) {
        crypto_wipe(response_out, CRYPTO_AUTH_LEN);
        return -1;
    }
    return 0;
}

int crypto_auth_verify(EVP_PKEY *server_priv, EVP_PKEY *user_pub,
                       const char *username,
                       const uint8_t challenge[CRYPTO_CHALLENGE_LEN],
                       const uint8_t response[CRYPTO_AUTH_LEN])
{
    if (!server_priv || !user_pub || !username || !challenge || !response)
        return -1;

    uint8_t expected[CRYPTO_AUTH_LEN];
    int ret = -1;
    if (auth_mac(server_priv, user_pub, username, challenge, expected) == 0 &&
        CRYPTO_memcmp(expected, response, CRYPTO_AUTH_LEN) == 0)  /* constant-time */
        ret = 0;
    crypto_wipe(expected, sizeof(expected));
    return ret;
}

/* ======================================================================
 * Helpers
 * ====================================================================== */

void crypto_wipe(void *buf, size_t len)
{
    if (buf && len)
        OPENSSL_cleanse(buf, len);
}

void crypto_print_errors(void)
{
    ERR_print_errors_fp(stderr);
}
