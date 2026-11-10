/*
 * crypto_test.c -- exercises every function in crypto.h.
 * Build & run: make test
 */
#include "crypto.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures = 0;

#define CHECK(cond, name)                                         \
    do {                                                          \
        if (cond) printf("  PASS  %s\n", name);                   \
        else { printf("  FAIL  %s\n", name); failures++; }        \
    } while (0)

int main(void)
{
    printf("secure-chat crypto tests\n");

    /* --- Key generation --- */
    EVP_PKEY *alice_x  = crypto_keypair_generate();
    EVP_PKEY *bob_x    = crypto_keypair_generate();
    EVP_PKEY *eve_x    = crypto_keypair_generate();
    EVP_PKEY *server_x = crypto_keypair_generate();
    CHECK(alice_x && bob_x && eve_x && server_x, "generate user + server keypairs");

    /* --- Public key export/import (what the server stores) --- */
    uint8_t alice_pub_raw[CRYPTO_PUBKEY_LEN], bob_pub_raw[CRYPTO_PUBKEY_LEN];
    CHECK(crypto_pubkey_export(alice_x, alice_pub_raw) == 0 &&
          crypto_pubkey_export(bob_x, bob_pub_raw) == 0, "export raw public keys");
    EVP_PKEY *alice_pub = crypto_pubkey_import(alice_pub_raw);
    EVP_PKEY *bob_pub   = crypto_pubkey_import(bob_pub_raw);
    CHECK(alice_pub && bob_pub, "import raw public keys");

    /* --- Key agreement: both sides get the same key --- */
    uint8_t k_alice[CRYPTO_KEY_LEN], k_bob[CRYPTO_KEY_LEN], k_eve[CRYPTO_KEY_LEN];
    int r1 = crypto_derive_key(alice_x, bob_pub, "alice", "bob", k_alice);
    int r2 = crypto_derive_key(bob_x, alice_pub, "bob", "alice", k_bob);  /* names swapped on purpose */
    CHECK(r1 == 0 && r2 == 0, "derive_key succeeds for both sides");
    CHECK(memcmp(k_alice, k_bob, CRYPTO_KEY_LEN) == 0, "alice and bob derive identical key");
    crypto_derive_key(eve_x, bob_pub, "alice", "bob", k_eve);
    CHECK(memcmp(k_alice, k_eve, CRYPTO_KEY_LEN) != 0, "third party derives a different key");

    /* --- Encrypt / decrypt --- */
    const char *msg = "hello bob, this is alice";
    const char *aad = "alice|bob|1731196800|42";
    size_t msg_len = strlen(msg), aad_len = strlen(aad);
    uint8_t nonce[CRYPTO_NONCE_LEN], tag[CRYPTO_TAG_LEN];
    uint8_t ct[256], pt[256];

    CHECK(crypto_encrypt(k_alice, (const uint8_t *)aad, aad_len,
                         (const uint8_t *)msg, msg_len, nonce, ct, tag) == 0, "encrypt");
    CHECK(memcmp(ct, msg, msg_len) != 0, "ciphertext differs from plaintext");

    memset(pt, 0, sizeof(pt));
    CHECK(crypto_decrypt(k_bob, (const uint8_t *)aad, aad_len, nonce, ct, msg_len, tag, pt) == 0 &&
          memcmp(pt, msg, msg_len) == 0, "bob decrypts alice's message");

    /* Two encryptions of the same message must use different nonces. */
    uint8_t nonce2[CRYPTO_NONCE_LEN], tag2[CRYPTO_TAG_LEN], ct2[256];
    crypto_encrypt(k_alice, (const uint8_t *)aad, aad_len,
                   (const uint8_t *)msg, msg_len, nonce2, ct2, tag2);
    CHECK(memcmp(nonce, nonce2, CRYPTO_NONCE_LEN) != 0, "fresh nonce per message");

    /* --- Tamper detection: every case must fail and output nothing --- */
    uint8_t bad[256];

    memcpy(bad, ct, msg_len); bad[0] ^= 1;
    memset(pt, 'X', sizeof(pt));
    int rc = crypto_decrypt(k_bob, (const uint8_t *)aad, aad_len, nonce, bad, msg_len, tag, pt);
    uint8_t zeros[256] = {0};
    CHECK(rc == -1 && memcmp(pt, zeros, msg_len) == 0, "tampered ciphertext rejected, output wiped");

    uint8_t bad_tag[CRYPTO_TAG_LEN];
    memcpy(bad_tag, tag, CRYPTO_TAG_LEN); bad_tag[0] ^= 1;
    CHECK(crypto_decrypt(k_bob, (const uint8_t *)aad, aad_len, nonce, ct, msg_len, bad_tag, pt) == -1,
          "tampered tag rejected");

    const char *bad_aad = "mallory|bob|1731196800|42";  /* server tries to change the sender */
    CHECK(crypto_decrypt(k_bob, (const uint8_t *)bad_aad, strlen(bad_aad), nonce, ct, msg_len, tag, pt) == -1,
          "altered AAD (sender) rejected");

    CHECK(crypto_decrypt(k_eve, (const uint8_t *)aad, aad_len, nonce, ct, msg_len, tag, pt) == -1,
          "wrong key rejected");

    /* Empty message still authenticates. */
    CHECK(crypto_encrypt(k_alice, NULL, 0, NULL, 0, nonce, NULL, tag) == 0 &&
          crypto_decrypt(k_bob, NULL, 0, nonce, NULL, 0, tag, NULL) == 0, "empty message round-trip");

    /* --- Login challenge-response (X25519 with server key + HMAC) --- */
    uint8_t server_pub_raw[CRYPTO_PUBKEY_LEN];
    crypto_pubkey_export(server_x, server_pub_raw);          /* hardcoded in the client */
    EVP_PKEY *server_pub = crypto_pubkey_import(server_pub_raw);

    uint8_t challenge[CRYPTO_CHALLENGE_LEN], resp[CRYPTO_AUTH_LEN], eve_resp[CRYPTO_AUTH_LEN];
    CHECK(crypto_random(challenge, sizeof(challenge)) == 0, "server makes random challenge");
    CHECK(crypto_auth_response(alice_x, server_pub, "alice", challenge, resp) == 0,
          "client computes login response");
    CHECK(crypto_auth_verify(server_x, alice_pub, "alice", challenge, resp) == 0,
          "server accepts alice's response");

    /* Eve knows alice's public key but not her private key. */
    crypto_auth_response(eve_x, server_pub, "alice", challenge, eve_resp);
    CHECK(crypto_auth_verify(server_x, alice_pub, "alice", challenge, eve_resp) == -1,
          "impostor without alice's private key rejected");

    CHECK(crypto_auth_verify(server_x, bob_pub, "bob", challenge, resp) == -1,
          "alice's response can't log in as bob");

    uint8_t bad_resp[CRYPTO_AUTH_LEN];
    memcpy(bad_resp, resp, sizeof(resp)); bad_resp[0] ^= 1;
    CHECK(crypto_auth_verify(server_x, alice_pub, "alice", challenge, bad_resp) == -1,
          "tampered response rejected");

    uint8_t challenge2[CRYPTO_CHALLENGE_LEN];
    crypto_random(challenge2, sizeof(challenge2));
    CHECK(crypto_auth_verify(server_x, alice_pub, "alice", challenge2, resp) == -1,
          "replayed response to a new challenge rejected");

    /* Login key must differ from a message key with the same pair of keys,
     * even if someone registers the username "server". */
    uint8_t k_msg_server[CRYPTO_KEY_LEN];
    crypto_derive_key(alice_x, server_pub, "alice", "server", k_msg_server);
    uint8_t resp_from_msgkey[CRYPTO_AUTH_LEN];
    size_t rl = 0;
    EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, k_msg_server, sizeof(k_msg_server),
              challenge, sizeof(challenge), resp_from_msgkey, sizeof(resp_from_msgkey), &rl);
    CHECK(memcmp(resp_from_msgkey, resp, CRYPTO_AUTH_LEN) != 0,
          "login key is separate from message keys");

    /* --- Private key save/load --- */
    const char *path = "test_alice_x25519.pem";
    CHECK(crypto_privkey_save(alice_x, path, "hunter2") == 0, "save private key (passphrase)");
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600, "key file has mode 0600");
    EVP_PKEY *loaded = crypto_privkey_load(path, "hunter2");
    uint8_t k_loaded[CRYPTO_KEY_LEN];
    CHECK(loaded && crypto_derive_key(loaded, bob_pub, "alice", "bob", k_loaded) == 0 &&
          memcmp(k_loaded, k_alice, CRYPTO_KEY_LEN) == 0, "loaded key derives the same shared key");
    EVP_PKEY *wrong = crypto_privkey_load(path, "wrong-pass");
    CHECK(wrong == NULL, "wrong passphrase rejected");
    unlink(path);

    /* Cleanup */
    crypto_wipe(k_alice, sizeof(k_alice));
    crypto_wipe(k_bob, sizeof(k_bob));
    EVP_PKEY_free(alice_x); EVP_PKEY_free(bob_x); EVP_PKEY_free(eve_x);
    EVP_PKEY_free(server_x); EVP_PKEY_free(server_pub);
    EVP_PKEY_free(alice_pub); EVP_PKEY_free(bob_pub);
    EVP_PKEY_free(loaded); EVP_PKEY_free(wrong);

    printf("%s (%d failure%s)\n", failures ? "FAILED" : "ALL PASSED", failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
