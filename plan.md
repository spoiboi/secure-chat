# E2E Encrypted CLI Chat 

A minimal chat application in C: a CLI client that sends end-to-end encrypted messages to a named recipient and shows past conversations with that recipient, and a C server running on AWS EC2.


## Crypto Overview 

Public/private keys are **never used to encrypt messages**. They are used only to let two users compute the same secret AES key without ever sending it over the network. AES-GCM then does all the actual encryption with that one shared symmetric key.

- **Asymmetric (X25519)** = a secure handshake to agree on a secret. Used once per pair of users. Uses their assymetric private/public keys and never encrypts a message.
- **Symmetric (AES-256-GCM)** = the workhorse. Encrypts and decrypts every message with the same key `K`. K is derivable from A_pub & B_priv OR B_pub & A_priv

Everything needed is available through the OpenSSL3 EVP API:
- X25519 key agreement: `EVP_PKEY_derive`
- Shared key: `EVP_KDF`
- AES-256-GCM: `EVP_aes_256_gcm`
- Random bytes: `RAND_bytes`


Possible Message record structure (all the server ever sees)
```
sender | recipient | timestamp | msg_id | nonce (12 B) | ciphertext | tag (16 B)
```
- Fresh random 12-byte nonce per message via `RAND_bytes`.
- `sender|recipient|timestamp|msg_id` should be passed to GCM as **AAD** (additional authenticated data), so the server cannot alter who a message is from or to, or reorder messages, without the tag check failing.

## Server Components (C, on EC2)
1. **Network listener** -- TCP socket (`bind`/`listen`/`accept`). Concurrency via `fork()` - a thread per connection.
2. **Message Parser** -- Reads message structure from client and saves in DB.
3. **Authentication** -- without it, anyone could fetch anyone's ciphertext or claim a username.
   - First-come username registration; keys can never be overwritten.
   - Challenge-response login (no signatures, one X25519 keypair per user):
     - The server has its own X25519 keypair; its public key is hardcoded in the client.
     - Server sends a random 32-byte challenge.
     - Client replies `HMAC-SHA256(K_auth, challenge)` where `K_auth = HKDF(X25519(user_priv, server_pub), username)`.
     - Server computes the same `K_auth` from `server_priv` + the user's stored pubkey and compares (constant-time).
     - Tradeoff: if the server's private key leaks, an attacker can log in as anyone (fetch ciphertext / metadata), but still cannot read or forge messages.
4. **Storage** -- SQLite
   - `users(username, pubkey)`
   - `messages(id, sender, recipient, cyphertext, tag)`
5. **Deployment**
   - Setup EC2 security properly



## Client Components (C, CLI)

1. **Front end CLI Commands**
   ```
   newuser <name>             # user registers keys and username
   chat send bob "hello"      # encrypt + send
   chat history bob           # fetch + decrypt + print conversation
   ```
2. **Key management** — generate the keypair; save the private key to a file with mode `0600` (optionally passphrase-protected??). Keep a local cache of peers' public keys?
3. **Crypto module** (own `.c` files)
   - `derive_key(my_priv, peer_pub, names) → 32-byte key`
   - `encrypt(key, aad, pt) → nonce | ct | tag`
   - `decrypt(...)` — **refuses to output anything if the tag check fails**
4. **Network module** — same framing helpers as the server (share one `protocol.c` / `protocol.h`), plus connect, auth handshake, and request/response calls.
5. **Display** — sort fetched messages (last n messages, maybe user specified), decrypt each, print with timestamp and sender.

## General Plan
- Decide on final message spec
- Make a crypto module that can generate key pairs, calculate a shared key, etc.
- Basic networking, client can send plaintext to server to other client
- Implement encryption into networking / full server
- Client features
- Maybe add login challenge for authetication?
- Deploy?
