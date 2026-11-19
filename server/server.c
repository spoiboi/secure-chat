/*
 * server.c - skeleton chat server (plaintext, in-memory).
 * Usage: ./server_app [port]      (default port 5555)
 *        ./server_app keygen      create server_private.pem if missing and
 *                                 write its public key to server_pubkey.h
 *
 * Set SERVER_KEY_PASSPHRASE to encrypt the server's private key file.
 *
 * Login (one connection):
 *   C: auth <username>
 *   S: CHALLENGE <64 hex chars>           (fresh random bytes every time)
 *   C: <64 hex chars>                     (crypto_auth_response)
 *   S: OK | ERROR authentication failed   (crypto_auth_verify)
 * After OK the connection stays open and carries every later command, one
 * reply line per request line, always on behalf of the logged-in user:
 *   pubkey <username>               -> PUBKEY <public-key-hex> | ERROR ...
 *   send <recipient> <record>       -> OK | ERROR ...
 *   recentmessage                   -> MESSAGE <sender> <record> | NO MESSAGES
 * Without logging in, a connection may only run "newuser <name> <pubkey_hex>".
 */

#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <semaphore.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "crypto.h"

#define DEFAULT_PORT  5555
#define MAX_LINE      1024
#define MAX_NAME      32
#define MAX_MSG       512
#define MAX_USERS     64
#define RECV_TIMEOUT_SEC 10    /* before/during login */
#define SESSION_IDLE_SEC 600   /* logged in: drop the connection after 10 min idle */

#define SERVER_KEY_PATH    "server_private.pem"
#define SERVER_PUBKEY_PATH "server_pubkey.h"

/* Most recent message per recipient. Not persistent because we are adding a database! */
struct mailbox {
    int  used;
    char recipient[MAX_NAME];
    char sender[MAX_NAME];
    char message[MAX_MSG];
};

struct user_entry {
    int used;
    char username[MAX_NAME];
    uint8_t pubkey[CRYPTO_PUBKEY_LEN];
};

/* semaphore is used here as protection since we haven't a DB*/
struct shared_state {
    sem_t mailbox_lock;
    struct mailbox mailboxes[MAX_USERS];
    struct user_entry users[MAX_USERS];
};

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Strict: exactly out_len*2 hex digits, nothing else. */
static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    if (strlen(hex) != out_len * 2) return -1;
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* out must hold len*2 + 1 bytes. */
static void bytes_to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static struct shared_state *shared;
static EVP_PKEY *server_key;   /* server's long-term X25519 keypair */

static struct user_entry *find_user(const char *username)
{
    for (int i = 0; i < MAX_USERS; i++) {
        if (shared->users[i].used &&
            strcmp(shared->users[i].username, username) == 0)
            return &shared->users[i];
    }
    return NULL;
}

static struct mailbox *find_mailbox(const char *recipient, int create)
{
    struct mailbox *empty = NULL;
    for (int i = 0; i < MAX_USERS; i++) {
        if (shared->mailboxes[i].used &&
            strcmp(shared->mailboxes[i].recipient, recipient) == 0)
            return &shared->mailboxes[i];
        if (!shared->mailboxes[i].used && !empty)
            empty = &shared->mailboxes[i];
    }
    if (create && empty) {
        empty->used = 1;
        snprintf(empty->recipient, MAX_NAME, "%s", recipient);
        return empty;
    }
    return NULL;
}

/* Read up to '\n' (or EOF). Returns length, or -1 on error. */
static int read_line(int fd, char *buf, size_t size)
{
    size_t len = 0;
    while (len < size - 1) {
        char c;
        ssize_t n = recv(fd, &c, 1, 0);
        if (n < 0) return -1;
        if (n == 0 || c == '\n') break;
        if (c != '\r') buf[len++] = c;
    }
    buf[len] = '\0';
    return (int)len;
}

static void send_str(int fd, const char *s)
{
    /* MSG_NOSIGNAL: a client that hung up shouldn't kill us with SIGPIPE. */
    send(fd, s, strlen(s), MSG_NOSIGNAL);
}

/* Before login, the only command allowed is registration. */
static void handle_unauthenticated_line(int fd, char *line)
{
    char *save = NULL;
    char *first = strtok_r(line, " ", &save);
    char *second = strtok_r(NULL, " ", &save);
    if (!first || !second) {
        send_str(fd, "ERROR bad request\n");
        return;
    }

    if (strcmp(first, "newuser") == 0) {
        char *pubkey_hex = strtok_r(NULL, " ", &save);
        if (!pubkey_hex) {
            send_str(fd, "ERROR missing public key\n");
            return;
        }
        if (find_user(second) != NULL) {
            send_str(fd, "ERROR user already exists\n");
            return;
        }
        
        /* Find an empty user slot */
        struct user_entry *u = NULL;
        for (int i = 0; i < MAX_USERS; i++) {
            if (!shared->users[i].used) {
                u = &shared->users[i];
                break;
            }
        }
        if (!u) {
            send_str(fd, "ERROR user table full\n");
            return;
        }

        if (hex_to_bytes(pubkey_hex, u->pubkey, CRYPTO_PUBKEY_LEN) != 0) {
            send_str(fd, "ERROR invalid public key format\n");
            return;
        }

        u->used = 1;
        snprintf(u->username, MAX_NAME, "%s", second);
        printf("registered user: %s\n", u->username);
        send_str(fd, "OK\n");
        return;
    }

    send_str(fd, "ERROR not authenticated\n");
}

/*
 * One command from a logged-in user. The sender is always the user who
 * logged in on this connection, so nobody can send as someone else or
 * read someone else's mailbox.
 *   pubkey <username>
 *   send <recipient> <encrypted-record>
 *   recentmessage
 */
static void handle_session_line(int fd, const char *username, char *line)
{
    char reply[MAX_LINE];
    char *save = NULL;
    char *cmd = strtok_r(line, " ", &save);
    if (!cmd) {
        send_str(fd, "ERROR bad request\n");
        return;
    }

    if (strcmp(cmd, "recentmessage") == 0) {
        struct mailbox *mb = find_mailbox(username, 0);
        if (mb)
            snprintf(reply, sizeof reply, "MESSAGE %s %s\n", mb->sender, mb->message);
        else
            snprintf(reply, sizeof reply, "NO MESSAGES\n");
        send_str(fd, reply);
        return;
    }

    if (strcmp(cmd, "pubkey") == 0) {
        char *peer = strtok_r(NULL, " ", &save);
        struct user_entry *u = peer ? find_user(peer) : NULL;
        if (!u) {
            send_str(fd, "ERROR unknown user\n");
            return;
        }
        char pubkey_hex[CRYPTO_PUBKEY_LEN * 2 + 1];
        bytes_to_hex(u->pubkey, sizeof u->pubkey, pubkey_hex);
        snprintf(reply, sizeof reply, "PUBKEY %s\n", pubkey_hex);
        send_str(fd, reply);
        return;
    }

    if (strcmp(cmd, "send") == 0) {
        char *recipient = strtok_r(NULL, " ", &save);
        if (!recipient) {
            send_str(fd, "ERROR missing recipient\n");
            return;
        }
        if (!find_user(recipient)) {
            send_str(fd, "ERROR unknown recipient\n");
            return;
        }
        char *record = save;        /* rest of the line after recipient */
        while (record && *record == ' ') record++;
        if (!record || *record == '\0') {
            send_str(fd, "ERROR empty message\n");
            return;
        }
        if (strlen(record) >= MAX_MSG) {
            send_str(fd, "ERROR message too long\n");
            return;
        }

        struct mailbox *mb = find_mailbox(recipient, 1);
        if (!mb) {
            send_str(fd, "ERROR server full\n");
            return;
        }
        snprintf(mb->sender, MAX_NAME, "%s", username);
        snprintf(mb->message, MAX_MSG, "%s", record);
        printf("stored encrypted message: %s -> %s\n", mb->sender, mb->recipient);
        send_str(fd, "OK\n");
        return;
    }

    send_str(fd, "ERROR unknown command\n");
}

/* Serve commands for a logged-in user until they disconnect or go idle. */
static void run_session(int fd, const char *username)
{
    struct timeval tv = { .tv_sec = SESSION_IDLE_SEC, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    char line[MAX_LINE];
    /* The client never sends empty lines, so 0 means it disconnected. */
    while (read_line(fd, line, sizeof line) > 0) {
        if (sem_wait(&shared->mailbox_lock) < 0) {
            perror("sem_wait");
            send_str(fd, "ERROR server error\n");
            break;
        }
        handle_session_line(fd, username, line);
        if (sem_post(&shared->mailbox_lock) < 0)
            perror("sem_post");
        fflush(stdout);
    }
    printf("session ended: %s\n", username);
}

/*
 * Challenge-response login. The shared-state lock is held only while the
 * user's public key is copied out, not while waiting on the client.
 * Returns 0 if the user proved who they are, -1 otherwise.
 */
static int handle_auth(int fd, const char *username)
{
    uint8_t user_pub_raw[CRYPTO_PUBKEY_LEN];
    int found = 0;
    int ret = -1;

    if (sem_wait(&shared->mailbox_lock) < 0) {
        perror("sem_wait");
        send_str(fd, "ERROR server error\n");
        return -1;
    }
    struct user_entry *u = find_user(username);
    if (u) {
        memcpy(user_pub_raw, u->pubkey, sizeof user_pub_raw);
        found = 1;
    }
    if (sem_post(&shared->mailbox_lock) < 0)
        perror("sem_post");

    if (!found) {
        send_str(fd, "ERROR unknown user\n");
        return -1;
    }

    EVP_PKEY *user_pub = crypto_pubkey_import(user_pub_raw);
    if (!user_pub) {
        send_str(fd, "ERROR server error\n");
        return -1;
    }

    uint8_t challenge[CRYPTO_CHALLENGE_LEN];
    if (crypto_random(challenge, sizeof challenge) != 0) {
        send_str(fd, "ERROR server error\n");
        EVP_PKEY_free(user_pub);
        return -1;
    }

    char challenge_hex[CRYPTO_CHALLENGE_LEN * 2 + 1];
    bytes_to_hex(challenge, sizeof challenge, challenge_hex);
    char line[MAX_LINE];
    snprintf(line, sizeof line, "CHALLENGE %s\n", challenge_hex);
    send_str(fd, line);

    uint8_t response[CRYPTO_AUTH_LEN];
    if (read_line(fd, line, sizeof line) <= 0 ||
        hex_to_bytes(line, response, sizeof response) != 0 ||
        crypto_auth_verify(server_key, user_pub, username,
                           challenge, response) != 0) {
        printf("authentication failed: %s\n", username);
        send_str(fd, "ERROR authentication failed\n");
    } else {
        printf("authenticated user: %s\n", username);
        send_str(fd, "OK\n");
        ret = 0;
    }

    EVP_PKEY_free(user_pub);
    return ret;
}

/* Write the server's public key as a C header the client compiles in. */
static int write_pubkey_header(EVP_PKEY *key, const char *path)
{
    uint8_t pub[CRYPTO_PUBKEY_LEN];
    if (crypto_pubkey_export(key, pub) != 0) return -1;
    char pub_hex[CRYPTO_PUBKEY_LEN * 2 + 1];
    bytes_to_hex(pub, sizeof pub, pub_hex);

    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return -1; }
    fprintf(f,
            "/* Generated by `./server_app keygen` from " SERVER_KEY_PATH ". Do not edit. */\n"
            "#ifndef SERVER_PUBKEY_H\n"
            "#define SERVER_PUBKEY_H\n"
            "#define SERVER_PUBKEY_HEX \"%s\"\n"
            "#endif\n", pub_hex);
    if (fclose(f) != 0) { perror(path); return -1; }
    printf("server public key: %s (written to %s)\n", pub_hex, path);
    return 0;
}

/* Load the server key; with create set, generate and save it if missing. */
static EVP_PKEY *load_server_key(int create)
{
    const char *passphrase = getenv("SERVER_KEY_PASSPHRASE");
    if (passphrase && passphrase[0] == '\0') passphrase = NULL;

    if (access(SERVER_KEY_PATH, F_OK) == 0) {
        EVP_PKEY *key = crypto_privkey_load(SERVER_KEY_PATH, passphrase);
        if (!key)
            fprintf(stderr, "could not load %s (wrong SERVER_KEY_PASSPHRASE?)\n",
                    SERVER_KEY_PATH);
        return key;
    }
    if (!create) {
        fprintf(stderr, "%s not found; run `./server_app keygen` (or `make`) first\n",
                SERVER_KEY_PATH);
        return NULL;
    }

    EVP_PKEY *key = crypto_keypair_generate();
    if (!key || crypto_privkey_save(key, SERVER_KEY_PATH, passphrase) != 0) {
        fprintf(stderr, "failed to create %s\n", SERVER_KEY_PATH);
        EVP_PKEY_free(key);
        return NULL;
    }
    printf("created %s\n", SERVER_KEY_PATH);
    return key;
}

int main(int argc, char *argv[])
{
    if (argc > 1 && strcmp(argv[1], "keygen") == 0) {
        EVP_PKEY *key = load_server_key(1);
        if (!key) return 1;
        int rc = write_pubkey_header(key, SERVER_PUBKEY_PATH);
        EVP_PKEY_free(key);
        return rc == 0 ? 0 : 1;
    }

    int port = argc > 1 ? atoi(argv[1]) : DEFAULT_PORT;

    server_key = load_server_key(0);
    if (!server_key) return 1;

    shared = mmap(NULL, sizeof *shared, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) { perror("mmap"); return 1; }
    memset(shared, 0, sizeof *shared);
    if (sem_init(&shared->mailbox_lock, 1, 1) < 0) {
        perror("sem_init");
        munmap(shared, sizeof *shared);
        return 1;
    }

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return 1; }

    int yes = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof addr) < 0) { perror("bind"); return 1; }
    if (listen(listen_fd, 16) < 0) { perror("listen"); return 1; }
    signal(SIGCHLD, SIG_IGN);
    printf("server listening on port %d\n", port);
    fflush(stdout);

    for (;;) {
        int client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            continue;
        }

        pid_t child = fork();
        if (child < 0) {
            perror("fork");
            close(client_fd);
            continue;
        }
        if (child > 0) {
            close(client_fd);
            continue;
        }

        close(listen_fd);

        /* Don't let a silent client hold this process forever. */
        struct timeval tv = { .tv_sec = RECV_TIMEOUT_SEC, .tv_usec = 0 };
        setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

        char line[MAX_LINE];
        if (read_line(client_fd, line, sizeof line) > 0) {
            if (strncmp(line, "auth ", 5) == 0) {
                char *save = NULL;
                char *token = strtok_r(line + 5, " ", &save);
                if (token) {
                    char username[MAX_NAME];
                    snprintf(username, sizeof username, "%s", token);
                    /* Stay on this connection for every command after login. */
                    if (handle_auth(client_fd, username) == 0)
                        run_session(client_fd, username);
                } else {
                    send_str(client_fd, "ERROR bad request\n");
                }
                fflush(stdout);
                close(client_fd);
                _exit(0);
            }
            if (sem_wait(&shared->mailbox_lock) < 0) {
                perror("sem_wait");
                close(client_fd);
                _exit(1);
            }
            handle_unauthenticated_line(client_fd, line);
            if (sem_post(&shared->mailbox_lock) < 0)
                perror("sem_post");
        } else {
            send_str(client_fd, "ERROR bad request\n");
        }

        fflush(stdout);
        close(client_fd);
        _exit(0);
    }
}
