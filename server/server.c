/*
 * server.c - chat server with SQLite-backed users and messages.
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
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "crypto.h"
#include <sqlite3.h>

#define DEFAULT_PORT  5555
#define MAX_LINE      1024
#define MAX_NAME      32
#define MAX_MSG       512
#define MAX_HISTORY   100
#define RECV_TIMEOUT_SEC 10    /* before/during login */
#define SESSION_IDLE_SEC 600   /* logged in: drop the connection after 10 min idle */

#define SERVER_KEY_PATH    "server_private.pem"
#define SERVER_PUBKEY_PATH "server_pubkey.h"
#define DATABASE_PATH      "secure_chat.db"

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

static EVP_PKEY *server_key;   /* server's long-term X25519 keypair */

static void send_str(int fd, const char *s);

static sqlite3 *open_database(void)
{
    sqlite3 *db = NULL;
    int rc = sqlite3_open(DATABASE_PATH, &db);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not open %s: %s\n", DATABASE_PATH,
                db ? sqlite3_errmsg(db) : "SQLite initialization failed");
        if (db)
            sqlite3_close(db);
        return NULL;
    }

    rc = sqlite3_busy_timeout(db, 5000);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not configure %s: %s\n",
                DATABASE_PATH, sqlite3_errmsg(db));
        sqlite3_close(db);
        return NULL;
    }

    rc = sqlite3_exec(db, "PRAGMA foreign_keys = ON;", NULL, NULL, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not configure %s: %s\n",
                DATABASE_PATH, sqlite3_errmsg(db));
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

/* Returns 1 if found, 0 if absent, or -1 on a database error. */
static int lookup_user(sqlite3 *db, const char *username, uint8_t *pubkey)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db, "SELECT public_key FROM users WHERE username = ?;", -1,
        &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not prepare user lookup: %s\n",
                sqlite3_errmsg(db));
        return -1;
    }

    rc = sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not bind user lookup: %s\n",
                sqlite3_errmsg(db));
        if (sqlite3_finalize(stmt) != SQLITE_OK)
            fprintf(stderr, "could not finish user lookup: %s\n",
                    sqlite3_errmsg(db));
        return -1;
    }

    int found = 0;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        found = 1;
        if (pubkey) {
            const void *stored_pubkey = sqlite3_column_blob(stmt, 0);
            int stored_len = sqlite3_column_bytes(stmt, 0);
            if (!stored_pubkey || stored_len != CRYPTO_PUBKEY_LEN) {
                fprintf(stderr, "invalid public key stored for user %s\n",
                        username);
                found = -1;
            } else {
                memcpy(pubkey, stored_pubkey, CRYPTO_PUBKEY_LEN);
            }
        }
    } else if (rc != SQLITE_DONE) {
        fprintf(stderr, "could not read user lookup: %s\n",
                sqlite3_errmsg(db));
        found = -1;
    }

    rc = sqlite3_finalize(stmt);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not finish user lookup: %s\n",
                sqlite3_errmsg(db));
        return -1;
    }
    return found;
}

/* Returns 1 if inserted, 0 for an existing username, or -1 on error. */
static int insert_user(sqlite3 *db, const char *username,
                       const uint8_t *pubkey)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db, "INSERT INTO users (username, public_key) VALUES (?, ?);", -1,
        &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not prepare user registration: %s\n",
                sqlite3_errmsg(db));
        return -1;
    }

    rc = sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_blob(stmt, 2, pubkey, CRYPTO_PUBKEY_LEN,
                               SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not bind user registration: %s\n",
                sqlite3_errmsg(db));
        if (sqlite3_finalize(stmt) != SQLITE_OK)
            fprintf(stderr, "could not finish user registration: %s\n",
                    sqlite3_errmsg(db));
        return -1;
    }

    rc = sqlite3_step(stmt);
    int step_rc = rc;
    int result;
    if (rc == SQLITE_DONE) {
        result = 1;
    } else if ((rc & 0xff) == SQLITE_CONSTRAINT) {
        int extended_rc = sqlite3_extended_errcode(db);
        if (extended_rc == SQLITE_CONSTRAINT_PRIMARYKEY ||
            extended_rc == SQLITE_CONSTRAINT_UNIQUE) {
            result = 0;
        } else {
            fprintf(stderr, "could not register user: %s\n",
                    sqlite3_errmsg(db));
            result = -1;
        }
    } else {
        fprintf(stderr, "could not register user: %s\n",
                sqlite3_errmsg(db));
        result = -1;
    }

    rc = sqlite3_finalize(stmt);
    if (step_rc == SQLITE_DONE && rc != SQLITE_OK) {
        fprintf(stderr, "could not finish user registration: %s\n",
                sqlite3_errmsg(db));
        return -1;
    }
    return result;
}

static int insert_message(sqlite3 *db, const char *sender,
                          const char *recipient, const char *record)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db, "INSERT INTO messages (sender, recipient, encrypted_record)"
            " VALUES (?, ?, ?);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not prepare message insert: %s\n",
                sqlite3_errmsg(db));
        return -1;
    }

    rc = sqlite3_bind_text(stmt, 1, sender, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(stmt, 2, recipient, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(stmt, 3, record, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not bind message insert: %s\n",
                sqlite3_errmsg(db));
        if (sqlite3_finalize(stmt) != SQLITE_OK)
            fprintf(stderr, "could not finish message insert: %s\n",
                    sqlite3_errmsg(db));
        return -1;
    }

    rc = sqlite3_step(stmt);
    int step_rc = rc;
    if (rc != SQLITE_DONE)
        fprintf(stderr, "could not store message: %s\n",
                sqlite3_errmsg(db));

    rc = sqlite3_finalize(stmt);
    if (step_rc == SQLITE_DONE && rc != SQLITE_OK) {
        fprintf(stderr, "could not finish message insert: %s\n",
                sqlite3_errmsg(db));
        return -1;
    }
    return step_rc == SQLITE_DONE ? 0 : -1;
}

/* Returns 1 if found, 0 if absent, or -1 on a database error. */
static int load_recent_message(sqlite3 *db, const char *recipient,
                               char sender[MAX_NAME], char record[MAX_MSG],
                               sqlite3_int64 *sent_at)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT id, sender, encrypted_record, sent_at FROM messages"
        " WHERE recipient = ? ORDER BY sent_at DESC, id DESC LIMIT 1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not prepare message lookup: %s\n",
                sqlite3_errmsg(db));
        return -1;
    }

    rc = sqlite3_bind_text(stmt, 1, recipient, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not bind message lookup: %s\n",
                sqlite3_errmsg(db));
        if (sqlite3_finalize(stmt) != SQLITE_OK)
            fprintf(stderr, "could not finish message lookup: %s\n",
                    sqlite3_errmsg(db));
        return -1;
    }

    int result;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        sqlite3_int64 message_id = sqlite3_column_int64(stmt, 0);
        const unsigned char *stored_sender = sqlite3_column_text(stmt, 1);
        const unsigned char *stored_record = sqlite3_column_text(stmt, 2);
        int sender_len = sqlite3_column_bytes(stmt, 1);
        int record_len = sqlite3_column_bytes(stmt, 2);
        if (!stored_sender || !stored_record ||
            sender_len <= 0 || sender_len >= MAX_NAME ||
            record_len <= 0 || record_len >= MAX_MSG) {
            fprintf(stderr, "invalid message record stored for %s\n",
                    recipient);
            result = -1;
        } else {
            *sent_at = sqlite3_column_int64(stmt, 3);
            memcpy(sender, stored_sender, (size_t)sender_len);
            sender[sender_len] = '\0';
            memcpy(record, stored_record, (size_t)record_len);
            record[record_len] = '\0';

            sqlite3_stmt *update = NULL;
            rc = sqlite3_prepare_v2(
                db, "UPDATE messages SET read = 1 WHERE id = ?;", -1,
                &update, NULL);
            if (rc == SQLITE_OK) {
                rc = sqlite3_bind_int64(update, 1, message_id);
                if (rc == SQLITE_OK)
                    rc = sqlite3_step(update);
                if (rc != SQLITE_DONE)
                    fprintf(stderr, "could not mark message as read: %s\n",
                            sqlite3_errmsg(db));
            } else {
                fprintf(stderr, "could not prepare read update: %s\n",
                        sqlite3_errmsg(db));
            }
            if (update)
                sqlite3_finalize(update);
            result = rc == SQLITE_DONE ? 1 : -1;
        }
    } else if (rc == SQLITE_DONE) {
        result = 0;
    } else {
        fprintf(stderr, "could not read recent message: %s\n",
                sqlite3_errmsg(db));
        result = -1;
    }

    int step_rc = rc;
    rc = sqlite3_finalize(stmt);
    if ((step_rc == SQLITE_ROW || step_rc == SQLITE_DONE) &&
        rc != SQLITE_OK) {
        fprintf(stderr, "could not finish message lookup: %s\n",
                sqlite3_errmsg(db));
        return -1;
    }
    return result;
}

static int mark_message_read(sqlite3 *db, sqlite3_int64 message_id)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db, "UPDATE messages SET read = 1 WHERE id = ?;", -1, &stmt, NULL);
    if (rc != SQLITE_OK)
        return -1;
    rc = sqlite3_bind_int64(stmt, 1, message_id);
    if (rc == SQLITE_OK)
        rc = sqlite3_step(stmt);
    int step_ok = rc == SQLITE_DONE;
    if (sqlite3_finalize(stmt) != SQLITE_OK)
        step_ok = 0;
    return step_ok ? 0 : -1;
}

static int send_unread_messages(sqlite3 *db, int fd, const char *recipient)
{
    sqlite3_stmt *count_stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db, "SELECT COUNT(*) FROM messages WHERE recipient = ? AND read = 0;",
        -1, &count_stmt, NULL);
    if (rc != SQLITE_OK)
        return -1;
    rc = sqlite3_bind_text(count_stmt, 1, recipient, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(count_stmt);
        return -1;
    }
    rc = sqlite3_step(count_stmt);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(count_stmt);
        return -1;
    }
    int count = sqlite3_column_int(count_stmt, 0);
    sqlite3_finalize(count_stmt);

    char header[MAX_LINE];
    snprintf(header, sizeof header, "MESSAGES %d\n", count);
    send_str(fd, header);
    if (count == 0)
        return 0;

    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(
        db,
        "SELECT id, sender, encrypted_record, sent_at FROM messages"
        " WHERE recipient = ? AND read = 0"
        " ORDER BY sent_at ASC, id ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK)
        return -1;
    rc = sqlite3_bind_text(stmt, 1, recipient, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        sqlite3_int64 message_id = sqlite3_column_int64(stmt, 0);
        const unsigned char *sender = sqlite3_column_text(stmt, 1);
        const unsigned char *record = sqlite3_column_text(stmt, 2);
        sqlite3_int64 sent_at = sqlite3_column_int64(stmt, 3);
        if (!sender || !record)
            continue;
        snprintf(header, sizeof header, "MESSAGE %s %lld %s\n", sender,
                 (long long)sent_at, record);
        send_str(fd, header);
        if (mark_message_read(db, message_id) != 0) {
            sqlite3_finalize(stmt);
            return -1;
        }
    }
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -1;
    }
    return sqlite3_finalize(stmt) == SQLITE_OK ? 0 : -1;
}

static int send_last_messages(sqlite3 *db, int fd, const char *recipient,
                              int limit)
{
    typedef struct {
        sqlite3_int64 id;
        sqlite3_int64 sent_at;
        char sender[MAX_NAME];
        char record[MAX_MSG];
    } message_row;

    message_row rows[MAX_HISTORY];
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT id, sender, encrypted_record, sent_at FROM messages"
        " WHERE recipient = ? ORDER BY sent_at DESC, id DESC LIMIT ?;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK)
        return -1;
    rc = sqlite3_bind_text(stmt, 1, recipient, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int(stmt, 2, limit);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(stmt);
        return -1;
    }

    int count = 0;
    while (count < MAX_HISTORY && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *sender = sqlite3_column_text(stmt, 1);
        const unsigned char *record = sqlite3_column_text(stmt, 2);
        int sender_len = sqlite3_column_bytes(stmt, 1);
        int record_len = sqlite3_column_bytes(stmt, 2);
        if (!sender || !record ||
            sender_len <= 0 || sender_len >= MAX_NAME ||
            record_len <= 0 || record_len >= MAX_MSG) {
            sqlite3_finalize(stmt);
            return -1;
        }
        rows[count].id = sqlite3_column_int64(stmt, 0);
        rows[count].sent_at = sqlite3_column_int64(stmt, 3);
        memcpy(rows[count].sender, sender, (size_t)sender_len);
        rows[count].sender[sender_len] = '\0';
        memcpy(rows[count].record, record, (size_t)record_len);
        rows[count].record[record_len] = '\0';
        count++;
    }
    if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return -1;
    }
    if (sqlite3_finalize(stmt) != SQLITE_OK)
        return -1;

    char header[MAX_LINE];
    snprintf(header, sizeof header, "MESSAGES %d\n", count);
    send_str(fd, header);
    for (int i = count - 1; i >= 0; i--) {
        snprintf(header, sizeof header, "MESSAGE %s %lld %s\n",
                 rows[i].sender, (long long)rows[i].sent_at, rows[i].record);
        send_str(fd, header);

        sqlite3_stmt *read_stmt = NULL;
        rc = sqlite3_prepare_v2(
            db, "SELECT read FROM messages WHERE id = ?;", -1,
            &read_stmt, NULL);
        if (rc == SQLITE_OK)
            rc = sqlite3_bind_int64(read_stmt, 1, rows[i].id);
        if (rc == SQLITE_OK)
            rc = sqlite3_step(read_stmt);
        int unread = rc == SQLITE_ROW &&
                     sqlite3_column_int(read_stmt, 0) == 0;
        if (read_stmt)
            sqlite3_finalize(read_stmt);
        if (unread && mark_message_read(db, rows[i].id) != 0)
            return -1;
    }
    return 0;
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
static void handle_unauthenticated_line(sqlite3 *db, int fd, char *line)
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
        if (strlen(second) >= MAX_NAME) {
            send_str(fd, "ERROR username too long\n");
            return;
        }

        uint8_t pubkey[CRYPTO_PUBKEY_LEN];
        if (hex_to_bytes(pubkey_hex, pubkey, sizeof pubkey) != 0) {
            send_str(fd, "ERROR invalid public key format\n");
            return;
        }

        int result = insert_user(db, second, pubkey);
        if (result == 1) {
            printf("registered user: %s\n", second);
            send_str(fd, "OK\n");
        } else if (result == 0) {
            send_str(fd, "ERROR user already exists\n");
        } else {
            send_str(fd, "ERROR server error\n");
        }
        return;
    }

    send_str(fd, "ERROR not authenticated\n");
}

/*
 * One command from a logged-in user. The sender is always the user who
 * logged in on this connection, so nobody can send as someone else or
 * read someone else's messages.
 *   pubkey <username>
 *   send <recipient> <encrypted-record>
 *   recentmessage
 *   unreadmessages
 *   lastmessages <n>
 */
static void handle_session_line(sqlite3 *db, int fd, const char *username,
                                char *line)
{
    char reply[MAX_LINE];
    char *save = NULL;
    char *cmd = strtok_r(line, " ", &save);
    if (!cmd) {
        send_str(fd, "ERROR bad request\n");
        return;
    }

    if (strcmp(cmd, "recentmessage") == 0) {
        char sender[MAX_NAME];
        char record[MAX_MSG];
        sqlite3_int64 sent_at;
        int found = load_recent_message(db, username, sender, record, &sent_at);
        if (found < 0) {
            send_str(fd, "ERROR server error\n");
        } else if (found == 0) {
            snprintf(reply, sizeof reply, "NO MESSAGES\n");
            send_str(fd, reply);
        } else {
            snprintf(reply, sizeof reply, "MESSAGE %s %lld %s\n", sender,
                     (long long)sent_at, record);
            send_str(fd, reply);
        }
        return;
    }
    if (strcmp(cmd, "unreadmessages") == 0) {
        if (send_unread_messages(db, fd, username) != 0)
            send_str(fd, "ERROR server error\n");
        return;
    }
    if (strcmp(cmd, "lastmessages") == 0) {
        char *count_text = strtok_r(NULL, " ", &save);
        if (!count_text) {
            send_str(fd, "ERROR missing message count\n");
            return;
        }
        char *count_end = NULL;
        long count = strtol(count_text, &count_end, 10);
        if (count_text[0] == '\0' || *count_end != '\0' ||
            count < 1 || count > MAX_HISTORY) {
            snprintf(reply, sizeof reply,
                     "ERROR message count must be 1-%d\n", MAX_HISTORY);
            send_str(fd, reply);
            return;
        }
        if (send_last_messages(db, fd, username, (int)count) != 0)
            send_str(fd, "ERROR server error\n");
        return;
    }
    if (strcmp(cmd, "pubkey") == 0) {
        char *peer = strtok_r(NULL, " ", &save);
        uint8_t peer_pubkey[CRYPTO_PUBKEY_LEN];
        int found = peer ? lookup_user(db, peer, peer_pubkey) : 0;
        if (found == 0) {
            send_str(fd, "ERROR unknown user\n");
            return;
        }
        if (found < 0) {
            send_str(fd, "ERROR server error\n");
            return;
        }
        char pubkey_hex[CRYPTO_PUBKEY_LEN * 2 + 1];
        bytes_to_hex(peer_pubkey, sizeof peer_pubkey, pubkey_hex);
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
        int found = lookup_user(db, recipient, NULL);
        if (found == 0) {
            send_str(fd, "ERROR unknown recipient\n");
            return;
        }
        if (found < 0) {
            send_str(fd, "ERROR server error\n");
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

        if (insert_message(db, username, recipient, record) != 0) {
            send_str(fd, "ERROR server error\n");
            return;
        }
        printf("stored encrypted message: %s -> %s\n", username, recipient);
        send_str(fd, "OK\n");
        return;
    }

    send_str(fd, "ERROR unknown command\n");
}

/* Serve commands for a logged-in user until they disconnect or go idle. */
static void run_session(sqlite3 *db, int fd, const char *username)
{
    struct timeval tv = { .tv_sec = SESSION_IDLE_SEC, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    char line[MAX_LINE];
    /* The client never sends empty lines, so 0 means it disconnected. */
    while (read_line(fd, line, sizeof line) > 0) {
        handle_session_line(db, fd, username, line);
        fflush(stdout);
    }
    printf("session ended: %s\n", username);
}

/*
 * Challenge-response login. The user's public key is copied out before
 * waiting on the client.
 * Returns 0 if the user proved who they are, -1 otherwise.
 */
static int handle_auth(sqlite3 *db, int fd, const char *username)
{
    uint8_t user_pub_raw[CRYPTO_PUBKEY_LEN];
    int ret = -1;

    int found = lookup_user(db, username, user_pub_raw);
    if (found == 0) {
        send_str(fd, "ERROR unknown user\n");
        return -1;
    }
    if (found < 0) {
        send_str(fd, "ERROR server error\n");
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

/* Create the persistent schema before forking connection handlers. */
static int ensure_messages_read_column(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "PRAGMA table_info(messages);", -1,
                                &stmt, NULL);
    if (rc != SQLITE_OK)
        return -1;

    int found = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(stmt, 1);
        if (name && strcmp((const char *)name, "read") == 0) {
            found = 1;
            break;
        }
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE)
        return -1;
    if (found)
        return 0;

    char *error_message = NULL;
    rc = sqlite3_exec(
        db,
        "ALTER TABLE messages ADD COLUMN read INTEGER NOT NULL DEFAULT 0"
        " CHECK (read IN (0, 1));",
        NULL, NULL, &error_message);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not add messages.read: %s\n",
                error_message ? error_message : sqlite3_errmsg(db));
        sqlite3_free(error_message);
        return -1;
    }
    return 0;
}

static int initialize_database(void)
{
    static const char *schema =
        "PRAGMA journal_mode = WAL;"
        "CREATE TABLE IF NOT EXISTS users ("
        " username TEXT PRIMARY KEY,"
        " public_key BLOB NOT NULL,"
        " created_at INTEGER NOT NULL"
        "  DEFAULT (CAST(strftime('%s','now') AS INTEGER))"
        ");"
        "CREATE TABLE IF NOT EXISTS messages ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " sender TEXT NOT NULL REFERENCES users(username),"
        " recipient TEXT NOT NULL REFERENCES users(username),"
        " encrypted_record TEXT NOT NULL,"
        " read INTEGER NOT NULL DEFAULT 0"
        "  CHECK (read IN (0, 1)),"
        " sent_at INTEGER NOT NULL"
        "  DEFAULT (CAST(strftime('%s','now') AS INTEGER))"
        ");"
        "CREATE INDEX IF NOT EXISTS messages_sender_sent_at_idx"
        " ON messages(sender, sent_at DESC, id DESC);"
        "CREATE INDEX IF NOT EXISTS messages_recipient_sent_at_idx"
        " ON messages(recipient, sent_at DESC, id DESC);";
    sqlite3 *db = open_database();
    if (!db)
        return -1;
    char *error_message = NULL;

    int rc = sqlite3_exec(db, schema, NULL, NULL, &error_message);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not initialize %s: %s\n", DATABASE_PATH,
                error_message ? error_message : sqlite3_errmsg(db));
        sqlite3_free(error_message);
        if (sqlite3_close(db) != SQLITE_OK)
            fprintf(stderr, "could not close %s after initialization failure\n",
                    DATABASE_PATH);
        return -1;
    }

    if (ensure_messages_read_column(db) != 0) {
        if (sqlite3_close(db) != SQLITE_OK)
            fprintf(stderr, "could not close %s after migration failure\n",
                    DATABASE_PATH);
        return -1;
    }

    rc = sqlite3_close(db);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "could not close %s: SQLite error %d\n",
                DATABASE_PATH, rc);
        return -1;
    }
    return 0;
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

    if (initialize_database() != 0) {
        EVP_PKEY_free(server_key);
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

        sqlite3 *db = open_database();
        if (!db) {
            send_str(client_fd, "ERROR server error\n");
            close(client_fd);
            _exit(1);
        }

        char line[MAX_LINE];
        if (read_line(client_fd, line, sizeof line) > 0) {
            if (strncmp(line, "auth ", 5) == 0) {
                char *save = NULL;
                char *token = strtok_r(line + 5, " ", &save);
                if (token) {
                    if (strlen(token) >= MAX_NAME) {
                        send_str(client_fd, "ERROR invalid username\n");
                    } else {
                        char username[MAX_NAME];
                        snprintf(username, sizeof username, "%s", token);
                        /* Stay on this connection for every command after login. */
                        if (handle_auth(db, client_fd, username) == 0)
                            run_session(db, client_fd, username);
                    }
                } else {
                    send_str(client_fd, "ERROR bad request\n");
                }
                fflush(stdout);
                if (sqlite3_close(db) != SQLITE_OK)
                    fprintf(stderr, "could not close database connection\n");
                close(client_fd);
                _exit(0);
            }
            handle_unauthenticated_line(db, client_fd, line);
        } else {
            send_str(client_fd, "ERROR bad request\n");
        }

        fflush(stdout);
        if (sqlite3_close(db) != SQLITE_OK)
            fprintf(stderr, "could not close database connection\n");
        close(client_fd);
        _exit(0);
    }
}
