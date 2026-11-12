/*
 * server.c - skeleton chat server (plaintext, in-memory).
 * Usage: ./server [port]      (default port 5555)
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
#include "crypto.h"

#define DEFAULT_PORT  5555
#define MAX_LINE      1024
#define MAX_NAME      32
#define MAX_MSG       512
#define MAX_USERS     64

/* Most recent message per recipient. Not persistent cause we are adding a database!*/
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

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    if (strlen(hex) != out_len * 2) return -1;
    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte;
        if (sscanf(hex + 2 * i, "%2x", &byte) != 1) return -1;
        out[i] = (uint8_t)byte;
    }
    return 0;
}

static struct shared_state *shared;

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
    send(fd, s, strlen(s), 0);
}

static void handle_line(int fd, char *line)
{
    char reply[MAX_LINE];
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

    if (strcmp(first, "auth") == 0) {
        char *pubkey_hex = strtok_r(NULL, " ", &save);
        if (!pubkey_hex) {
            send_str(fd, "ERROR missing public key\n");
            return;
        }
        struct user_entry *u = find_user(second);
        if (!u) {
            send_str(fd, "ERROR unknown user\n");
            return;
        }

        uint8_t client_pub[CRYPTO_PUBKEY_LEN];
        if (hex_to_bytes(pubkey_hex, client_pub, CRYPTO_PUBKEY_LEN) != 0 ||
            memcmp(client_pub, u->pubkey, CRYPTO_PUBKEY_LEN) != 0) {
            send_str(fd, "ERROR authentication failed\n");
            return;
        }

        printf("authenticated user: %s\n", u->username);
        send_str(fd, "OK\n");
        return;
    }

    if (strcmp(first, "recentmessage") == 0) {
        struct mailbox *mb = find_mailbox(second, 0);
        if (mb)
            snprintf(reply, sizeof reply, "%s: %s\n", mb->sender, mb->message);
        else
            snprintf(reply, sizeof reply, "NO MESSAGES\n");
        send_str(fd, reply);
        return;
    }

    /* Otherwise: "<sender> <recipient> <message...>" */
    char *message = save;            /* rest of the line after recipient */
    while (message && *message == ' ') message++;
    if (!message || *message == '\0') {
        send_str(fd, "ERROR empty message\n");
        return;
    }

    struct mailbox *mb = find_mailbox(second, 1);
    if (!mb) {
        send_str(fd, "ERROR server full\n");
        return;
    }
    snprintf(mb->sender, MAX_NAME, "%s", first);
    snprintf(mb->message, MAX_MSG, "%s", message);
    printf("stored: %s -> %s: %s\n", mb->sender, mb->recipient, mb->message);
    send_str(fd, "OK\n");
}

int main(int argc, char *argv[])
{
    int port = argc > 1 ? atoi(argv[1]) : DEFAULT_PORT;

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

        char line[MAX_LINE];
        if (read_line(client_fd, line, sizeof line) > 0) {
            if (sem_wait(&shared->mailbox_lock) < 0) {
                perror("sem_wait");
                close(client_fd);
                _exit(1);
            }
            handle_line(client_fd, line);
            if (sem_post(&shared->mailbox_lock) < 0)
                perror("sem_post");
        } else {
            send_str(client_fd, "ERROR bad request\n");
        }

        close(client_fd);
        _exit(0);
    }
}
