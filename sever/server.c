/*
 * server.c - skeleton chat server (plaintext, in-memory, single-threaded).
 *
 * Protocol: one newline-terminated text line per TCP connection.
 *   "<sender> <recipient> <message...>"  -> stores message, replies "OK"
 *   "recentmessage <recipient>"          -> replies "<sender>: <message>" or "NO MESSAGES"
 *
 * Usage: ./server [port]      (default port 5555)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define DEFAULT_PORT  5555
#define MAX_LINE      1024
#define MAX_NAME      32
#define MAX_MSG       512
#define MAX_USERS     64

/* Most recent message per recipient. Not persistent: lost when the server exits. */
struct mailbox {
    int  used;
    char recipient[MAX_NAME];
    char sender[MAX_NAME];
    char message[MAX_MSG];
};

static struct mailbox mailboxes[MAX_USERS];

static struct mailbox *find_mailbox(const char *recipient, int create)
{
    struct mailbox *empty = NULL;
    for (int i = 0; i < MAX_USERS; i++) {
        if (mailboxes[i].used && strcmp(mailboxes[i].recipient, recipient) == 0)
            return &mailboxes[i];
        if (!mailboxes[i].used && !empty)
            empty = &mailboxes[i];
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
    printf("server listening on port %d\n", port);

    for (;;) {
        int client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0) { perror("accept"); continue; }

        char line[MAX_LINE];
        if (read_line(client_fd, line, sizeof line) > 0)
            handle_line(client_fd, line);
        else
            send_str(client_fd, "ERROR bad request\n");

        close(client_fd);
    }
}
