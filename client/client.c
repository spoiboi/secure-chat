/*
 * client.c - skeleton chat client.
 *
 * Reads lines from stdin; each line is sent to the server over its own
 * TCP connection and the server's reply is printed.
 *   UserA UserB hello there     -> send "hello there" from UserA to UserB
 *   recentmessage UserB         -> fetch the most recent message for UserB
 *
 * Usage: ./client [host] [port]      (default 127.0.0.1 5555)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define DEFAULT_HOST "127.0.0.1"
#define DEFAULT_PORT 5555
#define MAX_LINE     1024

static int connect_to_server(const char *host, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return -1; }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "invalid host address: %s\n", host);
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        perror("connect");
        close(fd);
        return -1;
    }
    return fd;
}

/* Send one request line, print the server's full reply. */
static int send_request(const char *host, int port, const char *line)
{
    int fd = connect_to_server(host, port);
    if (fd < 0) return -1;

    char out[MAX_LINE + 1];
    int len = snprintf(out, sizeof out, "%s\n", line);
    if (send(fd, out, len, 0) < 0) { perror("send"); close(fd); return -1; }

    char buf[MAX_LINE];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof buf - 1, 0)) > 0) {
        buf[n] = '\0';
        fputs(buf, stdout);
    }
    close(fd);
    return 0;
}

int main(int argc, char *argv[])
{
    const char *host = argc > 1 ? argv[1] : DEFAULT_HOST;
    int port = argc > 2 ? atoi(argv[2]) : DEFAULT_PORT;

    char line[MAX_LINE];
    printf("> ");
    fflush(stdout);
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (strcmp(line, "quit") == 0) break;
        if (line[0] != '\0')
            send_request(host, port, line);
        printf("> ");
        fflush(stdout);
    }
    return 0;
}
