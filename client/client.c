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
#include "crypto.h"

#define DEFAULT_HOST "127.0.0.1"
#define DEFAULT_PORT 5555
#define MAX_LINE     1024
#define MAX_USERNAME 31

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
    if (n < 0) {
        perror("recv");
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int valid_username(const char *username)
{
    if (username == NULL)
        return 0;

    size_t len = strlen(username);
    if (len == 0 || len > MAX_USERNAME)
        return 0;

    for (size_t i = 0; i < len; i++) {
        char c = username[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

static int create_keypair(const char *private_key_path, const char *passphrase,
                          uint8_t public_key[CRYPTO_PUBKEY_LEN])
{
    EVP_PKEY *keypair = crypto_keypair_generate();
    if (!keypair) {
        fprintf(stderr, "Failed to generate keypair\n");
        return -1;
    }

    if (crypto_privkey_save(keypair, private_key_path, passphrase) != 0) {
        fprintf(stderr, "Failed to save private key\n");
        EVP_PKEY_free(keypair);
        return -1;
    }

    if (crypto_pubkey_export(keypair, public_key) != 0) {
        fprintf(stderr, "Failed to export public key\n");
        remove(private_key_path);
        EVP_PKEY_free(keypair);
        return -1;
    }

    EVP_PKEY_free(keypair);
    return 0;
}

int create_user(const char *host, int port, const char *username, const char *passphrase)
{
    if (!valid_username(username)) {
        fprintf(stderr, "Username must be 1-%d characters: letters, digits, _ or -\n",
                MAX_USERNAME);
        return -1;
    }
    if (passphrase == NULL || passphrase[0] == '\0') {
        fprintf(stderr, "A non-empty passphrase is required\n");
        return -1;
    }

    char private_key_path[64];
    snprintf(private_key_path, sizeof private_key_path, "user_%s_private.pem", username);
    uint8_t public_key[CRYPTO_PUBKEY_LEN];
    if (access(private_key_path, F_OK) == 0) {
        EVP_PKEY *keypair = crypto_privkey_load(private_key_path, passphrase);
        if (keypair == NULL) {
            fprintf(stderr, "Could not load the existing private key; check its passphrase\n");
            return -1;
        }
        int rc = crypto_pubkey_export(keypair, public_key);
        EVP_PKEY_free(keypair);
        if (rc != 0) {
            fprintf(stderr, "Failed to export existing public key\n");
            return -1;
        }
    } else if (create_keypair(private_key_path, passphrase, public_key) != 0) {
        return -1;
    }

    static const char hex[] = "0123456789abcdef";
    char public_key_hex[CRYPTO_PUBKEY_LEN * 2 + 1];
    for (size_t i = 0; i < sizeof public_key; i++) {
        public_key_hex[i * 2] = hex[public_key[i] >> 4];
        public_key_hex[i * 2 + 1] = hex[public_key[i] & 0x0f];
    }
    public_key_hex[sizeof public_key_hex - 1] = '\0';

    char line[MAX_LINE];
    int len = snprintf(line, sizeof line, "newuser %s %s", username, public_key_hex);
    if (len < 0 || (size_t)len >= sizeof line) {
        fprintf(stderr, "Registration request is too large\n");
        return -1;
    }

    return send_request(host, port, line);
}

int authenticate(const char *host, int port, const char *username, const char *password)
{
    if (!valid_username(username)) {
        return -1;
    }

    /* 1. Verify passphrase by unlocking the local private key */
    char private_key_path[64];
    snprintf(private_key_path, sizeof private_key_path, "user_%s_private.pem", username);
    
    EVP_PKEY *keypair = crypto_privkey_load(private_key_path, password);
    if (keypair == NULL) {
        fprintf(stderr, "Invalid passphrase or missing local key file (%s)\n", private_key_path);
        return -1;
    }

    /* 2. Export the public key and hex-encode it */
    uint8_t public_key[CRYPTO_PUBKEY_LEN];
    if (crypto_pubkey_export(keypair, public_key) != 0) {
        EVP_PKEY_free(keypair);
        return -1;
    }
    EVP_PKEY_free(keypair);

    static const char hex[] = "0123456789abcdef";
    char public_key_hex[CRYPTO_PUBKEY_LEN * 2 + 1];
    for (size_t i = 0; i < sizeof public_key; i++) {
        public_key_hex[i * 2] = hex[public_key[i] >> 4];
        public_key_hex[i * 2 + 1] = hex[public_key[i] & 0x0f];
    }
    public_key_hex[sizeof public_key_hex - 1] = '\0';

    /* 3. Send "auth <username> <pubkey_hex>" and check for "OK" from server */
    int fd = connect_to_server(host, port);
    if (fd < 0) return -1;

    char out[MAX_LINE];
    int len = snprintf(out, sizeof out, "auth %s %s\n", username, public_key_hex);
    if (send(fd, out, len, 0) < 0) {
        perror("send");
        close(fd);
        return -1;
    }

    char reply[MAX_LINE];
    ssize_t n = recv(fd, reply, sizeof reply - 1, 0);
    close(fd);
    if (n <= 0) return -1;

    reply[n] = '\0';
    fputs(reply, stdout);

    /* Only succeed if server replied "OK" */
    return (strncmp(reply, "OK", 2) == 0) ? 0 : -1;
}

int main(int argc, char *argv[])
{
    const char *host = argc > 1 ? argv[1] : DEFAULT_HOST;
    int port = argc > 2 ? atoi(argv[2]) : DEFAULT_PORT;
    printf("1: Create a new user\n");
    printf("2: Authenticate an existing user\n");
    printf("Choose an option (1 or 2): ");

    char choice_input[16];
    if (!fgets(choice_input, sizeof choice_input, stdin)) {
        fprintf(stderr, "Failed to read choice. Exiting.\n");
        return 1;
    }
    choice_input[strcspn(choice_input, "\r\n")] = '\0';

    int choice;
    if (strcmp(choice_input, "1") == 0) {
        choice = 1;
    } else if (strcmp(choice_input, "2") == 0) {
        choice = 2;
    } else {
        fprintf(stderr, "Invalid choice. Exiting.\n");
        return 1;
    }

    if (choice == 1) {
        char username[64], passphrase[64];
        printf("Enter new username: ");
        if (!fgets(username, sizeof username, stdin)) {
            fprintf(stderr, "Failed to read username.\n");
            return 1;
        }
        username[strcspn(username, "\r\n")] = '\0';
        printf("Passphrase for local private key: ");
        if (!fgets(passphrase, sizeof passphrase, stdin)) {
            fprintf(stderr, "Failed to read passphrase.\n");
            return 1;
        }
        passphrase[strcspn(passphrase, "\r\n")] = '\0';
        if (create_user(host, port, username, passphrase) == 0) {
            printf("Registration request sent; server-side registration is not implemented yet.\n");
        } else {
            printf("Failed to send registration request.\n");
            return 1;
        }
    }
    else if (choice == 2) {
        while (1) {
            char username[64], password[64];
            printf("Username: ");
            if (!fgets(username, sizeof username, stdin)) break;
            username[strcspn(username, "\r\n")] = '\0';
            printf("Password: ");
            if (!fgets(password, sizeof password, stdin)) break;
            password[strcspn(password, "\r\n")] = '\0';
            if (authenticate(host, port, username, password) == 0) {
                printf("Authentication successful!\n");
                break;
            } else {
                printf("Authentication failed. Try again.\n");
            }
        }
    }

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
