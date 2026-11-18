CC      = gcc
CFLAGS  = -Wall -Wextra -O2
LDLIBS  = -lcrypto

.PHONY: all test clean

all: crypto.o server_app client_app

server_app: server/server.c crypto.o
	$(CC) $(CFLAGS) -I. server/server.c crypto.o -o server_app $(LDLIBS)

# The server's public key is compiled into the client. `keygen` creates
# server_private.pem if it doesn't exist yet (it never overwrites it) and
# writes the matching public key to server_pubkey.h.
server_pubkey.h: | server_app
	./server_app keygen

client_app: client/client.c crypto.o server_pubkey.h
	$(CC) $(CFLAGS) -I. client/client.c crypto.o -o client_app $(LDLIBS)

crypto.o: crypto.c crypto.h
	$(CC) $(CFLAGS) -c crypto.c -o crypto.o

crypto_test: crypto_test.c crypto.o
	$(CC) $(CFLAGS) crypto_test.c crypto.o -o crypto_test $(LDLIBS)

test: crypto_test
	./crypto_test

clean:
	rm -f crypto.o crypto_test test_*.pem server_app client_app server_pubkey.h
