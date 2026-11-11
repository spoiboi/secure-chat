CC      = gcc
CFLAGS  = -Wall -Wextra -O2
LDLIBS  = -lcrypto

.PHONY: all test clean

all: crypto.o server client_app

server: server/server.c
	$(CC) $(CFLAGS) server/server.c -o server_app

client_app: client/client.c
	$(CC) $(CFLAGS) client/client.c -o client_app

crypto.o: crypto.c crypto.h
	$(CC) $(CFLAGS) -c crypto.c -o crypto.o

crypto_test: crypto_test.c crypto.o
	$(CC) $(CFLAGS) crypto_test.c crypto.o -o crypto_test $(LDLIBS)

test: crypto_test
	./crypto_test

clean:
	rm -f crypto.o crypto_test test_*.pem server_app client_app
