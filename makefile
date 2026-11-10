CC      = gcc
CFLAGS  = -Wall -Wextra -O2
LDLIBS  = -lcrypto

.PHONY: all test clean

all: crypto.o

crypto.o: crypto.c crypto.h
	$(CC) $(CFLAGS) -c crypto.c -o crypto.o

crypto_test: crypto_test.c crypto.o
	$(CC) $(CFLAGS) crypto_test.c crypto.o -o crypto_test $(LDLIBS)

test: crypto_test
	./crypto_test

clean:
	rm -f crypto.o crypto_test test_*.pem
