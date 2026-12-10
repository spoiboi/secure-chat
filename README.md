# Secure Chat
CSCE 443 Final Project | Cybersecurity: Big Data & Cloud Technologies | Noah Bearden, Owen Addison, Zoe Kerchal

## Description
This is a simple end-to-end (E2E) encrypted chat application written in C and targeting Linux. Clients coordinate with a server to send messages and fetch new messages. Users can register simple accounts, authenticate, send messages to other authenticated users, and view and filter their received messages. 

For local development or testing, we recommend compiling the client and server directly and running the binaries on a Linux environment. All cryptographic operations in this application use the OpenSSL 3 package for elementary operations, viewable in `crypto.h/.c`.
## Overview
### Cryptography 
Each user has an X25519 key pair. HKDF-
SHA256 is used in conjunction with this pair to derive symmetric message keys for the AES-256-GCM encryption protocol. HMAC-SHA256 is used for generating login challenges to authenticate users. Our exact usage of these is defined in `crypto.c` and `crypto.h`.
### Server
The server is a persistent process with a simple database to store registered users and their public keys, as well as message metadata and ciphertext. The server has its own public and private key in order to generate logon challenges to authenticate users. This public key is directly compiled into all clients for simplicity. The server cannot access or otherwise derive the private keys of users; it therefore cannot decrypt any ciphertext it stores.

The server communicates with the client using tcp sockets, with each connection having its own dedicated process.
### Client
Clients are processes meant to run by users of this service. It provides a simple command line interface to register an account, authenticate, send messages, and view received messages. There is simple message filtering, such as specifying a batch size of messages. There are no chat types supported beyond user-user (no group chats).


## How to Run
### Local Use
This project requires the OpenSSL 3 library to be installed on your linux device. [**Please ensure it is installed as a prerequisite.**](https://www.51dbapi.com/en/examples/openssl.html)

To compile a client and server for local use, in the root of the project:
```bash
make all
```
This will compile the shared crypto library, as well as compile and link the executable `server_app` and  `client_app`, as well as setup some server configuration. 

The server should be started first:
```bash
./server_app
```

In separate terminal session, run one or more clients:
```bash
./client_app
```

As this is a new installation, please create new users before sending messages.

To cleanup:
```bash
make clean
```

---

### Live Deployment (AWS Academy)

A live instance of the server runs on an AWS EC2 instance provisioned through AWS Academy. The instance runs `<Ubuntu/Amazon Linux>` and was set up by cloning this repository, installing OpenSSL 3 and SQLite, and running `make all` on it. This generates the server's key pair and compiles a client that already has the matching server public key. To run the deployed environment, please see the **IP allowlist** item found in this section's **Limitations** list.

The server listens on TCP port 5555 by default. The instance's security group allows inbound traffic on this port, along with SSH for administration. The server is started on the instance with:
```bash
./server_app
```

To use the live deployment, SSH into the instance and run the client that was compiled alongside the server:
```bash
./client_app <host> 5555
```
The client accepts the server's host and port as optional arguments, and defaults to `127.0.0.1 5555` when run on the instance itself. From there, register a new user or log in to an existing one, just as you would locally.

**Limitations**
- **Availability:** AWS Academy lab sessions are time limited. The instance stops when a session ends, so the server is only reachable while a lab session is active and the server process is running.
- **Changing address:** The instance has no Elastic IP. Its public IP may change each time the lab restarts, so the host used to connect must be updated.
- **Client compatibility:** As noted under Disambiguation, only clients compiled against the live server's public key can authenticate with it. Clients you compile yourself will not work with this deployment.
- **No TLS:** Traffic runs over plain TCP. Message bodies are encrypted end to end, but metadata such as usernames and commands is visible in transit.
- **IP allowlist:** The instance's security group only allows connections from approved IP addresses. Restricting access by IP keeps automated scanners and outside users from exhausting it with registrations or connection attempts. As a result, you can only connect from an approved address. If you'd like access to the deployed environment, please contact [Zoe Kerchal](mailto:zkerchal2@huskers.unl.edu).

---

## Disambiguation
- Please note that the server's public key is compiled directly into the client. This means that a client can only secure a connection with its corresponding instance of the server. You will *not* be able to connect to the main live deployment with your own compiled client.

- Passwords for user authentication are not shared with the server, including in a hashed form. They are used locally to verify read access to the user's private key file.
