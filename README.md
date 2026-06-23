# QUIC SOCKS5 Server

A SOCKS5 proxy server running over [QUIC](https://datatracker.ietf.org/doc/rfc9000/) with
multi-user authentication and end-to-end AES-256-GCM stream encryption.

Built with [quic-go](https://github.com/quic-go/quic-go).

---

## Features

- **QUIC transport** — multiplexed streams, low latency, built-in TLS 1.3.
- **SOCKS5 CONNECT** — IPv4 / IPv6 / domain targets (RFC 1928).
- **Multi-user auth** — username/password method (RFC 1929), users loaded from a file.
- **Two-layer encryption** — a bootstrap key encrypts the SOCKS5 handshake, then the
  stream is re-keyed with the user's own password after successful authentication.
- **Self-signed TLS** — a fresh RSA-2048 cert is generated on startup.

---

## Project Structure

```
.
├── server.go     # Server entry point and SOCKS5/QUIC handling
├── users.txt     # Username:password list, one per line
├── go.mod        # Go module definition
└── go.sum
```

---

## How to Run

### Requirements

- Go **1.25+**
- A reachable UDP port (default `:8443`)

### 1. Install dependencies

```bash
go mod tidy
```

### 2. Configure users

Edit `users.txt` (see the section below).

### 3. Start the server

```bash
go run server.go
```

On startup you should see logs like:

```
SOCKS5 over QUIC server with multi‑user auth listening on :8443
Bootstrap password: bootstrap-secret
Users loaded from: users.txt
```

To build a static binary:

```bash
go build -o quic-socks5 server.go
./quic-socks5
```

The listen address can be changed in `main()`:

```go
server, err := NewSOCKS5Server("0.0.0.0:8443", usersFile, bootstrapPassword)
```

Make sure your firewall / cloud security group allows **UDP** traffic to that port
(QUIC runs over UDP, not TCP).

---

## Configuration

All configuration lives in two places: `users.txt` and the top of `main()`.

### 1. User passwords — `users.txt`

One `username:password` pair per line. Lines that are blank or don't contain a `:`
are ignored.

```
alice:alice123
bob:bob456
charlie:charlie789
```

To add / remove / change a user, edit this file and restart the server.
There is no hot-reload.

For production, restrict permissions:

```bash
chmod 600 users.txt
```

### 2. Bootstrap password — `main()`

The `bootstrapPassword` variable in `main()` is the shared secret used to encrypt
the initial SOCKS5 handshake **before** the user authenticates. It **must match**
the value configured on the client.

```go
bootstrapPassword := "bootstrap-secret"
```

This is also the value the server prints to the log at startup:

```
Bootstrap password: bootstrap-secret
```

> Treat this like a private API key. Rotate it whenever a client is decommissioned,
> since anyone holding it can talk to the server.

### 3. TLS certificate

A self-signed RSA-2048 certificate is generated in-memory on every startup
(`generateTLSConfig()`). No certificate file needs to be shipped with the server.
Because it is self-signed, clients must be configured to **skip certificate
verification** (or you can replace `generateTLSConfig()` with one that loads your
own cert/key).

---

## Client Setup (Account & Secret)

To connect, a client needs **three** pieces of information:

| Item                | Where it comes from                                | Example            |
|---------------------|----------------------------------------------------|--------------------|
| Server address      | Host + UDP port where the server listens           | `vpn.example.com:8443` |
| Bootstrap password  | The `bootstrapPassword` value in `server.go` `main()` | `bootstrap-secret` |
| Account credentials | A line from `users.txt`                            | `alice` / `alice123` |

### Step 1 — Get the server address

Ask the operator for the public host (or IP) and port. By default the server
binds to `0.0.0.0:8443` over **UDP**.

### Step 2 — Get the bootstrap secret

Read it from `server.go`:

```go
bootstrapPassword := "bootstrap-secret"
```

The running server also prints it on startup:

```
Bootstrap password: bootstrap-secret
```

Distribute it to clients over a trusted channel (e.g. an encrypted config
bundle). The bootstrap password is **not** a user password — it is the
pre-auth encryption key.

### Step 3 — Get an account

Pick (or have the operator create) a line in `users.txt`:

```
alice:alice123
```

The username is `alice`, the password is `alice123`. Hand these credentials
to the client.

### Quick reference card for a client

```
SERVER   = vpn.example.com:8443    (UDP!)
SECRET   = bootstrap-secret
USERNAME  = alice
PASSWORD  = alice123
```

### Security notes

- The bootstrap password protects only the pre-auth handshake. After the user
  logs in, the stream is re-encrypted with the user's own password — so the
  SOCKS5 request and payload traffic are protected by `sha256(password)` even if
  the bootstrap secret leaks.
- TLS verification is disabled-by-default (self-signed cert). In production,
  swap `generateTLSConfig()` for a config that loads a real certificate and
  configure the client to verify it.
- There is no rate limiting or brute-force protection on `users.txt`. Use strong
  passwords and consider putting the server behind a VPN / firewall.