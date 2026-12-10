# Secure Communication Suite

A Python secure-messaging and file-protection demo for the CSE461 Cryptography and Security project. It combines symmetric and public-key cryptography, password authentication, local key storage, and a framed TCP protocol.

> **Scope:** This is an educational project, not a production messaging service. See [Security notes and limitations](#security-notes-and-limitations) before using it with real data or exposing the server to a network.

## Features

- AES-256-GCM encryption for messages, files, and uploaded data.
- RSA-2048 keys, RSA-OAEP/SHA-256 key wrapping, and RSA-PSS/SHA-256 signatures.
- Hybrid message encryption: a fresh AES key encrypts each message; RSA wraps the key for the recipient.
- SHA-256 file hashes and HMAC-SHA-256 helper functions.
- SQLite user accounts with salted scrypt password hashes and one-hour in-memory session tokens.
- Password-encrypted local private-key storage.
- TCP framing, encrypted JSON messages, server fingerprint pinning, direction-specific channel keys, and sequence counters to reject replays.
- A command-line demo for registering, sending messages, fetching an inbox, encrypting/decrypting files, and hashing files.

## Requirements

- Python 3.10 or later (the code uses modern built-in type annotations).
- pip.
- Dependencies listed in `requirements.txt`: PyCryptodome and pytest.

## Setup

Run these commands from the repository root.

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Windows PowerShell

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

The project is run from its root directory with `python -m securesuite.cli ...`. `pytest.ini` configures the repository root as the import path.

## Run the messaging demo

### 1. Start the server

In a terminal with the virtual environment activated:

```bash
python -m securesuite.cli serve
```

On startup, the server creates an RSA identity under the data directory and prints a SHA-256 fingerprint, for example:

```text
Server fingerprint: <64-character-hex-fingerprint>
```

Copy this fingerprint for the client commands. The server listens on `127.0.0.1:5000` by default. Use `127.0.0.1` for the client host in local demos; on some macOS systems `localhost` resolves to IPv6 first, where another service may be listening on the same port.

Uploads require a server-side password used to encrypt the storage key. Set it before starting the server if you plan to demonstrate uploads:

```bash
export SUITE_STORAGE_PASSWORD='choose-a-local-demo-password'
python -m securesuite.cli serve
```

PowerShell equivalent:

```powershell
$env:SUITE_STORAGE_PASSWORD = "choose-a-local-demo-password"
python -m securesuite.cli serve
```

The server currently has no CLI upload command; uploads are handled by the service API and integration test. The password environment variable is therefore only needed for clients of the upload request.

### 2. Register two users

In separate terminals (or sequentially in one), substitute the fingerprint printed by the server:

```bash
python -m securesuite.cli register --user alice --server 127.0.0.1 --fp <fingerprint>
python -m securesuite.cli register --user bob --server 127.0.0.1 --fp <fingerprint>
```

You will be prompted to enter and confirm a password of at least eight characters. Each client generates an RSA key pair; the public key is registered with the server and the private key is saved locally encrypted with the user's password.

### 3. Send and receive a message

```bash
python -m securesuite.cli send --user alice --to bob --text 'Hello, Bob!' --server 127.0.0.1 --fp <fingerprint>
python -m securesuite.cli inbox --user bob --server 127.0.0.1 --fp <fingerprint>
```

Each command prompts for the user's password. `send` logs in, gets Bob's public key, encrypts and signs the message, then sends the envelope. `inbox` logs in and fetches messages, verifies each sender's signature, and decrypts the message with Bob's private key. A message that fails signature or authentication checks is reported as `TAMPERED`.

The user database, server identity, and local private-key stores are written under `data/` by default. To use another location, set `SUITE_DATA_DIR` **consistently for the server and clients** before starting them:

```bash
export SUITE_DATA_DIR="$HOME/securesuite-demo-data"
```

PowerShell:

```powershell
$env:SUITE_DATA_DIR = "$HOME\securesuite-demo-data"
```

Changing the data directory means clients will use a different local keystore; previously registered server accounts are also in the old directory.

## Standalone file tools

These commands do not require the server:

```bash
python -m securesuite.cli encrypt-file ./notes.txt ./notes.enc
python -m securesuite.cli decrypt-file ./notes.enc ./notes-restored.txt
python -m securesuite.cli hash ./notes.txt
```

Encryption and decryption prompt for a password. The encrypted file format is:

```text
16-byte random salt || AES-GCM blob (12-byte nonce || 16-byte tag || ciphertext)
```

The `hash` command prints the SHA-256 digest in hexadecimal. A plain hash is useful for detecting accidental changes when compared with a trusted digest; by itself, it does not authenticate data against an attacker.

## How the implementation fits together

### Cryptographic modules

- [`symmetric.py`](securesuite/symmetric.py) implements AES-256-GCM, scrypt key derivation, SHA-256 and HMAC-SHA-256. Every AES encryption uses a fresh random nonce and returns `nonce || tag || ciphertext`. Optional associated data (AAD) is authenticated but not encrypted. File writes use a temporary file followed by an atomic replacement.
- [`asymmetric.py`](securesuite/asymmetric.py) creates RSA-2048 key pairs. RSA-OAEP wraps only the short random AES key; it is not used to encrypt entire messages. RSA-PSS signs the wrapped key and the AES blob together so an envelope cannot be changed by swapping its wrapped key.
- [`auth.py`](securesuite/auth.py) stores usernames, random salts, scrypt password hashes, and public keys in SQLite. It does not store plaintext account passwords. Successful login creates an in-memory token that expires after one hour.
- [`keystore.py`](securesuite/keystore.py) derives an encryption key from the user's password and a random salt, then encrypts private keys with AES-GCM. It uses the username and key name as AAD so a stored encrypted key cannot be silently moved to another user or entry.

### Channel, server, and client

- [`channel.py`](securesuite/channel.py) prefixes each TCP frame with its four-byte length and reads the complete frame even if the socket returns partial data. It rejects oversized frames. The client checks the server public-key fingerprint before wrapping a fresh session key for it. HMAC-derived, direction-specific keys protect client-to-server and server-to-client frames separately. Sequence counters reject repeated or out-of-order frames.
- [`server.py`](securesuite/server.py) handles each TCP connection in its own thread. It relays signed, end-to-end-encrypted message envelopes through bounded in-memory inboxes. Uploaded data is encrypted with AES-GCM before being written to disk.
- [`client.py`](securesuite/client.py) implements registration, login, sending, and inbox retrieval using the shared API in [`interfaces.py`](securesuite/interfaces.py).
- [`cli.py`](securesuite/cli.py) exposes the demo commands and reads passwords with `getpass`, so passwords are not echoed in the terminal.
- [`common.py`](securesuite/common.py) defines shared exceptions, cryptographic lengths, message-type constants, the maximum frame size, and base64 helpers.

### Data created at runtime

By default, the server and clients create:

```text
data/
  users.db                 registered users, password hashes, and public keys
  server_priv.pem          server RSA private key (file mode 0600)
  server_pub.pem           server RSA public key
  keystores/
    <username>.json        password-encrypted client private keys
    server.json            password-encrypted server storage key, when uploads are used
  files/
    <username>/*.enc       uploaded files encrypted at rest
```

The actual files live under `SUITE_DATA_DIR` when that environment variable is set. Do not commit this directory or share its private keys.

## Tests

Run the complete test suite:

```bash
pytest -v
```

Or run focused groups:

```bash
pytest -v -k "aes or sha256 or hmac or derive or file"
pytest -v -k "wrap or sign or hybrid or fingerprint or pem"
pytest -v -k "register or login or keystore or token"
pytest -v tests/test_server.py
```

The tests use a fresh temporary `SUITE_DATA_DIR` for each test. They cover crypto round trips and tampering, registration/login, key storage, TCP framing and replay rejection, and an end-to-end server flow including encrypted upload storage.

## Repository layout

```text
securesuite/
  common.py
  interfaces.py
  symmetric.py
  asymmetric.py
  auth.py
  keystore.py
  channel.py
  server.py
  client.py
  cli.py
tests/
  conftest.py
  test_contract.py
  test_server.py
requirements.txt
pytest.ini
```

`interfaces.py` is the shared API contract and compatibility layer. Application modules call other modules through `from . import interfaces as api` so the implementations remain replaceable without importing a stale function reference.

## Security notes and limitations

- This is a course project and has not been independently audited. Do not use it to protect real personal, financial, or sensitive information.
- The server private key is protected by filesystem permissions, not encrypted with a passphrase. Protect the server's data directory and backups.
- Server sessions and message inboxes are in memory. Restarting the process loses active tokens and queued messages; the SQLite user database and encrypted uploaded files persist.
- The transport handshake uses RSA to wrap a fresh session key and does **not** provide forward secrecy. A later compromise of the server's private key may expose recorded session traffic.
- Server fingerprint pinning is only as trustworthy as the way the fingerprint is delivered to the client. Verify it through a trusted channel.
- The server defaults to loopback (`127.0.0.1`). Binding to `0.0.0.0` exposes the demo to other machines and should only be done in a controlled environment.
- Passwords are protected in the account database using scrypt, but this prototype does not implement rate limiting or account lockout.
- The server stores registered public keys but does not implement a certificate authority or a mechanism for users to independently verify one another's identity.
- The current message inbox is process-local and in-memory; it is not durable and does not scale across multiple server processes.
