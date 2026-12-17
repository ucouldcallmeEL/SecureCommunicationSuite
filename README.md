# Secure Communication Suite

A Python secure-messaging and file-protection demo for the CSE461 Cryptography and Security project. It combines symmetric and public-key cryptography, password authentication, local key storage, and a framed TCP protocol.

> **Scope:** This is an educational project, not a production messaging service. See [Security notes and limitations](#security-notes-and-limitations) before using it with real data or exposing the server to a network.

## Features

- AES-256-GCM encryption for messages, files, and uploaded data.
- RSA-2048 keys, RSA-OAEP/SHA-256 key wrapping, and RSA-PSS/SHA-256 signatures.
- Hybrid message encryption: a fresh AES key encrypts each message; RSA wraps the key for the recipient.
- SHA-256 integrity checks on every received message, SHA-256 file hashing and verification, and HMAC-SHA-256 helper functions.
- SQLite user accounts with salted scrypt password hashes and one-hour in-memory session tokens.
- Password-encrypted key storage for clients and for the server's own keys.
- Key management commands: list, show fingerprint, rotate, change password, and trust contacts.
- Pinned contact keys: a client refuses a contact's key if the server substitutes it.
- Durable inboxes that hold only end-to-end encrypted messages, deleted after the recipient confirms receipt.
- File upload and download, with files encrypted at rest on the server.
- TCP framing, encrypted JSON messages, server fingerprint pinning, direction-specific channel keys, and sequence counters to reject replays.
- A command-line demo for registering, sending messages, fetching an inbox, managing keys, storing files on the server, encrypting/decrypting files, and hashing or verifying files.

## Requirements

- Python 3.10 or later (the code uses modern built-in type annotations).
- pip.
- Dependencies listed in `requirements.txt`: PyCryptodome and pytest.

## Quick start

You need two terminals: one runs the server, the other runs the user commands. These are the macOS / Linux commands; [Setup](#setup) has the Windows ones.

**Once**, from the folder that contains this README:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

**Terminal 1: start the server.** Choose a storage password when asked, then copy the fingerprint it prints and leave it running.

```bash
source .venv/bin/activate
python -m securesuite.cli serve
```

**Terminal 2: send a message from Alice to Bob.** Passwords need at least 8 characters and are not shown as you type.

```bash
source .venv/bin/activate
FP=paste-the-server-fingerprint-here
python -m securesuite.cli register --user alice --fp $FP
python -m securesuite.cli register --user bob --fp $FP
python -m securesuite.cli send --user alice --to bob --text 'Hello, Bob!' --fp $FP
python -m securesuite.cli inbox --user bob --fp $FP
```

In PowerShell, set the fingerprint with `$FP = "paste-the-server-fingerprint-here"`; the other commands in terminal 2 are the same.

Stop the server with Ctrl-C.

## Command summary

Put `python -m securesuite.cli` before each command. `<FP>` is the server fingerprint.

| Command | What it does | Server needed |
|---|---|---|
| `serve` | Run the server; `--host` and `--port` are optional | – |
| `register --user NAME --fp <FP>` | Create an account and key pair | Yes |
| `send --user NAME --to CONTACT --text 'TEXT' --fp <FP>` | Send an encrypted message | Yes |
| `inbox --user NAME --fp <FP>` | Read and verify received messages | Yes |
| `upload --user NAME --file PATH --fp <FP>` | Store a file on the server; `--name` is optional | Yes |
| `files --user NAME --fp <FP>` | List your stored files | Yes |
| `download --user NAME --name FILE --fp <FP>` | Retrieve a stored file; `--out` is optional | Yes |
| `keys list --user NAME` | List your local keys | No |
| `keys fingerprint --user NAME` | Show your public key fingerprint | No |
| `keys contacts --user NAME` | List the contact fingerprints you trust | No |
| `keys trust --user NAME --contact CONTACT --fingerprint HEX` | Trust a contact's fingerprint | No |
| `keys rotate --user NAME --fp <FP>` | Replace your key pair | Yes |
| `keys passwd --user NAME --fp <FP>` | Change your password | Yes |
| `encrypt-file SOURCE DESTINATION` | Encrypt a file with a password | No |
| `decrypt-file SOURCE DESTINATION` | Decrypt it | No |
| `hash FILE` | Print a SHA-256 digest; `--verify HEX` checks one | No |

Commands that need the server also accept `--server` (default `127.0.0.1`) and `--port` (default `5000`). Add `--help` to any command to see its options.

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

## Step-by-step guide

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

The server asks for a **storage password**, which encrypts its private key and the key used for uploaded files. Choose one on the first run and enter the same one on later runs; there is no way to recover it. To skip the prompt, set it in the environment:

```bash
export SUITE_STORAGE_PASSWORD='choose-a-local-demo-password'
python -m securesuite.cli serve
```

PowerShell equivalent:

```powershell
$env:SUITE_STORAGE_PASSWORD = "choose-a-local-demo-password"
python -m securesuite.cli serve
```

A data directory from an earlier version has a plaintext server key. It is encrypted on the next start and keeps its fingerprint.

### 2. Register two users

In a second terminal, substitute the fingerprint printed by the server:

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

Each command prompts for the user's password. `send` logs in, gets Bob's public key, encrypts and signs the message, then sends the envelope. `inbox` logs in and fetches messages, verifies each sender's signature, and decrypts the message with Bob's private key. It then recomputes the message's SHA-256 digest, compares it with the one the sender encrypted alongside the message, and prints the result:

```text
alice: Hello, Bob!
  [integrity OK] SHA-256 <64-character-hex-digest>
```

A message that fails any check is reported as `TAMPERED` with `[integrity FAILED]`; the other messages in the inbox are still shown.

Messages stay on the server until `inbox` has printed them, so a restart or dropped connection does not lose them.

### 4. Confirm contact keys

The first time Alice contacts Bob, her client remembers the fingerprint of his key and prints it. Bob can show his own fingerprint, and the two should match:

```bash
python -m securesuite.cli keys fingerprint --user bob
```

To be safe from the very first message, get the fingerprint from Bob directly and enter it before sending:

```bash
python -m securesuite.cli keys trust --user alice --contact bob --fingerprint <bob-fingerprint>
```

If the server later presents a different key that Bob's earlier key did not sign, `send` refuses to send, and `inbox` shows `UNTRUSTED KEY` and leaves the message on the server.

### 5. Manage keys

```bash
python -m securesuite.cli keys list --user alice
python -m securesuite.cli keys contacts --user alice
python -m securesuite.cli keys rotate --user alice --fp <fingerprint>
python -m securesuite.cli keys passwd --user alice --fp <fingerprint>
```

- `rotate` creates a new key pair. The old and new keys both sign the change, so contacts accept it automatically. The old private key is kept, encrypted, to read messages already sent to it.
- `passwd` changes the account password, re-encrypts the local keystore and ends the user's other sessions. If the keystore step is interrupted, finish it with `keys passwd --user alice --local-only`.

### 6. Store files on the server

```bash
python -m securesuite.cli upload --user alice --file ./notes.txt --fp <fingerprint>
python -m securesuite.cli files --user alice --fp <fingerprint>
python -m securesuite.cli download --user alice --name notes.txt --fp <fingerprint>
```

Files can be up to 8 MiB, and users can only reach their own. Uploading a name again replaces the file.

Uploads are stored encrypted in `data/files/<user>/`. Downloads are saved decrypted in `data/downloads/<user>/`, replacing any earlier download of the same name; add `--out <path>` to save somewhere else.

### Data directory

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
python -m securesuite.cli hash ./notes.txt --verify <expected-sha256-hex>
```

Encryption and decryption prompt for a password. The encrypted file format is:

```text
16-byte random salt || AES-GCM blob (12-byte nonce || 16-byte tag || ciphertext)
```

The `hash` command prints the SHA-256 digest in hexadecimal. With `--verify` it compares the file with a digest you supply, prints `OK` or `MISMATCH`, and exits with status 1 on a mismatch. A plain hash is useful for detecting accidental changes when compared with a trusted digest; by itself, it does not authenticate data against an attacker.

## Troubleshooting

- **`No module named Crypto`:** the virtual environment is not active in this terminal. Run `source .venv/bin/activate`.
- **`no such file or directory: .venv/bin/activate`:** the environment has not been created yet, or you are in another folder. Run the setup commands from the folder that contains this README.
- **`Address already in use`, or clients cannot connect:** another program, often AirPlay on macOS, is using port 5000. Start the server with `--port 5050` and add `--port 5050` to every client command that uses `--fp`.
- **`server key does not match pinned fingerprint`:** `--fp` is not the fingerprint the server printed.
- **`wrong password` when starting the server:** the storage password differs from the one chosen on the first run.
- **Starting over:** stop the server and delete the `data` folder. This erases all accounts, keys, messages and stored files, and the server gets a new fingerprint.

## How the implementation fits together

### Cryptographic modules

- [`symmetric.py`](securesuite/symmetric.py) implements AES-256-GCM, scrypt key derivation and file encryption. Every AES encryption uses a fresh random nonce and returns `nonce || tag || ciphertext`. Optional associated data (AAD) is authenticated but not encrypted. File writes use a temporary file followed by an atomic replacement.
- [`hashing.py`](securesuite/hashing.py) implements SHA-256, constant-time digest verification and HMAC-SHA-256.
- [`asymmetric.py`](securesuite/asymmetric.py) creates RSA-2048 key pairs. RSA-OAEP wraps only the short random AES key; it is not used to encrypt entire messages. RSA-PSS signs the wrapped key and the AES blob together so an envelope cannot be changed by swapping its wrapped key. The AES blob contains `SHA-256(message) || message`. The digest is encrypted because a visible digest would let an observer test guesses of the message. The signature and GCM tag already detect tampering in transit; the digest adds an explicit end-to-end hash check on the decrypted text.
- [`auth.py`](securesuite/auth.py) stores usernames, random salts, scrypt password hashes, and public keys in SQLite. It does not store plaintext account passwords. Successful login creates an in-memory token that expires after one hour. It also stores each user's signed key history, and replaces a public key only if the current key signed the change.
- [`keystore.py`](securesuite/keystore.py) derives an encryption key from the user's password and a random salt, then encrypts private keys with AES-GCM. It uses the username and key name as AAD so a stored encrypted key cannot be silently moved to another user or entry.
- [`known_keys.py`](securesuite/known_keys.py) remembers the key fingerprint of each contact and rejects unexplained changes.

### Channel, server, and client

- [`channel.py`](securesuite/channel.py) prefixes each TCP frame with its four-byte length and reads the complete frame even if the socket returns partial data. It rejects oversized frames. The client checks the server public-key fingerprint before wrapping a fresh session key for it. HMAC-derived, direction-specific keys protect client-to-server and server-to-client frames separately. Sequence counters reject repeated or out-of-order frames.
- [`server.py`](securesuite/server.py) handles each TCP connection in its own thread. It relays signed, end-to-end-encrypted message envelopes. Uploaded data is encrypted with AES-GCM before being written to disk.
- [`inbox.py`](securesuite/inbox.py) stores message envelopes in SQLite until the recipient acknowledges them. Each inbox holds up to 256 messages of up to 1 MiB each.
- [`client.py`](securesuite/client.py) implements registration, login, messaging, key rotation, password changes, and file transfer using the shared API in [`interfaces.py`](securesuite/interfaces.py).
- [`cli.py`](securesuite/cli.py) exposes the demo commands and reads passwords with `getpass`, so passwords are not echoed in the terminal.
- [`common.py`](securesuite/common.py) defines shared exceptions, cryptographic lengths, message-type constants, the maximum frame size, and base64 helpers.

### Data created at runtime

By default, the server and clients create:

```text
data/
  users.db                 users, password hashes, public keys, and encrypted messages
  server_priv.pem          server RSA private key, encrypted with the storage password
  server_pub.pem           server RSA public key
  keystores/
    <username>.json        password-encrypted client private keys
    server.json            password-encrypted server storage key
  known_keys/
    <username>.json        fingerprints of trusted contacts
  files/
    <username>/*.enc       uploaded files encrypted at rest
  downloads/
    <username>/            downloaded files, decrypted
```

The actual files live under `SUITE_DATA_DIR` when that environment variable is set. Do not commit this directory or share its private keys.

## Function reference

The source files contain no descriptions of their own. Each file's purpose is explained in [How the implementation fits together](#how-the-implementation-fits-together), and every function is documented here. Names starting with `_` are internal to their module. "Errors raised" lists the main errors a caller should expect.

### `common.py`

| Function | What it does | Errors raised |
|---|---|---|
| class `CryptoError` | Generic crypto failure. | – |
| class `IntegrityError` | Bad GCM tag / HMAC / signature / replayed or out-of-order frame. | – |
| class `UntrustedKeyError` | A contact's public key does not match the one trusted earlier. | – |
| class `AuthError` | Bad username/password/token. | – |
| `b64e(b)` | Encode bytes as Base64 text for a JSON message. | – |
| `b64d(s)` | Decode Base64 text to bytes. | `ValueError`: If the text is not valid Base64. |

### `symmetric.py`

| Function | What it does | Errors raised |
|---|---|---|
| `random_key()` | Generate an AES-256 key. | `OSError`: If the operating system cannot provide random bytes. |
| `_validate_key(key)` | Reject keys with an invalid type or length. | `CryptoError`: If key is not exactly 32 bytes. |
| `aes_encrypt(key, plaintext, aad)` | Encrypt bytes with AES-GCM; return nonce \| tag \| ciphertext. | `CryptoError`: If the key, plaintext, or AAD has an invalid type or length. |
| `aes_decrypt(key, blob, aad)` | Decrypt an AES-GCM blob, rejecting malformed or unauthenticated data. | `CryptoError`: If the key or AAD is invalid.<br>`IntegrityError`: If the blob is truncated or authentication fails. |
| `derive_key(password, salt)` | Derive a 32-byte key from a password and 16-byte salt using scrypt. | `CryptoError`: If the password or salt is invalid or derivation fails. |
| `_atomic_write(dst, data)` | Write bytes through a temporary file and atomically replace dst. | `OSError`: If the temporary file cannot be written or replaced. |
| `encrypt_file(key, src, dst)` | Encrypt a file atomically; source data is not written to the destination. | `OSError`: If the source cannot be read or destination cannot be written.<br>`CryptoError`: If key validation or encryption fails. |
| `decrypt_file(key, src, dst)` | Authenticate and decrypt a file before atomically writing plaintext. | `OSError`: If the source cannot be read or destination cannot be written.<br>`CryptoError`: If key validation fails.<br>`IntegrityError`: If encrypted file authentication fails. |

### `hashing.py`

| Function | What it does | Errors raised |
|---|---|---|
| `sha256(data)` | Return the SHA-256 digest of bytes. | `TypeError`: If data is not accepted by the hash implementation. |
| `sha256_verify(data, digest)` | Recompute the SHA-256 digest of data and compare it in constant time. | `TypeError`: If data or digest is not bytes-like. |
| `hmac_sha256(key, data)` | Return an HMAC-SHA-256 authentication tag. | `TypeError`: If key or data is not bytes-like. |
| `hmac_verify(key, data, tag)` | Verify an HMAC tag using a constant-time comparison. | `TypeError`: If key, data, or tag has an invalid type. |

### `asymmetric.py`

| Function | What it does | Errors raised |
|---|---|---|
| `generate_keypair()` | Generate RSA-2048 private and public keys in PEM format. | `ValueError`: If key generation fails. |
| `wrap_key(public_pem, key)` | Encrypt a short key for a recipient using RSA-OAEP with SHA-256. | `CryptoError`: If the public key or key material is invalid. |
| `unwrap_key(private_pem, wrapped)` | Decrypt an RSA-OAEP-wrapped key. | `CryptoError`: If the private key is invalid or decryption fails. |
| `sign(private_pem, data)` | Sign bytes using RSA-PSS with SHA-256. | `CryptoError`: If the private key or message is invalid. |
| `verify(public_pem, data, sig)` | Check an RSA-PSS signature; return False for malformed or invalid input. | No exceptions for invalid key or signature data; those return False. |
| `fingerprint(public_pem)` | Return the lowercase SHA-256 fingerprint of a public key. | `TypeError`: If public_pem is not bytes-like. |
| `public_from_private(private_pem)` | Return the public PEM belonging to a private key. | `CryptoError`: If the private key is invalid. |
| `_rotation_statement(username, old_pub, new_pub)` | Return the bytes both keys sign when new_pub replaces old_pub. | – |
| `sign_rotation(username, old_priv, new_priv)` | Sign a key replacement with both keys; return (old_sig, new_sig). The old key vouches for the new one, so contacts who trust the old key can accept it. The new key vouches for the old one, so nobody can attach a key of their own to the start of the history. | `CryptoError`: If either private key is invalid. |
| `verify_rotation(username, old_pub, new_pub, old_sig, new_sig)` | Return whether both keys signed this replacement for this user. | – |
| `hybrid_encrypt(recipient_pub, sender_priv, msg)` | Encrypt a message with AES-GCM and sign its wrapped key and ciphertext. The encrypted payload is SHA-256(msg) \| msg. The digest stays inside the ciphertext because a visible digest would let anyone test guesses of msg. | `CryptoError`: If encryption, key wrapping, or signing fails. |
| `hybrid_decrypt(recipient_priv, sender_pub, env)` | Verify and decrypt a hybrid envelope, rejecting tampered data. Checks run in order: RSA-PSS signature, AES-GCM tag, SHA-256 digest. | `IntegrityError`: If the envelope, signature, tag, or digest is invalid.<br>`CryptoError`: If key unwrapping fails. |

### `auth.py`

| Function | What it does | Errors raised |
|---|---|---|
| `_database_path()` | Create and return the configured users database path. | `OSError`: If the data directory cannot be created. |
| `_connect()` | Open a database connection and ensure the users table exists. | `sqlite3.Error`: If SQLite cannot open or initialize the database. |
| `_password_hash(password, salt)` | Derive a password verifier using the project scrypt parameters. | `ValueError`: If scrypt cannot derive a key. |
| `_check_password(password)` | Enforce the password policy. | `AuthError`: If the password is not text of at least 8 characters. |
| `_check_public_key(public_pem)` | Accept only a PEM-encoded RSA public key. | `AuthError`: If the key is malformed or contains private material. |
| `register(username, password, public_pem)` | Create a user with a salted password hash and public RSA key. | `AuthError`: If input is invalid or the username is already registered.<br>`sqlite3.Error`: If the user record cannot be stored. |
| `login(username, password)` | Verify credentials and return a cryptographically random session token. | `AuthError`: If the username or password is invalid.<br>`sqlite3.Error`: If the user database cannot be queried. |
| `check_token(token)` | Return the token owner, or None when the token is invalid or expired. | No expected exceptions; expired tokens are removed and return None. |
| `get_public_key(username)` | Return a registered user's public key. | `AuthError`: If the username is not registered.<br>`sqlite3.Error`: If the user database cannot be queried. |
| `change_password(username, old, new, keep_token)` | Replace a user's password and end all their sessions except keep_token. | `AuthError`: If the old password is wrong or the new one breaks the policy.<br>`sqlite3.Error`: If the user record cannot be updated. |
| `rotate_public_key(username, new_pem, old_sig, new_sig)` | Replace a user's public key after checking that both keys signed the change. Requiring the old key's signature means a stolen password or session token is not enough to take over an identity. | `AuthError`: If the user is unknown or the new key is invalid.<br>`CryptoError`: If the signatures are invalid or the rotation limit is reached.<br>`sqlite3.Error`: If the change cannot be stored. |
| `get_key_chain(username)` | Return a user's current public key and their signed key history. The history is a list of (old_pem, old_sig, new_sig), oldest first. | `AuthError`: If the username is not registered.<br>`sqlite3.Error`: If the user database cannot be queried. |

### `keystore.py`

| Function | What it does | Errors raised |
|---|---|---|
| `check_username(username)` | Reject names that are unsafe to use in a file path. | `AuthError`: If username is invalid. |
| `_keystore_path(username)` | Create and return the path to a user's keystore. | `AuthError`: If username is invalid.<br>`OSError`: If the keystore directory cannot be created. |
| `_read_entries(path)` | Read a JSON keystore, returning an empty mapping when absent. | `CryptoError`: If the stored JSON is malformed.<br>`OSError`: If an existing keystore cannot be read. |
| `_atomic_write(path, content)` | Atomically replace a keystore file and restrict its permissions. | `OSError`: If the temporary file cannot be written or replaced. |
| `_encrypt_entry(username, password, name, key)` | Encrypt one key under a password with a fresh salt. | `CryptoError`: If key derivation or encryption fails. |
| `_decrypt_entry(username, password, name, entry)` | Decrypt one keystore entry. | `AuthError`: If the password is wrong.<br>`CryptoError`: If the entry is malformed.<br>`IntegrityError`: If the encrypted key was tampered with. |
| `keystore_save(username, password, name, key)` | Encrypt and atomically store a named key using a password-derived key. | `AuthError`: If the username, password, or key name is invalid.<br>`CryptoError`: If key derivation or encryption fails.<br>`OSError`: If the keystore cannot be written. |
| `keystore_load(username, password, name)` | Load a key from the keystore. | `KeyError`: If the named key does not exist.<br>`AuthError`: If the username, name, or password is invalid.<br>`CryptoError`: If the stored keystore entry is malformed.<br>`IntegrityError`: If the encrypted key was tampered with.<br>`OSError`: If the keystore cannot be read. |
| `keystore_list(username)` | Return the names of a user's stored keys without decrypting them. | `AuthError`: If the username is invalid.<br>`CryptoError`: If the keystore file is malformed.<br>`OSError`: If the keystore cannot be read. |
| `keystore_delete(username, name)` | Remove a named key; do nothing when it does not exist. | `AuthError`: If the username is invalid.<br>`CryptoError`: If the keystore file is malformed.<br>`OSError`: If the keystore cannot be written. |
| `keystore_change_password(username, old, new)` | Re-encrypt every stored key under a new password in one atomic write. | `AuthError`: If the username is invalid or the old password is wrong.<br>`CryptoError`: If an entry is malformed or encryption fails.<br>`OSError`: If the keystore cannot be read or written. |

### `known_keys.py`

| Function | What it does | Errors raised |
|---|---|---|
| `_path(me)` | Create the directory for, and return the path of, a user's contact pins. | – |
| `contacts(me)` | Return the user's pinned contacts as {username: fingerprint}. | `AuthError`: If the username is invalid.<br>`CryptoError`: If the file is damaged; damage is never treated as "no pins".<br>`OSError`: If the file cannot be read. |
| `pin(me, contact, fingerprint)` | Trust this fingerprint for a contact, replacing any earlier one. | `AuthError`: If a username is invalid.<br>`ValueError`: If the fingerprint is not 64 hexadecimal characters.<br>`CryptoError`: If the existing file is damaged.<br>`OSError`: If the file cannot be written. |
| `check(me, contact, keys, notify)` | Check a contact's keys (oldest to current) against the pinned fingerprint. The caller must already have verified the signatures linking the keys. A new contact is pinned. A pin on an earlier key in the list moves to the current key. notify(text) is called for both. | `UntrustedKeyError`: If the pinned key is not in the list.<br>`AuthError`, `CryptoError`, `OSError`: As for contacts() and pin(). |

### `channel.py`

| Function | What it does | Errors raised |
|---|---|---|
| `_recv_exact(sock, n)` | Read exactly n bytes. | `ConnectionError`: If the peer disconnects before n bytes arrive.<br>`OSError`: If the socket read fails. |
| `send_frame(sock, data)` | Send one frame with a four-byte big-endian length prefix. | `TypeError`: If data is not bytes.<br>`ValueError`: If data exceeds MAX_FRAME.<br>`OSError`: If the socket write fails. |
| `recv_frame(sock)` | Receive one complete frame and reject frames over MAX_FRAME. | `ConnectionError`: If the frame is too large or the peer disconnects.<br>`OSError`: If the socket read fails. |
| class `SecureChannel` | Exchange JSON objects over a socket with AEAD and sequence checks. | – |
| `SecureChannel(sock, session_key, is_client)` | Create a channel with direction-specific keys. | `ValueError`: If session_key is not 32 bytes. |
| `SecureChannel.send(obj)` | Encrypt and send a JSON object with the next sequence number. | `TypeError`: If obj is not a dictionary or cannot be serialized.<br>`ValueError`: If the encrypted message exceeds MAX_FRAME.<br>`OSError`: If the socket write fails. |
| `SecureChannel.recv()` | Receive and authenticate the next in-order JSON object. | `IntegrityError`: If authentication, JSON decoding, or sequence checks fail.<br>`ConnectionError`: If the peer disconnects or sends an oversized frame.<br>`OSError`: If the socket read fails. |
| `server_handshake(sock, server_priv, server_pub)` | Send the server key, unwrap the client session key, and start a channel. | `CryptoError`: If the wrapped session key cannot be decrypted.<br>`ConnectionError`: If the client disconnects during the handshake.<br>`OSError`: If a socket operation fails. |
| `client_handshake(sock, pinned_fingerprint)` | Verify the pinned server key and establish a client-side channel. | `IntegrityError`: If the server fingerprint does not match.<br>`CryptoError`: If session-key wrapping fails.<br>`ConnectionError`: If the server disconnects during the handshake.<br>`OSError`: If a socket operation fails. |

### `inbox.py`

| Function | What it does | Errors raised |
|---|---|---|
| `_connect()` | Open the users database and ensure the messages table exists. | `sqlite3.Error`: If SQLite cannot open or initialize the database. |
| `store(sender, recipient, envelope)` | Save an encrypted envelope for a recipient. | `CryptoError`: If the envelope is too large, not sendable, or the inbox is full.<br>`sqlite3.Error`: If the message cannot be stored. |
| `page(recipient, after)` | Return the recipient's oldest messages with an id above `after`. Nothing is deleted. The list is cut to fit one frame; an empty list means there are no more messages. | `sqlite3.Error`: If the database cannot be queried. |
| `acknowledge(recipient, ids)` | Delete messages the recipient has received; other users' ids are ignored. | `sqlite3.Error`: If the messages cannot be deleted. |

### `server.py`

| Function | What it does | Errors raised |
|---|---|---|
| `_data_dir()` | Return the configured data directory. | – |
| `_atomic_write(path, data, mode)` | Atomically write bytes and apply the requested file mode. | `OSError`: If the parent directory or destination cannot be written. |
| `_identity_paths()` | Return the paths of the server's private and public key files. | – |
| `identity_exists()` | Return whether this data directory already has a server identity. | – |
| `_encrypt_private_key(private_pem, password)` | Return the private key as a password-encrypted PKCS#8 PEM. | – |
| `load_or_create_server_identity()` | Load the server RSA identity, or create it on first use. The private key is stored encrypted with SUITE_STORAGE_PASSWORD. A plaintext key from an earlier version is encrypted in place, keeping its fingerprint. The returned private PEM is decrypted and must stay in memory. | `AuthError`: If SUITE_STORAGE_PASSWORD is missing or wrong.<br>`CryptoError`: If existing identity files are incomplete, invalid, or mismatched.<br>`OSError`: If identity files cannot be read or written. |
| `create_listener(host, port)` | Create and bind a listening socket; port 0 requests an ephemeral port. | `OSError`: If the socket cannot be bound or started. |
| `_required_text(message, field)` | Return a required nonempty string from a request. | `CryptoError`: If the field is missing or is not a nonempty string. |
| `_required_id(message, field)` | Return a required non-negative message id from a request. | `CryptoError`: If the field is missing or out of range. |
| `_storage_password()` | Return the password that protects the server's own keys. | `AuthError`: If SUITE_STORAGE_PASSWORD is not set. |
| `_storage_key()` | Load or create the key that encrypts uploaded files. | `AuthError`: If SUITE_STORAGE_PASSWORD is missing or incorrect.<br>`CryptoError`: If key storage or encryption fails.<br>`OSError`: If the keystore cannot be read or written. |
| `_files_directory(username)` | Return the directory holding one user's uploads. | – |
| `_upload_path(username, name)` | Return the path of a user's upload, which is always inside their directory. | `CryptoError`: If the file name is invalid. |
| `_load_upload(username, name)` | Read and decrypt one of the user's own uploads. | `CryptoError`: If the name is invalid or the file does not exist.<br>`IntegrityError`: If the stored file was modified or moved.<br>`AuthError`: If the storage-key password is invalid or unavailable.<br>`OSError`: If the file cannot be read. |
| `_list_uploads(username)` | Return the names of the user's own uploads. | – |
| `_store_upload(username, name, encoded_data)` | Authenticate and encrypt an uploaded file before storing it. | `CryptoError`: If the filename, encoded data, or file size is invalid.<br>`AuthError`: If the storage-key password is invalid or unavailable.<br>`OSError`: If the encrypted file cannot be written. |
| `_dispatch(channel, message)` | Validate and execute one authenticated service request. | `AuthError`: If credentials or session tokens are invalid.<br>`CryptoError`: If the request is malformed or an operation fails.<br>`KeyError`: If a required request field is missing. |
| `handle_client(conn, server_priv, server_pub)` | Serve one client connection and close it on disconnect or protocol error. | Unexpected exceptions from request handling are logged by the worker thread. |
| `serve_forever(listener, stop_event, identity)` | Accept connections and start one daemon worker thread per client. | `OSError`: If accepting a client fails while the server is running.<br>`CryptoError`: If the server identity cannot be loaded. |
| `serve(host, port)` | Run the service until interrupted. | `OSError`: If the listener cannot be created or accept fails.<br>`CryptoError`: If the server identity is invalid. |

### `client.py`

| Function | What it does | Errors raised |
|---|---|---|
| `_ignore(_text)` | Discard a notice; the default when the caller does not display them. | – |
| `connect(host, port, pinned_fp)` | Connect to the server and verify its pinned public-key fingerprint. | `IntegrityError`: If the server identity does not match the pin.<br>`CryptoError`: If the secure handshake fails.<br>`OSError`: If the TCP connection cannot be established. |
| `_request(channel, message)` | Send one request and validate its response. | `AuthError`: If the server rejects credentials or a session token.<br>`CryptoError`: If the server rejects the request.<br>`IntegrityError`: If the response is malformed or unexpected. |
| `register(channel, username, password)` | Register a user and save the generated private key in the local keystore. | `AuthError`: If registration is rejected.<br>`CryptoError`: If key generation or local storage fails.<br>`OSError`: If the local keystore cannot be written. |
| `login(channel, username, password)` | Authenticate and return the server-issued session token. | `AuthError`: If the server rejects the credentials.<br>`IntegrityError`: If the server response omits a valid token. |
| `_get_public_keys(channel, token, username)` | Return a user's public keys, oldest to current, with every link verified. | `AuthError`: If the session or username is invalid.<br>`UntrustedKeyError`: If a key change is not signed by both keys.<br>`IntegrityError`: If the returned keys are malformed. |
| `_trusted_keys(channel, token, me, contact, notify)` | Return a contact's keys after checking them against the pinned fingerprint. | `UntrustedKeyError`: If the key changed without a valid rotation.<br>`AuthError`, `CryptoError`, `OSError`: If the lookup or the pin file fails. |
| `_promote_next_key(me, password)` | Make the confirmed new key current and retire the old one. Each step is safe to repeat, so an interruption cannot lose a key. | – |
| `_private_keys(channel, token, me, password)` | Return the user's private keys, current first, finishing any interrupted rotation. | `AuthError`: If the password is wrong.<br>`KeyError`: If this user has no private key in the local keystore.<br>`CryptoError`: If a stored key is damaged. |
| `send_message(channel, token, me, password, to, text, notify)` | Encrypt, sign, and relay a message to another registered user. | `AuthError`: If the session, recipient, or local keystore is invalid.<br>`UntrustedKeyError`: If the recipient's key changed; nothing is sent.<br>`CryptoError`: If encryption or signing fails.<br>`IntegrityError`: If a server response is invalid. |
| `_open_envelope(private_keys, sender_keys, envelope)` | Decrypt an envelope, trying current keys first and then rotated ones. | `CryptoError`: If no combination of keys verifies and decrypts it. |
| `fetch(channel, token, me, password, notify)` | Download and decrypt the inbox. Messages stay on the server until acknowledged. Each result has "id", "from", "text", "verified" (bool), "sha256" (the hex digest of the verified message, or None) and "problem": None, "tampered", or "untrusted key". Use these, not the text, to detect a rejected message. Pass the ids to acknowledge() once the messages have been shown. Leave out "untrusted key" ones: they can be read later if the user trusts the key. | `AuthError`: If the session, sender, or local keystore is invalid.<br>`KeyError`: If this user has no private key in the local keystore.<br>`IntegrityError`: If the inbox response is malformed. |
| `acknowledge(channel, token, ids)` | Tell the server to delete messages that have been received. | `AuthError`: If the session is invalid.<br>`CryptoError`: If the server rejects the request. |
| `rotate_key(channel, token, me, password)` | Replace the user's RSA key pair and return the new public fingerprint. The new key is saved locally before the server is told, and the old one is kept for messages already encrypted to it. If the connection drops before the server answers, the next send, fetch or rotation finishes the change. | `AuthError`: If the session or password is invalid.<br>`CryptoError`: If the server rejects the new key.<br>`OSError`: If the connection or local keystore fails. |
| `change_password(channel, token, me, old, new)` | Change the account password, then re-encrypt the local keystore with it. | `AuthError`: If the old password is wrong or the new one is too short.<br>`KeyError`: If this user has no private key in the local keystore.<br>`CryptoError`: If the keystore could not be updated after the account was.<br>`OSError`: If the connection fails. |
| `upload(channel, token, name, data)` | Store a file on the server, which encrypts it at rest. Replaces a same-named file. | `AuthError`: If the session is invalid.<br>`CryptoError`: If the file is too large or the server rejects it. |
| `download(channel, token, name)` | Return one of the user's own uploaded files. | `AuthError`: If the session is invalid.<br>`CryptoError`: If the file does not exist.<br>`IntegrityError`: If the stored file was tampered with or the reply is malformed. |
| `list_files(channel, token)` | Return the names of the user's own uploaded files. | `AuthError`: If the session is invalid.<br>`IntegrityError`: If the reply is malformed. |

### `cli.py`

| Function | What it does | Errors raised |
|---|---|---|
| `_write_atomic(path, data)` | Atomically write file data through a temporary path. | `OSError`: If the destination cannot be written. |
| `_connection_options(parser, fp_required)` | Add server connection and fingerprint arguments to a subcommand. | – |
| `_build_parser()` | Build the command-line parser for all supported actions. | – |
| `_notice(text)` | Show a key-trust notice without mixing it into command output. | – |
| `_new_password(prompt)` | Prompt twice for a new password. | `AuthError`: If the two entries differ. |
| `_session(args)` | Prompt for the password, log in, and yield (channel, token, password). | `AuthError`: If the credentials are rejected.<br>`CryptoError`: If the secure connection fails.<br>`OSError`: If the server cannot be reached. |
| `_run_serve(args)` | Run the server, prompting for its storage password if it is not set. | `AuthError`: If the storage password is empty or wrong.<br>`CryptoError`: If the server identity is invalid.<br>`OSError`: If the listener cannot be created. |
| `_run_register(args)` | Prompt for a password and register the requested user. | `AuthError`: If password confirmation or server registration fails.<br>`CryptoError`: If local key storage or the secure connection fails.<br>`OSError`: If the server cannot be reached. |
| `_run_send(args)` | Authenticate and send a message to another user. | `AuthError`: If authentication, recipient lookup, or local key loading fails.<br>`CryptoError`: If encryption, key trust, or message delivery fails.<br>`OSError`: If the server cannot be reached. |
| `_printable(text)` | Indent extra lines and escape control characters in a received message. Otherwise a sender could imitate another sender or an integrity result. | – |
| `_run_inbox(args)` | Fetch and print the inbox, then let the server delete what was shown. | `AuthError`: If authentication or local key loading fails.<br>`CryptoError`: If the inbox cannot be retrieved.<br>`OSError`: If the server cannot be reached. |
| `_run_files(args)` | Upload, download, or list the user's files on the server. | `AuthError`: If authentication fails.<br>`CryptoError`: If the transfer is rejected or fails its integrity check.<br>`OSError`: If a local file or the server cannot be reached. |
| `_run_keys(args)` | Run one of the key-management commands. | `AuthError`: If a password or username is invalid.<br>`CryptoError`: If a key is damaged or the server rejects a change.<br>`KeyError`: If the user has no private key in the local keystore.<br>`ValueError`: If a fingerprint is malformed.<br>`OSError`: If local files or the server cannot be reached. |
| `_run_hash(path, expected_hex)` | Print a file's SHA-256 digest, or check it against an expected digest. Returns 0 on success or a match, and 1 on a mismatch. | `OSError`: If the file cannot be read.<br>`ValueError`: If expected_hex is not a 64-character hexadecimal digest. |
| `_run_file_encryption(source, destination)` | Encrypt a file using a password-derived key and a random salt. | `OSError`: If the source cannot be read or destination cannot be written.<br>`CryptoError`: If key derivation or encryption fails. |
| `_run_file_decryption(source, destination)` | Authenticate and decrypt a password-protected file. | `OSError`: If the source cannot be read or destination cannot be written.<br>`CryptoError`: If key derivation fails.<br>`IntegrityError`: If the file is truncated or authentication fails. |
| `main(argv)` | Run a CLI command and return an exit status. | `SystemExit`: If argparse encounters invalid command-line arguments. |

### `interfaces.py`

This file declares the shared functions listed above for `symmetric`, `hashing`, `asymmetric`, `auth`, `keystore` and `channel`, with insecure placeholder bodies from the start of the project. `_swap_in_real_modules()` runs on import and replaces each placeholder with the real function from its module, so the descriptions above apply. `STUBS` records whether any group of functions is still running on placeholders. `__init__.py` imports this file first, so the placeholders exist before any real module replaces them.

Rules for the modules that use it:

- At the top of a file, import only `common`, the standard library and PyCryptodome, plus `from . import interfaces as api`.
- Call another module's function as `api.aes_encrypt(...)`. Importing it directly with `from .interfaces import aes_encrypt` could keep the placeholder instead of the real function.
- Every network message is a JSON object with a `type` field, and binary values in it are Base64 text.

### Test helpers

| Helper | What it does |
|---|---|
| `conftest._isolated_data_dir` | Gives every test its own empty data directory and a storage password |
| `conftest.running_server()` | Runs a server on a free port and yields a `connect()` function that opens client connections |
| `conftest.two_users` | Provides Alice and Bob, registered and logged in on a live server |
| `test_contract._fresh(prefix)` | Makes a unique username |
| `test_contract._handshake_pair(pinned)` | Connects a client and server channel over a socket pair |
| `test_keys._swap_key_on_server(username, public_pem)` | Acts as a malicious server that hands out a different key |
| `test_security._signed(private_pem, wrapped, blob)` | Builds an envelope with a valid signature over any content |
| `test_security._bad_envelope(kind, alice_priv, bob_pub)` | Builds the bad messages a registered but malicious sender could submit |
| `test_storage._KeepOpen` | Wraps a socket and ignores `close()`, so two commands can share it |

What each test checks is listed in [`docs/test_results.md`](docs/test_results.md).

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

The tests use a fresh temporary `SUITE_DATA_DIR` for each test. They cover crypto round trips and tampering, registration/login, key storage, TCP framing and replay rejection, and an end-to-end server flow including encrypted upload storage. They also check that a malformed or malicious message cannot destroy the rest of an inbox, that substituted keys are refused, that interrupted key rotations recover, and that users cannot reach each other's files. The latest recorded run is in [`docs/test_results.md`](docs/test_results.md).

## Repository layout

```text
securesuite/
  common.py
  interfaces.py
  symmetric.py
  hashing.py
  asymmetric.py
  auth.py
  keystore.py
  known_keys.py
  channel.py
  inbox.py
  server.py
  client.py
  cli.py
tests/
  conftest.py
  test_contract.py
  test_keys.py
  test_security.py
  test_server.py
  test_storage.py
docs/
  test_results.md
requirements.txt
pytest.ini
```

`interfaces.py` is the shared API contract and compatibility layer. Application modules call other modules through `from . import interfaces as api` so the implementations remain replaceable without importing a stale function reference.

## Security notes and limitations

- This is a course project and has not been independently audited. Do not use it to protect real personal, financial, or sensitive information.
- The server's private key is encrypted on disk but held in memory while the server runs. There is no command to change the storage password.
- The server can read uploaded files, because it holds the key that encrypts them. Only messages are end-to-end encrypted. Use `encrypt-file` before uploading if the server must not read a file.
- Login sessions are in memory, so restarting the server logs everyone out.
- The transport handshake uses RSA to wrap a fresh session key and does **not** provide forward secrecy. A later compromise of the server's private key may expose recorded session traffic.
- Server fingerprint pinning is only as trustworthy as the way the fingerprint is delivered to the client. Verify it through a trusted channel.
- The server defaults to loopback (`127.0.0.1`). Binding to `0.0.0.0` exposes the demo to other machines and should only be done in a controlled environment.
- Passwords are protected in the account database using scrypt, but this prototype does not implement rate limiting or account lockout.
- There is no certificate authority. Contact keys are trusted on first use, so a server that is malicious before the first contact can still substitute a key unless users compare fingerprints.
- Rotation does not revoke a stolen key: messages signed by a contact's earlier keys are still accepted. The history is limited to 100 rotations per user.
- A user's keystore exists only on the device where they registered.
