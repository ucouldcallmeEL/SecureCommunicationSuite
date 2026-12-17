# Secure Communication Suite - Implementation Guide (CSE461)

Read sections 0 and 1 together. Then read ONLY your own section (2 to 5).

---

## 0. Setup (everyone, 10 minutes)

```bash
git clone <repo> && cd securesuite_project
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt                         # pycryptodome + pytest
pytest -v                                               # day 0: 14 passed, 6 skipped
```

**Project layout**

```
securesuite/
  common.py        shared exceptions, constants, base64 helpers   (done, don't edit)
  interfaces.py    THE CONTRACT: signatures + insecure dummies     (done, don't edit)
  symmetric.py     Member A   (you create)
  asymmetric.py    Member B   (you create)
  auth.py          Member C   (you create)
  keystore.py      Member C   (you create)
  channel.py       Member D   (you create)
  server.py        Member D   (you create)
  client.py        Member D   (you create)
  cli.py           Member D   (you create)
tests/
  conftest.py      gives every test its own empty data directory
  test_contract.py contract + security tests (some switch on automatically)
```

**How your real code replaces the dummies.** Create your file with functions named exactly
like the ones in `interfaces.py`. On import, `interfaces.py` finds your module and
swaps your functions in automatically; `STUBS["A"|"B"|"C"|"D"]` becomes `False` and the
security tests for your group switch on. You never edit `interfaces.py`.

## 1. Rules for everyone

1. **Never change a signature** in `interfaces.py`. If you need to, tell the group first.
2. **Top-level imports in your file:** only `securesuite.common`, the standard library and
   PyCryptodome (`Crypto.*`).
3. **Calling another member's function:** do this

   ```python
   from . import interfaces as api
   ...
   key = api.derive_key(password, salt)      # resolved at call time
   ```

   Never `from .interfaces import derive_key` (it would freeze the dummy).
   Calling a function from your own file: just call it directly.
4. **Errors:** raise `IntegrityError` for tamper/bad tag/bad signature/replay,
   `CryptoError` for other crypto failures, `AuthError` for bad credentials or unknown
   users (all from `common.py`).
5. **Wire format:** every network message is a JSON dict with a `"type"` field; binary
   values are base64 strings (`b64e(bytes) -> str`, `b64d(str) -> bytes`).
6. **Data directory:** all files the program writes go under
   `os.environ.get("SUITE_DATA_DIR", "data")`. Read the variable **inside the function**
   (not at import time) so tests can redirect it.
7. **Constants** (from `common.py`): `AES_KEY_LEN=32`, `NONCE_LEN=12`, `TAG_LEN=16`,
   `SALT_LEN=16`, `MAX_FRAME`, message types `MSG_LOGIN`, `MSG_REGISTER`,
   `MSG_GET_PUBKEY`, `MSG_SEND`, `MSG_UPLOAD`, `MSG_OK`, `MSG_ERROR`.
8. **Git:** one branch per member (`feat/symmetric`, ...), small PRs into `main` at least
   every day, reviewer rotation A->B->C->D->A. Run `pytest` before every PR.

---

## 2. Member A: `securesuite/symmetric.py` (block cipher, hashing, data at rest)

**Libraries**

```python
import hmac                                         # compare_digest only
from Crypto.Cipher import AES
from Crypto.Hash import SHA256, HMAC
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes
from .common import IntegrityError, CryptoError, AES_KEY_LEN, NONCE_LEN, TAG_LEN
```

**Functions to write (names must match exactly)**

| Function | Steps |
|---|---|
| `random_key() -> bytes` | `return get_random_bytes(AES_KEY_LEN)` |
| `aes_encrypt(key, plaintext, aad=b"") -> bytes` | 1) raise `CryptoError` if `len(key) != 32`. 2) `nonce = get_random_bytes(12)`. 3) `c = AES.new(key, AES.MODE_GCM, nonce=nonce)`. 4) `c.update(aad)`. 5) `ct, tag = c.encrypt_and_digest(plaintext)`. 6) `return nonce + tag + ct`. **New cipher object on every call** (this fixes the bug in the spec's skeleton, which reused one EAX object). |
| `aes_decrypt(key, blob, aad=b"") -> bytes` | 1) raise `IntegrityError` if `len(blob) < 28`. 2) split: `nonce=blob[:12]`, `tag=blob[12:28]`, `ct=blob[28:]`. 3) new `AES.new(key, AES.MODE_GCM, nonce=nonce)`, `c.update(aad)`. 4) `try: return c.decrypt_and_verify(ct, tag)` / `except ValueError as e: raise IntegrityError("bad tag") from e`. |
| `derive_key(password, salt) -> bytes` | `scrypt(password, salt, 32, N=2**14, r=8, p=1)`. `password` is a `str`. |
| `sha256(data) -> bytes` | `SHA256.new(data).digest()` |
| `hmac_sha256(key, data) -> bytes` | `HMAC.new(key, msg=data, digestmod=SHA256).digest()` |
| `hmac_verify(key, data, tag) -> bool` | `hmac.compare_digest(hmac_sha256(key, data), tag)` (never `==`) |
| `encrypt_file(key, src, dst)` | read `src` bytes, `aes_encrypt`, write `dst` (write to `dst + ".tmp"` then `os.replace` so a crash can't leave half a file) |
| `decrypt_file(key, src, dst)` | read `src`, `aes_decrypt`, write `dst` |

**Tests that must pass:** `pytest -v -k "aes or sha256 or hmac or derive or file"`. When your
file exists these also switch on: ciphertext is not plaintext and the nonce is fresh,
tamper/wrong key/wrong AAD raise `IntegrityError`, file round trip.

**Extra tasks for A** (to balance the load): own the Phase 4 test report. After the others
merge, add tests in `tests/test_security.py` (flip one byte in every blob type, wrong
passwords, replays) and keep a table of test name -> result for the report.

**Ask your TA once:** "does 'implement AES/SHA-256' allow PyCryptodome?" The skeleton uses it,
so it should, but get it in writing. If not, A also writes AES from scratch (keep the same
function signatures).

---

## 3. Member B: `securesuite/asymmetric.py` (RSA, signatures, hybrid encryption)

**Libraries**

```python
import hashlib
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from . import interfaces as api                 # for random_key, aes_encrypt, aes_decrypt
from .common import CryptoError, IntegrityError, b64e, b64d
```

**Functions**

| Function | Steps |
|---|---|
| `generate_keypair() -> (priv_pem, pub_pem)` | `k = RSA.generate(2048)`; `priv = k.export_key()`; `pub = k.publickey().export_key()`; `return priv, pub` (both are PEM `bytes`; they start with `-----BEGIN`). |
| `wrap_key(public_pem, key) -> bytes` | `PKCS1_OAEP.new(RSA.import_key(public_pem), hashAlgo=SHA256).encrypt(key)` |
| `unwrap_key(private_pem, wrapped) -> bytes` | same cipher object type with the private key, `.decrypt(wrapped)`; catch `ValueError` and raise `CryptoError`. |
| `sign(private_pem, data) -> bytes` | `h = SHA256.new(data)`; `return pss.new(RSA.import_key(private_pem)).sign(h)` |
| `verify(public_pem, data, sig) -> bool` | `h = SHA256.new(data)`; `try: pss.new(RSA.import_key(public_pem)).verify(h, sig); return True` / `except (ValueError, TypeError): return False` (never raises on a bad signature). |
| `fingerprint(public_pem) -> str` | `hashlib.sha256(public_pem).hexdigest()` |
| `hybrid_encrypt(recipient_pub, sender_priv, msg) -> dict` | 1) `k = api.random_key()`. 2) `blob = api.aes_encrypt(k, msg)`. 3) `wrapped = wrap_key(recipient_pub, k)`. 4) `sig = sign(sender_priv, wrapped + blob)`. 5) `return {"wrapped_key": b64e(wrapped), "blob": b64e(blob), "sig": b64e(sig)}`. |
| `hybrid_decrypt(recipient_priv, sender_pub, env) -> bytes` | 1) decode `wrapped`, `blob`, `sig` with `b64d`. 2) `if not verify(sender_pub, wrapped + blob, sig): raise IntegrityError("bad signature")`. 3) `k = unwrap_key(recipient_priv, wrapped)`. 4) `return api.aes_decrypt(k, blob)`. |

Signing `wrapped + blob` (not just `blob`) stops an attacker from swapping the wrapped key.
It stays compatible with the envelope format, so nobody else changes anything.

**Tests that must pass:** `pytest -v -k "wrap or sign or hybrid or fingerprint or pem"`. When your
file exists: PEM format, wrong recipient fails, tampered blob and wrong sender key raise
`IntegrityError`.

**Notes:** RSA-OAEP with a 2048-bit key can only encrypt about 190 bytes, which is why we only
wrap a 32-byte AES key. Optional bonus if time permits: add ECC (`Crypto.PublicKey.ECC`,
`Crypto.Signature.DSS`) as an alternative and compare speeds in your demo.

---

## 4. Member C: `securesuite/auth.py` and `securesuite/keystore.py`

### 4a. `auth.py` (users, passwords, sessions)

**Libraries**

```python
import os, re, sqlite3, secrets, time, hmac, threading
from Crypto.Protocol.KDF import scrypt          # direct use, so C never waits for A
from .common import AuthError, SALT_LEN
```

**Storage:** SQLite file `<SUITE_DATA_DIR>/users.db` (create the folder with
`os.makedirs(..., exist_ok=True)`), table:

```sql
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, salt BLOB NOT NULL,
  pw_hash BLOB NOT NULL, public_pem BLOB NOT NULL)
```

Open a new connection per call (`sqlite3.connect(path)`) because the server is multi-threaded,
and keep a module-level `threading.Lock()` around writes. In-memory sessions:
`_TOKENS = {}` mapping `token -> (username, expiry_timestamp)`.

| Function | Steps |
|---|---|
| `register(username, password, public_pem)` | 1) validate: username matches `^[A-Za-z0-9_]{3,32}$`, password length >= 8, else `AuthError`. 2) `salt = os.urandom(16)`. 3) `pw_hash = scrypt(password, salt, 32, N=2**14, r=8, p=1)`. 4) `INSERT`; catch `sqlite3.IntegrityError` (duplicate user) and raise `AuthError`. Never store the plaintext password. |
| `login(username, password) -> str` | 1) fetch the row. 2) if the user doesn't exist, still compute one scrypt with a dummy salt so timing doesn't reveal which usernames exist, then raise `AuthError("bad credentials")`. 3) recompute the hash and compare with `hmac.compare_digest`. 4) bad -> same `AuthError` message. 5) good -> `token = secrets.token_hex(16)`; `_TOKENS[token] = (username, time.time()+3600)`; return it. |
| `check_token(token) -> str \| None` | look up; return the username if it exists and isn't expired, else delete it and return `None`. |
| `get_public_key(username) -> bytes` | `SELECT public_pem`; raise `AuthError("unknown user")` if missing. |

User-registration test fixtures use passwords of at least 8 characters to match the registration
policy; keystore-only tests may use shorter test passwords.

**Bonus (cheap and impressive):** lock an account for 30 s after 5 failed logins (a dict
`username -> (fail_count, locked_until)`).

### 4b. `keystore.py` (keys encrypted at rest)

**Libraries**

```python
import os, json, threading
from . import interfaces as api                 # derive_key, aes_encrypt, aes_decrypt, sha256
from .common import AuthError, SALT_LEN, b64e, b64d
```

**Storage:** one JSON file per user, `<SUITE_DATA_DIR>/keystores/<username>.json`:

```json
{ "rsa_private": {"salt": "<b64>", "check": "<b64>", "blob": "<b64>"} }
```

| Function | Steps |
|---|---|
| `keystore_save(username, password, name, key)` | 1) `salt = os.urandom(16)`. 2) `dk = api.derive_key(password, salt)`. 3) `blob = api.aes_encrypt(dk, key, aad=f"{username}:{name}".encode())` (the AAD ties the blob to its owner and name). 4) `check = api.sha256(dk + b"verify")`. 5) load the existing JSON (or `{}`), set `entry[name]`, write to `path + ".tmp"` then `os.replace(...)`, then `os.chmod(path, 0o600)`. Use a `threading.Lock()`. |
| `keystore_load(username, password, name) -> bytes` | 1) read the JSON; unknown name -> `KeyError`. 2) `dk = api.derive_key(password, salt)`. 3) if `api.sha256(dk + b"verify") != check` -> `AuthError("wrong password")`. 4) `return api.aes_decrypt(dk, blob, aad=...)` (tampering raises `IntegrityError`). |

**Key rotation (bonus):** `keystore_save` with an existing name overwrites it; the server
calls it with the new key after generating one.

**Tests that must pass:** `pytest -v -k "register or login or keystore or token"`.

---

## 5. Member D: network, handshake, server, client, CLI

### 5a. `channel.py`

**Libraries**

```python
import json, struct
from . import interfaces as api                 # random_key, aes_encrypt/decrypt, wrap_key, unwrap_key,
                                                # fingerprint, hmac_sha256
from .common import IntegrityError, MAX_FRAME
```

| Function / class | Steps |
|---|---|
| `_recv_exact(sock, n)` | loop `sock.recv(n - len(buf))` until `n` bytes arrive; an empty chunk means closed -> `ConnectionError`. (A single `recv` may return fewer bytes. This is the #1 socket bug.) |
| `send_frame(sock, data)` | `sock.sendall(struct.pack(">I", len(data)) + data)` |
| `recv_frame(sock)` | read 4 bytes, `struct.unpack(">I", ...)`, reject `n > MAX_FRAME`, then `_recv_exact(sock, n)` |
| `class SecureChannel(sock, session_key)` | `send(obj)`: add `seq`, `json.dumps`, `api.aes_encrypt`, `send_frame`, increment `send_seq`. `recv()`: `recv_frame`, `api.aes_decrypt`, `json.loads`, check `seq == recv_seq` else `IntegrityError`, increment. |
| `server_handshake(sock, server_priv, server_pub)` | `send_frame(sock, server_pub)`; `wrapped = recv_frame(sock)`; `session_key = api.unwrap_key(server_priv, wrapped)`; return `SecureChannel`. |
| `client_handshake(sock, pinned_fingerprint)` | `server_pub = recv_frame(sock)`; if `api.fingerprint(server_pub) != pinned_fingerprint` raise `IntegrityError`; `session_key = api.random_key()`; `send_frame(sock, api.wrap_key(server_pub, session_key))`; return `SecureChannel`. |

The dummy versions in `interfaces.py` already do exactly this, so start by copying them
into `channel.py`, then harden:

- **Direction keys (required):** with one shared key and counters starting at 0, an
  attacker can reflect a client's own frame back to it and it will be accepted. Derive
  separate keys with HMAC-SHA-256 (the implementation uses distinct `secure-channel:c2s`
  and `secure-channel:s2c` labels), and use a role flag:
  `SecureChannel(sock, session_key, is_client=False)`. The handshakes set the correct role.
- Enforce `MAX_FRAME` for outgoing frames too, and set a finite socket timeout.
- Frame size limit and a socket timeout (`sock.settimeout(30)`).

### 5b. `server.py`

**Libraries:** `socket`, `threading`, `queue`, `os`, `json`, plus `api` and `common`.

Step by step:

1. **Server identity:** on startup, load `<SUITE_DATA_DIR>/server_priv.pem` and `server_pub.pem`,
   or create them with `api.generate_keypair()` and save (`chmod 600` for the private key). **Print
   `api.fingerprint(server_pub)`** so clients can pin it.
2. **Listen:** `s = socket.socket(AF_INET, SOCK_STREAM)`; `s.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)`;
   `s.bind((host, port))`; `s.listen()`; loop `conn, addr = s.accept()` and start
   `threading.Thread(target=handle_client, args=(conn, server_priv, server_pub), daemon=True)`.
   The CLI defaults to `127.0.0.1`; use `--host 0.0.0.0` only when intentionally exposing it
   beyond the local machine.
3. **`handle_client(conn)`:** `ch = api.server_handshake(...)`, then loop `msg = ch.recv()` and
   dispatch on `msg["type"]`. Wrap everything in `try/except`: on `IntegrityError`, `AuthError`
   or `ConnectionError` reply `{"type": "ERROR", "reason": "..."}` or close the connection.
4. **Message types:**

| Request (client -> server) | Server action | Reply |
|---|---|---|
| `{"type":"REGISTER","username","password","public_pem": b64}` | `api.register(...)` | `{"type":"OK"}` |
| `{"type":"LOGIN","username","password"}` | `token = api.login(...)` | `{"type":"OK","token":...}` |
| `{"type":"GET_PUBKEY","token","username"}` | check token, `api.get_public_key` | `{"type":"OK","public_pem": b64}` |
| `{"type":"SEND_MSG","token","to","env":{...}}` | check token, put into the recipient's inbox | `{"type":"OK"}` |
| `{"type":"FETCH","token"}` | pop the user's inbox | `{"type":"OK","messages":[...]}` |
| `{"type":"UPLOAD_FILE","token","name","data": b64}` | store the file encrypted at rest | `{"type":"OK"}` |

   Every type except `REGISTER`/`LOGIN` must call `api.check_token(msg["token"])` first.
   (`FETCH` has no constant in `common.py`; add `MSG_FETCH = "FETCH"` there in a small PR.)
5. **Inbox (uses the thread + queue pattern from the spec's skeleton):**
   `inboxes: dict[str, queue.Queue]` guarded by a `threading.Lock()`; the server only relays the
   `env` dict, which is end-to-end encrypted, so it never sees plaintext.
6. **Data at rest:** files go to `<SUITE_DATA_DIR>/files/`, written with `api.encrypt_file`
   using a storage key from `api.keystore_load("server", <password from env var>, "storage_key")`
   (create it on first run with `api.random_key()` + `api.keystore_save`).

### 5c. `client.py`

1. `connect(host, port, pinned_fp)` -> `socket.create_connection(...)` then `api.client_handshake(...)`.
2. `register(ch, username, password)`: `priv, pub = api.generate_keypair()`; send `REGISTER` with
   `b64e(pub)`; then `api.keystore_save(username, password, "rsa_private", priv)` so the private
   key is stored encrypted locally.
3. `login(ch, username, password)` -> token. `send_message(ch, token, me, password, to, text)`:
   get the recipient's key (`GET_PUBKEY`), load your own private key with `api.keystore_load`,
   `env = api.hybrid_encrypt(recipient_pub, my_priv, text.encode())`, send `SEND_MSG`.
4. `fetch(ch, token, me, password)`: for each message, get the sender's public key and
   `api.hybrid_decrypt(my_priv, sender_pub, env)`. Messages that fail with `IntegrityError` are
   shown as "TAMPERED", not silently dropped.

### 5d. `cli.py` (demo for every user story)

Use `argparse` with sub-commands and `getpass.getpass()` for passwords:

```
python -m securesuite.cli serve
python -m securesuite.cli register  --user alice --server localhost --fp <fingerprint>
python -m securesuite.cli send      --user alice --to bob --text "hi"
python -m securesuite.cli inbox     --user bob
python -m securesuite.cli encrypt-file / decrypt-file / hash   # standalone tools, no server
```

`encrypt-file`, `decrypt-file` and `hash` map directly to the spec's user stories (block
cipher, data at rest, integrity), so the demo can show every story in 5 minutes.

**Tests that must pass:** the whole `pytest -v` run, including `test_wire_traffic_is_encrypted`
and `test_replay_is_rejected`. Also add `tests/test_server.py`: start the server in a thread on
port 0 and run register -> login -> send -> fetch with two clients.

---

## 6. Timeline (today is Dec 10, deadline Dec 18)

| Dates | A | B | C | D |
|---|---|---|---|---|
| Dec 10-12 | symmetric.py + tests | asymmetric.py + tests | auth.py | channel.py (real framing) + server skeleton |
| Dec 12-14 | file encryption, security tests | hybrid + review of A | keystore.py | server dispatch + client |
| Dec 14-16 | test report, bug triage | demo + ECC bonus | lockout bonus, review | cli.py + test_server.py |
| Dec 16-17 | everyone: integration fixes, record demo, final run of `pytest -v` and the CLI demo | | | |
| Dec 18 | submit | | | |

## 7. Definition of done (per member)

- All tests in your group pass with `STUBS[<your letter>] == False`.
- No `from .interfaces import <function>` anywhere in your file.
- No hard-coded keys, no plaintext passwords, no `==` on secrets (use `hmac.compare_digest`).
- Every function is described in `README.md` ("Function reference"): what it does and what it raises.
- Reviewed and merged via PR.
