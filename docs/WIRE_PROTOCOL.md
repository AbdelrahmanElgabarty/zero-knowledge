# Wire protocol (Milestones 1 and 2)

Everything here is what the clients (`treasury/member.py`, and in Milestone 2 the
founder) send and what `treasury/server.py` answers. The server listens on
`127.0.0.1:5050`.

The first frame of a connection decides what it is. If it is an object whose
`"op"` is `upload-commitments` or `upload-vault`, it is a founder upload
connection (section 3). Otherwise it is a member's handshake (section 1).

## Conventions

- **Framing.** Every message on the socket is a 4-byte big-endian length followed
  by that many bytes (`treasury/framing.py`). Plain frames hold JSON
  (`send_json` / `recv_json`). Encrypted frames hold raw bytes
  (`send_bytes` / `recv_bytes`).
- **Numbers.** `X_M`, `R`, `z`, `e` and `N` are lowercase hex
  strings without `0x`. `X`, `Y` (P-256 points) are hex of the uncompressed
  point. Signatures are hex of the DER ECDSA signature (SHA-256).
- **Signed bytes.** Everything signed or hashed is
  `json.dumps(value, sort_keys=True, separators=(",", ":")).encode()`.
- `GROUP` is the sorted student IDs joined with `-`. It is in every certificate
  and every signed transcript.
- **Group.** RFC 3526 group 14: `p` (2048 bits), `q = (p-1)/2`, `g = 4`. A
  received group element `u` is accepted only if `1 < u < p` and `u^q mod p == 1`.

## 1. Handshake (plain JSON frames)

| # | From | Message |
|---|------|---------|
| 1 | member | `{"cert": <member certificate>, "X": <hex P-256 point>}` |
| 2 | server | `{"cert": <server certificate>, "Y": <hex P-256 point>, "sig": <hex>}` |
| 3 | member | `{"sig": <hex>}` |

A certificate is `{"group", "name", "public_key" (PEM), "expires" (YYYY-MM-DD), "sig"}`,
signed by the founder over the other four fields.

- Step 2 `sig` is the server's signature over `["hs-server", GROUP, name, X, Y]`.
- Step 3 `sig` is the member's signature over `["hs-member", GROUP, name, X, Y]`.
- `name` is the name in the client's certificate: a member (`M1`, `M2`, ...).

The server refuses (closes the connection, no reply) if the member certificate
has a bad founder signature, the wrong group, an expired date, or a name that is
not `M<number>` (a certificate named `founder` is refused like any other), or if
`X` is not a P-256 point, or if the step 3 signature is wrong. The member refuses if the server certificate (name `server`) or the
step 2 signature is bad. Each side's ephemeral private key is erased after the
shared secret is derived.

**Keys.** `ECDH(y, X)` then HKDF-SHA256, no salt,
`info = "ICS505|" + GROUP + "|channel|" + SHA256(canonical(["hs", GROUP, name, X, Y]))`,
64 bytes: the first 32 are the member-to-server key, the last 32 the
server-to-member key.

## 2. Encrypted frames

After the handshake every frame is `send_bytes` of
`nonce (12 bytes) || AES-256-GCM ciphertext+tag`. The nonce is a big-endian
counter per direction, starting at 0. The plaintext is a JSON object with an
`"op"` field. A wrong counter (replay, reorder, skip) or a failed tag closes
the connection. Every message below gets exactly one reply.

### register

```
member -> {"op": "register", "X_M": "<lowercase hex>"}
server -> {"op": "register-result", "ok": true|false}
```

`ok` is false if `X_M` is not a valid group element or the name already has an
`X_M`. The server keeps the first `X_M` per name, in memory only.

### Interactive login

```
member -> {"op": "login-interactive", "R": <hex>}
server -> {"op": "login-challenge", "e": <hex>}          (e is 128 bits)
member -> {"op": "login-proof", "z": <hex>}
server -> {"op": "login-result", "ok": true|false}
```

The server stores `R`, then makes `e`, and checks `g^z = R * X_M^e mod p` with
the stored `R` and `e` (both used once). Any other `R` field in `login-proof` is
ignored. If `R` is bad, or the name has no `X_M`, the server answers
`{"op": "login-result", "ok": false}` instead of `login-challenge`.

### Non-interactive login

```
member -> {"op": "login-noninteractive-start"}
server -> {"op": "login-nonce", "N": <hex>}              (N is 128 bits, fresh)
member -> {"op": "login-noninteractive-proof", "R": <hex>, "z": <hex>}
server -> {"op": "login-result", "ok": true|false}
```

`e = H("login", name, X_M, R, N)` with `H` from `treasury/encoding.py`. The
check is `g^z = R * X_M^e mod p`. Each `N` works once; a proof sent again, or
on another connection, gets `ok: false`.

### Signed request

```
member -> {"op": "<request op, e.g. spend>", "seq": <int>, "body": {...}, "sig": "<hex>"}
server -> {"op": "request-result", "ok": true|false}
```

There is no envelope: the encrypted message is the request itself, e.g.
`{"op": "spend", "seq": 1, "body": {"amount": 50, "reason": "pizza"}, "sig": "<hex>"}`.
The server treats any `op` that is not a control op (`register`, `login-interactive`,
`login-proof`, `login-noninteractive-start`, `login-noninteractive-proof`, and the
Milestone 2 upload ops `upload-commitments`, `upload-vault`) as a request.
A member session that sends `upload-commitments` or `upload-vault` gets
`{"op": "upload-result", "ok": false}`.
A message with one of these names is never a request. The five Milestone 1 names are
also listed in `treasury/requests.py` `CONTROL_OPS`, and `send_request` refuses them.
A request with an unknown `op` is not an error frame: it gets the same checks and
`ok: false` if it fails them (for example when the member has not logged in).

The request has exactly these four fields. `sig` is the member's signature over
`["request", GROUP, name, seq, op, body]`. `GROUP` and `name` are signed but not
sent: the server uses its own `GROUP` and the name from the member's certificate
on this connection, so a request signed for another name or group fails, and a
request that carries `group` or `name` fields is refused. The server accepts
only if the member logged in on this connection, the signature is valid, and
`seq` is greater than the last accepted `seq` for that member. Accepted requests
are appended to the ledger.

### get-commitments (logged-in member, signed request)

```
member -> {"op": "get-commitments", "seq": <int>, "body": {}, "sig": "<hex>"}
server -> {"op": "commitments", "t": <int>, "n": <int>, "C": ["<hex>", ...], "sig": "<hex>"}
server -> {"op": "commitments", "ok": false}      (request refused, or nothing uploaded yet)
```

It is a signed request like any other after login (Milestone 1, "Signed requests";
Milestone 2 uses them for every message): same transcript, same `seq` rule, and an
accepted one is added to the ledger. Only the reply differs. `t`, `n`, `C` and
`sig` are exactly as uploaded, so each member verifies the founder's signature
itself with `founder.pub` over `["commitments", GROUP, t, n, C]`. A successful
reply has no `ok` field. `seq` is used up even when nothing is uploaded yet.

### get-vault (logged-in member, signed request)

```
member -> {"op": "get-vault", "seq": <int>, "body": {}, "sig": "<hex>"}
server -> {"op": "vault", "c1": "<hex>", "c2": "<hex>", "file": "<hex>", "sig": "<hex>"}
server -> {"op": "vault", "ok": false}      (request refused, or nothing uploaded yet)
```

It is a signed request, handled like `get-commitments`: same transcript, same
`seq` rule, and an accepted one is added to the ledger. `c1`, `c2`, `file` and
`sig` are exactly as uploaded, so a member can verify the founder's signature
itself with `founder.pub`. A successful reply has no `ok` field. `seq` is used up
even when nothing is uploaded yet.

### complaint (logged-in member, signed request)

```
member -> {"op": "complaint", "seq": <int>, "body": {}, "sig": "<hex>"}
server -> {"op": "request-result", "ok": true|false}
```

A member sends it when its share check `g^(s_i) = h_i` fails. It is an ordinary
signed request: same transcript, same `seq` rule, same replies, and an accepted
one is added to the ledger. For an accepted complaint the server also logs a
warning that the member reports a failed share check (the server cannot verify
the claim), with `h_i` computed from the
stored commitments (or that `h_i` is unknown because none are stored) and the
request signature. The member and its index `i` come from the logged-in session;
the body is ignored. The server does nothing else: it does not block the member
or notify anyone.

### open (logged-in member, signed request)

```
member -> {"op": "open", "seq": <int>, "body": {}, "sig": "<hex>"}
server -> {"op": "request-result", "ok": true|false}
```

A member asks to open the vault. It is an ordinary signed request: same
transcript, same `seq` rule, and an accepted one is added to the ledger. The body
is ignored. `ok` is false if the request is refused, or if it is accepted but no
vault or no commitments are stored (then no opening starts; the request stays in
the ledger and its `seq` is used up).

Otherwise the server starts a new opening with no shares and remembers who asked
and the request. It replaces any earlier opening and discards that opening's
shares, which the log says with their number. The requester's own share is not
added automatically: it sends `decryption-share` like every other member. The
opening is kept in memory only.

Members get `c_1` with `get-vault`. How a member learns that an opening is running
is outside this protocol: the server sends no notice and has no request that asks.

### decryption-share (logged-in member, signed request)

```
member -> {"op": "decryption-share", "seq": <int>,
           "body": {"d": "<hex>", "T1": "<hex>", "T2": "<hex>", "z": "<hex>"}, "sig": "<hex>"}
server -> {"op": "request-result", "ok": true|false}
```

A member that agrees to the opening sends `d = c_1^(s_i) mod p` with the proof
`T1 = g^w`, `T2 = c_1^w`, `z = w + e s_i mod q` for a random `w`, where
`e = H("dec", i, c_1, h_i, d, T1, T2)`. `e` is not sent. The index `i` comes from
the logged-in session name, never from the body.

It is an ordinary signed request. `ok` is false if the request is refused, or if
it is accepted but the share is refused because:

- no opening is active;
- the body does not have exactly the keys `d`, `T1`, `T2`, `z`;
- a value is not a lowercase hex string without `0x` and without leading zeros
  (`format(x, "x")`; `z` may be `"0"`);
- `d`, `T1` or `T2` is not a valid group element (`1 < u < p`, `u^q mod p == 1`);
- `z` is not below `q`;
- this member already has a share in the current opening (the first one is kept);
- the proof fails: `g^z = T1 * h_i^e` and `c_1^z = T2 * d^e` (mod p) must both hold,
  with `h_i` taken from the stored commitments.

A refused share stores nothing, so the member may send a corrected one (with a new
`seq`). `ok: true` means the proof was checked and the share is stored in the current
opening. The server answers a failed proof with `ok: false` only; it does not say
why, and the log line `decryption share from M3: d=... proof FAILED, rejected` (the
Overview's example) is for the examiner.

When the opening has `t` stored shares (`t` from the stored commitments), the server
combines them: S is those `t` members, `lambda_i` are the Lagrange coefficients mod `q`,
`D = product of d_i^(lambda_i) mod p`, `m = c_2 * D^(-1) mod p`. It derives the file key
from `m` and decrypts the stored vault. No reply carries the result: the server logs
`S`, `m` and the plaintext hash as 8 hex digits and the plaintext size, never `m` or the
file in full. If the vault does not decrypt, the log says so and the opening stays as it
is. Shares after the `t`-th are stored but do not open it again.

### Closing

Any frame the server cannot read (bad JSON, no string `op`, bad counter, bad tag)
closes the connection without a reply. A member that is not accepted (login or
request) gets `ok: false` and the connection stays open.

## 3. Founder upload connection (Milestone 2, plain JSON frames)

The founder has no certificate, runs no handshake and does not register or log
in. It opens a connection and sends an upload as its first frame, a plain JSON
frame (`send_json`). The uploaded values are public; the founder's signature on
each upload, checked with `founder.pub`, protects them against change.

- Every upload gets one plain JSON reply. The connection stays open and may send
  further uploads, also after a rejected one.
- Any later frame that is not an object with a string `op` equal to
  `upload-commitments` or `upload-vault` closes the connection without a reply.
  Registration, login, signed requests, `get-commitments` and `get-vault` are not
  possible here, and nothing from this connection reaches the ledger or the registrations.
- No `--weak` flag changes this connection.

### upload-commitments

```
founder -> {"op": "upload-commitments", "t": <int>, "n": <int>,
            "C": ["<hex C_0>", ..., "<hex C_(t-1)>"], "sig": "<hex>"}
server  -> {"op": "upload-result", "ok": true|false}
```

`C_k = g^(a_k) mod p` (`a_0 = s`). `sig` is the founder's ECDSA P-256 signature
(SHA-256) over the canonical bytes of
`["commitments", GROUP, t, n, ["<hex C_0>", ...]]`. `GROUP` is signed but not
sent. The hex strings are signed exactly as sent; each `C_k` must be lowercase
hex without `0x` and without leading zeros (`format(C_k, "x")`).

The server stores the upload only if all of these hold; otherwise `ok: false`,
nothing changes and the reason is logged:

- `t` and `n` are integers with `1 <= t <= n`;
- `C` is a list of exactly `t` hex strings;
- `sig` verifies with the founder's public key;
- every `C_k` is a valid group element (`1 < C_k < p`, `C_k^q mod p == 1`).

Commitments are accepted once, and kept in memory only. A later valid upload with
a different `t`, `n` or `C` gets `ok: false` and is logged. A later valid upload
with the same `t`, `n` and `C` gets `ok: true` (so the founder may repeat an
upload whose reply was lost); the stored copy, including the first `sig`, is kept.

### upload-vault

```
founder -> {"op": "upload-vault", "c1": "<hex c_1>", "c2": "<hex c_2>",
            "file": "<hex of the encrypted file>", "sig": "<hex>"}
server  -> {"op": "upload-result", "ok": true|false}
```

`c_1 = g^r mod p` and `c_2 = m * h^r mod p`. `file` is the encrypted file's bytes
in lowercase hex, two digits per byte; the server does not look inside it. `sig`
is the founder's ECDSA P-256 signature (SHA-256) over the canonical bytes of
`["vault", GROUP, "<hex c_1>", "<hex c_2>", "<hex SHA-256 of the encrypted file>"]`.
The SHA-256 is of the file's bytes, not of the `file` string. `GROUP` is signed
but not sent. `c1` and `c2` are signed exactly as sent; each must be lowercase hex
without `0x` and without leading zeros.

The server stores the upload only if all of these hold; otherwise `ok: false`,
nothing changes and the reason is logged:

- `c1` and `c2` are hex strings spelled as above;
- `file` is a non-empty lowercase hex string of even length (there is no separate
  size limit; the whole message must fit in one frame, at most 4 MiB, and hex
  doubles the file);
- `sig` verifies with the founder's public key;
- `c1` and `c2` are valid group elements (`1 < u < p`, `u^q mod p == 1`).

The vault is accepted once, and kept in memory only. A later valid upload with a
different `c1`, `c2` or `file` gets `ok: false` and is logged. A later valid
upload with the same `c1`, `c2` and `file` gets `ok: true`; the stored copy,
including the first `sig`, is kept.

## 4. `--weak` flags the server honors

| Flag | Server behavior |
|------|-----------------|
| `unsigned-handshake` | does not check the member's step 3 signature |
| `fixed-nonce` | always sends the same `N`, never marks it used |
| `short-challenge` | interactive `e` is 8 bits |
| `no-nonce` | `N` is always `0`, no nonce is needed or checked |
| `no-encryption` | after the handshake, frames are plain JSON (see below) |

Without a flag the server does the opposite of each row.

`no-encryption` is not in `config.WEAKNESS_NAMES`; `server.py` and `member.py`
each add it themselves. It is for capture 1 (`1_plain`).

### Plain mode (`--weak no-encryption`)

Run it on both programs (`server --weak no-encryption`, `member --weak no-encryption`).
Founder upload connections (section 3) are plain in every mode.
The handshake in section 1 is unchanged and still signed. After it, no session
keys are used: every message of section 2 travels as a plain JSON frame
(4-byte length plus JSON, as in `send_json`), so `R`, `z`, `X_M` and the signed
request are readable in Wireshark. The same handlers and checks run. The server
logs `WEAK MODE: no-encryption` at start and one `PLAIN frame` line per message.
A server without the flag still treats such a frame as an encrypted one and
closes the connection (`unexpected counter`).

## 5. Milestone 3: private spending vote

All messages are signed requests after login, as in section 2. The server handles
`spend` and `ballot`. `get-tally`, `tally-share` and the result are the agreed
design and are not built yet.

### spend opens a vote

The message and its reply (`request-result`) are unchanged. Each accepted `spend`
opens a vote with a fresh random 32-bit number, which the server logs. One vote at
a time: a new `spend` replaces the old vote and its ballots.

### ballot

```
member -> {"op": "ballot", "seq": <int>,
           "body": {"vote": <int>, "c1": "<hex>", "c2": "<hex>", "ballot_sig": "<hex>"}, "sig": "<hex>"}
server -> {"op": "request-result", "ok": true|false}
```

`c1 = g^r`, `c2 = g^v * h^r mod p`, `v` is 1 (yes) or 0 (no). `ballot_sig` is ECDSA
over `["ballot", GROUP, name, vote, c1, c2]` with `c1`, `c2` as the hex strings sent.
`name` comes from the session. Refused: wrong fields, bad hex, bad signature, bad
group element, wrong vote number, second ballot, no commitments stored, index above `n`.

### Tally (not built yet)

When all `n` members have voted, the server multiplies the ballots into `C1`, `C2`.
There is no close message.

```
member -> {"op": "get-tally", "seq": <int>, "body": {}, "sig": "<hex>"}
server -> {"op": "tally", "vote": <int>, "C1": "<hex>", "C2": "<hex>"}   or {"op": "tally", "ok": false}

member -> {"op": "tally-share", "seq": <int>,
           "body": {"vote": <int>, "d": "<hex>", "T1": "<hex>", "T2": "<hex>", "z": "<hex>"}, "sig": "<hex>"}
server -> {"op": "request-result", "ok": true|false}
```

Shares use the maths and checks of `decryption-share` with `C1` in place of `c_1`.
After `t` accepted shares the server gets `g^T`, tries `T = 0 .. n`, and logs `T`
and passed (`T >= 3`) or rejected. No message carries the result.
