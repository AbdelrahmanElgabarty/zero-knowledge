# Treasury Project: Design Sheet

ICS505 Cryptography, German International University

## 1. Group

**GROUP = `16003070-16006612-16007284-16008929`**

| Name | ID |
|---|---|
| Ziad Mohsen | 16003070 |
| Nourine Rasmy | 16006612 |
| Engy Rashdan | 16007284 |
| Abdelrahman ElGabarty | 16008929 |

## 2. Every value in the system

**Public** means the value may be seen by anyone, even if it normally travels inside the encrypted channel. **Secret** means it must stay with the parties listed under "Known by". `Mi` is member i; exponents are mod q, group elements mod p.

### Common

| Value | Who chooses it | Known by | When created | Public / secret |
|---|---|---|---|---|
| `GROUP` | The group (`config.py`) | Everyone | Before any program runs | Public |
| `p`, `q = (p-1)/2`, `g = 4` | RFC 3526 group 14 and the handout | Everyone | Fixed | Public |
| `t`, `n` (default 3, 5) | Operator (`founder --t --n`) | Everyone | At founder setup; sent with the commitments | Public |

### Milestone 1: keys, handshake, login, requests

| Value | Who chooses it | Known by | When created | Public / secret |
|---|---|---|---|---|
| Founder P-256 private key | Founder | Founder only (`runtime/founder/founder_private.pem`) | First founder run | Secret |
| Founder public key `founder.pub` | Derived from the private key | Everyone | First founder run | Public |
| Server P-256 private key | Server | Server only (`runtime/server/private_key.pem`) | `server --keygen` | Secret |
| Member P-256 private key | Mi | Mi only (`runtime/Mi/private_key.pem`) | `member --name Mi --keygen` | Secret |
| Server and member public keys | Derived by their owner | Everyone (`public_key.pem`, then inside the certificate) | At `--keygen` | Public |
| ECDSA signing nonce (not the login `k`); reusing one leaks the private key (attack A2) | The `cryptography` library, inside `sign` | Signer only; never stored | Every signature | Secret |
| Certificate `{group, name, public_key, expires, sig}` for `server` and `M1..Mn`; `expires` is `2026-12-31` by default; `sig` is the founder's signature | Founder | Everyone (sent in the handshake) | Founder certificate run | Public |
| `x` | Member | That member only; deleted after key derivation | Every connection | Secret |
| `X = xP` (hex, uncompressed point) | Derived from `x` | Everyone | Every connection | Public |
| `y` | Server | Server only; deleted after key derivation | Every connection | Secret |
| `Y = yP` | Derived from `y` | Everyone | Every connection | Public |
| Server signature on `["hs-server", GROUP, name, X, Y]` | Server | Everyone | Handshake message 2 | Public |
| Member signature on `["hs-member", GROUP, name, X, Y]` | Member | Everyone | Handshake message 3 | Public |
| ECDH shared secret `xY = yX` | Both, from `x` and `y` | That member and the server | Handshake | Secret |
| HKDF `info` = `"ICS505\|"+GROUP+"\|channel\|"` + SHA-256 of `["hs", GROUP, name, X, Y]` | Derived | Everyone | Handshake | Public |
| AES-256-GCM key `member_to_server` (first 32 of the 64 HKDF bytes) | HKDF-SHA256, no salt | That member and the server | Handshake | Secret |
| AES-256-GCM key `server_to_member` (last 32 bytes) | HKDF-SHA256, no salt | That member and the server | Handshake | Secret |
| Frame counters (`send_counter`, `receive_counter`), sent as the 12-byte big-endian nonce | Start at 0 in each direction, +1 per frame | Everyone (nonce is in clear) | Each connection | Public |
| Login secret `x_M` (separate from the ECDSA key) | Mi | Mi only (`runtime/Mi/login.secret`) | Mi's first run | Secret |
| `X_M = g^x_M` | Derived from `x_M` | Everyone; the server keeps the first one per name (`registered.json`) | Registration | Public |
| `k` (login nonce) | Mi | Mi only | Fresh for every login | Secret |
| `R = g^k` | Derived from `k` | Mi and server | Every login | Public |
| `e` (interactive): random 128 bits | Server | Mi and server | After the server receives `R` | Public |
| `N` (non-interactive): random 128 bits, accepted once | Server | Mi and server | `login-noninteractive-start` | Public |
| `e` (non-interactive) = `H("login", name, X_M, R, N)` | Hash | Mi and server | Every non-interactive login | Public |
| `z = k + e·x_M mod q` | Mi | Mi and server | Every login | Public |
| Request `op`, `body` (e.g. `spend`, `{amount, reason}`) | Mi | Mi and server | Every request | Public |
| Request number `seq` (must exceed the last accepted one) | Mi (counter in `member_state.json`) | Mi and server | Every request | Public |
| Request `sig` on `["request", GROUP, name, seq, op, body]` | Mi | Mi and server | Every request | Public |
| Ledger: the accepted requests in order, each `{group, name, op, seq, body, sig}` | Server | Server (kept in memory) | Each accepted request | Public |

### Milestone 2: the vault key

| Value | Who chooses it | Known by | When created | Public / secret |
|---|---|---|---|---|
| `s` (the vault private key) | Founder | Nobody after setup (erased; never written to a file) | `founder --vault` | Secret |
| `a_1..a_(t-1)` (rest of `f(x) = s + a_1x + ... mod q`) | Founder | Nobody after setup (erased) | `founder --vault` | Secret |
| Share `s_i = f(i)` | Founder | Mi only (`runtime/Mi/share.json`); founder at setup | `founder --vault` | Secret |
| Commitments `C_j = g^(a_j)`, `j = 0..t-1`, with `a_0 = s` | Derived by the founder | Everyone (stored on the server) | `founder --vault` | Public |
| Founder signature on `["commitments", GROUP, t, n, C]` | Founder | Everyone | `upload-commitments` | Public |
| Vault public key `h = C_0 = g^s` | Derived | Everyone | `founder --vault` | Public |
| Verification key `h_i = ∏ C_j^(i^j)` | Anyone computes it from `C` | Everyone | When needed | Public |
| `u` | Founder | Founder only, then erased | Vault creation | Secret |
| `m = g^u` | Founder | Founder at setup; the server at each opening | Vault creation | Secret |
| `r` (vault encryption) | Founder | Founder only, then erased | Vault creation | Secret |
| `c_1 = g^r`, `c_2 = m·h^r` | Founder | Everyone | Vault creation | Public |
| Vault file key = HKDF-SHA256(`m`, salt `GROUP`, info `ICS505-vault-file-key`) | Derived | Founder at setup; the server at each opening | Vault creation and opening | Secret |
| Vault file contents (`--vault-file` or a default text) | Founder | Founder; the server after an opening | Before `founder --vault` | Secret |
| File nonce (random 12 bytes) | Founder | Everyone | Vault creation | Public |
| Encrypted file: nonce and AES-256-GCM ciphertext (associated data `GROUP`) | Founder | Everyone (stored on the server) | Vault creation | Public |
| Founder signature on `["vault", GROUP, c1, c2, file]` (`file` = the encrypted file as hex) | Founder | Everyone | `upload-vault` | Public |
| Decryption share `d_i = c_1^(s_i)` | Mi | Mi and server (sent in the channel) | Each opening | Secret: any t of them give `m` |
| `w` (proof nonce) | Mi | Mi only | Fresh for every proof | Secret |
| `T1 = g^w`, `T2 = c_1^w` | Derived from `w` | Mi and server | Every proof | Public |
| Challenge `e = H("dec", i, c_1, h_i, d_i, T1, T2)` (not sent) | Hash | Mi and server | Every proof | Public |
| Response `z = w + e·s_i mod q` | Mi | Mi and server | Every proof | Public |
| Lagrange coefficients `λ_i = ∏ j·(j-i)^(-1) mod q`, `j` in `S`, `j ≠ i` | Derived from the set `S` | Server (anyone can compute) | t accepted shares | Public |
| `D = ∏ d_i^(λ_i) = c_1^s`, then `m = c_2·D^(-1)` | Server | Server | t accepted shares | Secret |

### Milestone 3: the vote

| Value | Who chooses it | Known by | When created | Public / secret |
|---|---|---|---|---|
| Vote number (random 32 bits) | Server | Everyone | An accepted `spend` request | Public |
| Vote `v` (1 = yes, 0 = no) | Mi | Mi only | When Mi votes | Secret |
| Ballot randomness `r` | Mi | Mi only | When Mi votes | Secret |
| Ballot `c_1 = g^r`, `c_2 = g^v·h^r` (exponential ElGamal) | Mi | Mi and server | When Mi votes | Public (hides `v`) |
| `ballot_sig` on `["ballot", GROUP, name, vote, c1, c2]` | Mi | Mi and server | When Mi votes | Public |
| Tally `C_1 = ∏ c_1`, `C_2 = ∏ c_2` | Server | Server and the members who decrypt | All n ballots are in | Public |
| Tally share `d_i = C_1^(s_i)` | Mi | Mi and server | Tally decryption | Public: opens only the total |
| Proof of the tally share: `w` (secret); `T1`, `T2`, `e`, `z` (public), as in Milestone 2 with `C_1` | Mi | `w`: Mi only; rest: Mi and server | Tally decryption | `w` secret, rest public |
| `g^T = C_2 / C_1^s` | Server (combines t tally shares) | Server | t accepted shares | Public |
| `T` (number of yes votes, found by trying `0..n`) and the result `PASSED` (`T ≥ 3`) or `REJECTED` | Server | Everyone | t accepted shares | Public |

### Values that appear only in the attacks

| Value | Who chooses it | Known by | When created | Public / secret |
|---|---|---|---|---|
| A1: Mallory's keys `x'` (toward the server), `y'` (toward M1) and `X' = x'P`, `Y' = y'P` | Mallory | `x'`, `y'`: Mallory; `X'`, `Y'`: everyone | Each proxied connection | `x'`, `y'` secret; `X'`, `Y'` public |
| A1: Mallory's two session keys (one with M1, one with the server) | Mallory, by ECDH | Mallory and the program on that side | Each proxied connection | Secret |
| A1: her handshake reply (real server certificate, her own `Y'`, empty `sig`) | Mallory | Everyone | Handshake message 2 | Public |
| A5: cheating share `d_3·g` sent instead of `d_3` | M3 (`--cheat M3`) | M3 and server | Each opening | Secret, like any share |
| A6: bad share `s_4 + 1 mod q` | Founder (`--cheat M4`) | M4, and the founder at setup | `founder --vault` | Secret |
| A6: complaint (signed request `complaint`, empty body) | M4 | M4 and server | M4's failed share check | Public |

## 3. Message flows

All messages are JSON in frames (4-byte big-endian length, then the bytes). Big numbers are lowercase hex. `M` = member, `S` = server (port 5050), `F` = founder.

### Milestone 1: handshake, login, signed requests

Setup: `server --keygen` and `member --keygen` create the key pairs; `founder` reads each `public_key.pem` and writes `cert.json` and `founder.pub` for each.

```text
Handshake (in clear)
M -> S  {"cert": member cert, "X"}
        S checks the certificate                       "M1: certificate OK"
S -> M  {"cert": server cert, "Y", "sig"}              sig on ["hs-server", GROUP, name, X, Y]
        M checks certificate and signature             "handshake: server signature OK"
M -> S  {"sig"}                                        sig on ["hs-member", GROUP, name, X, Y]
        S checks the signature                         "M1: member signature OK"
        Both: ECDH -> HKDF -> two keys. Every later frame = nonce(counter) || AES-256-GCM.
        A wrong counter or a failed decryption closes the connection.

Registration (first time)
M -> S  {"op": "register", "X_M"}
S -> M  {"op": "register-result", "ok"}                the first X_M per name is kept

Interactive login
M -> S  {"op": "login-interactive", "R"}
S -> M  {"op": "login-challenge", "e"}
M -> S  {"op": "login-proof", "z"}                     S checks g^z = R * X_M^e
S -> M  {"op": "login-result", "ok"}                   "login (interactive): .. g^z = R*X^e: OK"

Non-interactive login
M -> S  {"op": "login-noninteractive-start"}
S -> M  {"op": "login-nonce", "N"}
M -> S  {"op": "login-noninteractive-proof", "R", "z"} S recomputes e = H("login", name, X_M, R, N),
S -> M  {"op": "login-result", "ok"}                   checks g^z = R * X_M^e, uses N once

Signed request (after login)
M -> S  {"op": "spend", "seq", "body": {"amount": 50, "reason": "pizza"}, "sig"}
        S checks seq > last seq and sig on ["request", GROUP, name, seq, op, body]
        "... -> signature OK, ACCEPTED, added to ledger"
S -> M  {"op": "request-result", "ok"}
```

### Milestone 2: setup, share check, opening

Every member message below is a signed request `{"op", "seq", "body", "sig"}` sent after the handshake and login of Milestone 1; only `op` and `body` are shown. The founder has no certificate: it uses plain frames, and each upload carries its signature, which the server checks.

```text
Setup (founder --vault)
F -> S  {"op": "upload-commitments", "t", "n", "C": [C_0..C_(t-1)], "sig"}
S -> F  {"op": "upload-result", "ok"}                  S checks signature and group elements
F       writes runtime/Mi/share.json {"group", "index", "name", "share"}   (handed over in person)
F -> S  {"op": "upload-vault", "c1", "c2", "file", "sig"}
S -> F  {"op": "upload-result", "ok"}
F       erases s, a_1..a_(t-1), u, r                   "erased setup secrets"

Share check / complaint (--share-check; also run before every share is sent)
M -> S  get-commitments {}
S -> M  {"op": "commitments", "t", "n", "C", "sig"}    M checks the founder's signature
M       checks g^(s_i) = h_i                           "share check M4: .. g^(s_4) = h_4: OK" (or FAILED)
  only if FAILED:
M -> S  complaint {}                                   S: "received a complaint from member M4"
M       "refuses to take part in any opening"

Opening
M -> S  open {}                                        S starts a new opening with no shares
S -> M  {"op": "request-result", "ok"}
  then each member that agrees (--send-share), after its share check:
M -> S  get-vault {}
S -> M  {"op": "vault", "c1", "c2", "file", "sig"}     M checks the founder's signature
M -> S  decryption-share {"d", "T1", "T2", "z"}
        S checks g^z = T1 * h_i^e  and  c_1^z = T2 * d_i^e
        "proof OK, stored .. g^z = T1*h_i^e and c1^z = T2*d^e: OK"
     or "proof FAILED, rejected; g^z = T1*h_i^e and c1^z = T2*d^e: FAILED"
S -> M  {"op": "request-result", "ok"}                 plus "reason" when refused
  at t accepted shares:
S       lambda_i, D, m = c_2 * D^(-1), file key, decrypts       "vault opened: .. sha256=.."
```

### Milestone 3: vote and tally

Same channel, login and signed requests as above.

```text
Open the vote
M -> S  spend {"amount", "reason"}                     S: "opened vote number N"
S -> M  {"op": "request-result", "ok"}                 (members get N from the server log: --vote N)

Vote (each of the n members)
M -> S  get-commitments {}                             M takes h = C_0
S -> M  {"op": "commitments", "t", "n", "C", "sig"}
M -> S  ballot {"vote", "c1", "c2", "ballot_sig"}
        S checks signature, group elements, one ballot per member      "ballot from M1: ... ACCEPTED"
S -> M  {"op": "request-result", "ok"}
  when all n ballots are in:
S       C_1 = product of c_1, C_2 = product of c_2     "all n=5 ballots are in -> tally C1=.. C2=.."

Tally (t members, --tally, after the share check)
M -> S  get-tally {}
S -> M  {"op": "tally", "vote", "C1", "C2"}
M -> S  tally-share {"vote", "d", "T1", "T2", "z"}     d = C_1^(s_i), proof as in Milestone 2
        S verifies the proof with C_1 in place of c_1
S -> M  {"op": "request-result", "ok"}
  at t accepted shares:
S       combines to g^T = C_2 / C_1^s, tries T = 0..n
        "vote N: tally with S=[1, 3, 5]: g^T=.., T=3 yes votes of n=5 -> PASSED (passes if T >= 3)"
```

## 4. Attacks

| Attack | Mallory's goal | Weakness | Fix |
|---|---|---|---|
| **A1**, unsigned handshake (mandatory) | Sit between M1 and the server and read everything, including M1's login. | `--weak unsigned-handshake`: nobody signs or checks the handshake, so she makes her own with each side. | The server signs `["hs-server", GROUP, name, X, Y]`; M1 rejects hers with `server signature MISSING`. |
| **A5**, cheating member (mandatory) | As M3, send `d_3·g` so the vault does not open and nobody can tell who cheated. | `--weak no-proof`: shares are `d_i` alone, so the server cannot check them. | Each share needs the proof `T1, T2, z`; M3's gets `proof FAILED, rejected` and another member replaces M3. |
| **A6**, dishonest founder (bonus) | As the founder (`founder --cheat M4`), give M4 a bad share (`s_4 + 1`) so openings that use M4 fail. | `--weak no-share-check` on the members: M4 does not compare `g^(s_4)` with `h_4`. | Without `--weak`, the same cheating founder is caught: M4's share check fails at setup; M4 sends a signed complaint and refuses to take part. |
