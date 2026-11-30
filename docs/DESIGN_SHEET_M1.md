# Design Sheet: Milestone 1 (M1)

**GROUP:** 16003070-16006612-16007284-16008929 (sorted student IDs joined with "-")

| Member | Student ID |
|---|---|
| Engy Rashdan | 16007284 |
| Nourine Rasmy | 16006612 |
| Ziad Mohsen | 16003070 |
| Abdelrahman ElGabarty | 16008929 |

Source: `docs/WIRE_PROTOCOL.md`. Two groups are used. The handshake is ECDH on P-256, so X = x·G and Y = y·G are P-256 points. Login is Schnorr in RFC 3526 group 14 (modulus p, q = (p-1)/2, g = 4), so X_M = g^x_M mod p, R = g^k mod p, and exponents are mod q.

## 1. M1 values

| Value | Chosen by | Known by | Created when | Public / secret |
|---|---|---|---|---|
| x | member | member only | each handshake, before msg 1 | secret, erased after the shared secret |
| X = x·G (P-256) | member | member, server | handshake msg 1 | public |
| y | server | server only | each handshake, before msg 2 | secret, erased after the shared secret |
| Y = y·G (P-256) | server | member, server | handshake msg 2 | public |
| shared secret ECDH(x,Y) = ECDH(y,X) | derived | member, server | after msg 2 | secret |
| session keys K_ms (member to server), K_sm (server to member), 32 bytes each | derived by HKDF-SHA256 from the shared secret | member, server | after msg 2 | secret |
| nonce counters (12-byte nonce, one per direction, from 0) | each side counts | member, server | after the handshake | not secret, must never repeat |
| founder key pair | founder | private: founder only; public: all | setup | private secret, public public |
| server key pair | server | private: server only; public: all | setup | private secret, public public |
| member key pairs (ECDSA, sign handshake msg 3 and requests) | each member | private: that member only; public: all | setup | private secret, public public |
| certificates (group, name, public key, expires, sig) | issued by founder (founder signs) | all | setup, sent in msgs 1 and 2 | public |
| x_M | member | member only | before registration | secret, long-term |
| X_M = g^x_M mod p | member | member, server | registration | public |
| k | member | member only | each login | secret, one-time |
| R = g^k mod p | member | member, server | each login | public |
| e | interactive: server (random, 128 bits, after R); non-interactive: both compute H("login", name, X_M, R, N) | member, server | each login | public |
| N | server (fresh 128 bits, single use) | member, server | non-interactive login start | public |
| z = k + e·x_M mod q | member | member, server | each login | public |
| request seq | member (strictly increasing) | member, server | each request | public |
| request signature (ECDSA over ["request", GROUP, name, seq, op, body]) | member | member, server | each request | public |

## 2. M1 message flow

**Handshake (plain JSON frames)**
1. member to server: `{cert, X}`.
2. server to member: `{cert, Y, sig}`, where sig covers ["hs-server", GROUP, name, X, Y]. The member checks the certificate and the signature and refuses if either is bad.
3. member to server: `{sig}`, where sig covers ["hs-member", GROUP, name, X, Y]. The server refuses (closes the connection) if it is wrong. Both sides derive K_ms and K_sm and erase x and y. From now on every frame is AES-256-GCM with a counter nonce.

**Encrypted messages**
4. **Registration:** member sends `register` with X_M, server replies `register-result` ok. The first X_M per name is kept.
5. **Interactive login:** member sends `login-interactive` with R, server sends `login-challenge` with e, member sends `login-proof` with z, server checks g^z = R · X_M^e mod p and replies `login-result`.
6. **Non-interactive login:** member sends `login-noninteractive-start`, server sends `login-nonce` with N, member sends `login-noninteractive-proof` with R and z, where e = H("login", name, X_M, R, N). The server runs the same check and N works only once.
7. **Signed request:** member sends `request` with {op, seq, body, sig}. The server accepts only if the member logged in on this connection, the signature is valid and seq is greater than the last accepted seq, then replies `request-result`.

## 3. Attack A1

**A1:** Mallory's goal is to sit between a member and the server (man-in-the-middle: the member connects to her, she relays to the server) and read or tamper with the session by substituting her own key shares. The weakness is the unsigned handshake (`--weak unsigned-handshake`), so nothing proves that X and Y belong to the real parties. The fix is that the server's step 2 signature is checked, so the member refuses with "server signature MISSING"; even in weak mode a signed request cannot be altered, because Mallory cannot forge the member's signature.

