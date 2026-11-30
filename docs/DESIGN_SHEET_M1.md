# Design Sheet: Milestone 1 (M1)

**GROUP:** 16003070-16006612-16007284-16008929 (sorted student IDs joined with "-")

| Member | Student ID |
|---|---|
| Engy | 16007284 |
| Nourine | 16006612 |
| Ziad | 16003070 |
| Abdelrahman | 16008929 |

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

