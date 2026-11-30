# Design Sheet: Milestone 1 (M1)

**GROUP:** 16003070-16006612-16007284-16008929 (sorted student IDs joined with "-")

| Member | Student ID |
|---|---|
| Engy | 16007284 |
| Nourine | 16006612 |
| Ziad | 16003070 |
| Abdelrahman | 16008929 |

Source: `docs/WIRE_PROTOCOL.md`. Two groups are used. The handshake is ECDH on P-256, so X = x·G and Y = y·G are P-256 points. Login is Schnorr in RFC 3526 group 14 (modulus p, q = (p-1)/2, g = 4), so X_M = g^x_M mod p, R = g^k mod p, and exponents are mod q.

