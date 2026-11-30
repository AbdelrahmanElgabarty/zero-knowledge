# Design Sheet: Milestone 1 (M1)

**GROUP:** 5-12-23

| Member | Student ID |
|---|---|
| Engy | 16007284 |
| Nourine | 16006612 |
| Ziad | 16003070 |
| Abdelrahman | 16008929 |

Source: `docs/WIRE_PROTOCOL.md`. G is the curve base point, n its order, and all scalar arithmetic is mod n.

## 1. M1 values

| Value | Chosen by | Known by | Created when | Public / secret |
|---|---|---|---|---|
| x | member | member only | handshake msg 1 | secret (ephemeral) |
| X = x·G | member | everyone | handshake msg 1 | public |
| y | server | server only | handshake msg 2 | secret (ephemeral) |
| Y = y·G | server | everyone | handshake msg 2 | public |
| shared secret (xY = yX) | derived | member, server | after msg 2 | secret |
| session keys (member→server, server→member) | derived from shared secret by KDF | member, server | after msg 2 | secret |
| nonce counters (one per direction) | each side, start at 0 | member, server | session start | not secret, must never repeat |
| founder key pair | founder | private: founder only; public: all | setup | private secret, public public |
| server key pair | server | private: server only; public: all | setup | private secret, public public |
| member key pairs | each member | private: that member only; public: all | setup | private secret, public public |
| certificates | signed by founder | everyone | setup / registration | public |
| x_M | member | member only | registration | secret (long-term) |
| X_M = x_M·G | member | everyone | registration | public |
| k | member | member only | each login | secret (one-time) |
| R = k·G | member | member, server | each login | public |
| e (challenge) | server (interactive) / hash of R and N (non-interactive) | member, server | each login | public |
| N (server nonce) | server | member, server | each interactive login | public, single-use |
| z = k + e·x_M mod n | member | member, server | each login | public |
| request seq | member (increments) | member, server | each signed request | public |
| request signature | member (signed with x_M) | member, server | each signed request | public |

## 2. M1 message flow

1. **Handshake msg 1** (member → server): X.
2. **Handshake msg 2** (server → member): Y and the server's signature over the handshake. Both sides now compute the shared secret and derive the two session keys.
3. **Handshake msg 3** (member → server): key confirmation under the session keys.
4. **Registration:** member sends X_M; the founder issues a certificate binding the member's identity to X_M.
5. **Interactive login:** member sends R; server replies with N (challenge e); member sends z; server accepts if z·G = R + e·X_M.
6. **Non-interactive login:** same proof, but e is derived by hashing R and N, so the member sends (R, z) in one message.
7. **Signed request:** member sends (seq, request, signature over x_M); server checks the signature with X_M and that seq is higher than the last seen.

## 3. Attack A1

**A1:** Mallory's goal is to impersonate the server (man-in-the-middle). The weakness is the unsigned handshake, so she can substitute her own Y. The fix is that the server signs its handshake message and the member checks that signature, so a member that receives no valid signature refuses with "server signature MISSING".
