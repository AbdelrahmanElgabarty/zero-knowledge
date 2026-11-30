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

