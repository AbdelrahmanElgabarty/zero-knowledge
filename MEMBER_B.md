# Treasury Project — Member B Brief: Member-side logic (all 3 milestones)

## Real starter mapping (read this before anything below)

The starter's modules are **shared files**, not split one-per-owner. Your functions
live across several files that A and C also edit — coordinate at the function
level, not the file level:

| Spec item below | Real function, real file |
|---|---|
| Keypair + handshake client side | `treasury/channel.py` (`generate_p256_keypair`, `build_handshake_transcript`, `derive_directional_keys`) |
| **`SecureChannel` class body** | **A owns this, not you.** Consume `encrypt`/`decrypt` from `member.py`; don't write your own — avoids two independent implementations fighting at merge. |
| Registration | `register_login_secret()` in `treasury/login.py` |
| Interactive login response | `make_interactive_response()` in `treasury/login.py` |
| Non-interactive login response | `make_noninteractive_response()` in `treasury/login.py` — **currently a bare `raise NotImplementedError` stub with no real signature**, you define its real parameters |
| Signed request | `sign_request()` in `treasury/requests.py` |
| Share check | `verify_share()` in `treasury/sharing.py` |
| Decryption share + proof | `make_decryption_share()` in `treasury/opening.py` |
| Ballot encryption + sign | `encrypt_vote()`, `ballot_transcript()` in `treasury/voting.py` |
| Entry point | `treasury/member.py` — currently a one-shot smoke-test (`network.send_and_receive`: connect → one message → done). **Replace with a persistent connection** that does the 3-message handshake then stays open for login + signed requests, same socket. |
| RFC3526 `p`, `q`, `g` | **not in the starter** — C adds these; don't assume they exist yet. |

## Before you implement each part — check `develop` is actually ready

`git pull origin develop` first, every time, before starting any item below:

- **`channel.py` client side (keypair, handshake transcript)**: no dependency, start anytime — but check `treasury/channel.py` on `develop` for A's `SecureChannel` class before you write `member.py`'s connection loop against it. If it's still `raise NotImplementedError`, build the handshake messages but don't wire in encrypt/decrypt yet.
- **`register_login_secret`/`make_interactive_response`/`make_noninteractive_response` (`login.py`)**: open `treasury/config.py` on `develop`, confirm `p`, `q`, `g` are real integers. Don't invent your own group values to unblock yourself — you and A must use the identical constants or nothing verifies.
- **`sign_request` (`requests.py`)**: same RFC3526-group check. Also confirm the dict shape you return matches what A's `verify_request` expects on `develop` (currently `{"group","name","seq","op","body","sig"}`) — check the merged `verify_request`, don't assume.
- **`verify_share` (`sharing.py`)**: confirm C's `make_shares`/commitment format (`C_0, C_1, C_2`) is merged on `develop` before writing your check — the formula (`h_i = C_0·C_1^i·C_2^(i^2) mod p`) is only correct if C's commitment ordering matches.
- **`make_decryption_share` (`opening.py`)**: confirm your own share `s_i` handling lines up with whatever `verify_share` already landed as (same file, same milestone) — check `develop`'s current `opening.py`/`sharing.py` before assuming a signature.
- **`encrypt_vote`/`ballot_transcript` (`voting.py`)**: this is M3 — don't start it until M2's vault key `h` actually works end-to-end on `develop` (per the strict M1→M2→M3 build order), even if your own M1/M2 pieces are already merged.
- **`member.py`'s persistent-connection rewrite**: depends on A's `SecureChannel` being real, not stubbed — check before wiring the full connection loop, not just before calling `encrypt`/`decrypt`.

`treasury/encoding.py` already has `canonical_json()` and `H(label, *values, q)` exactly per spec — nothing to redo there.

## Global rules (apply to this part too)

- `GROUP` = all member student IDs, sorted ascending, joined with `-`. Appears in every cert, hash, key derivation, signed message.
- Group: `p` = 2048-bit RFC 3526 group-14 prime, `q = (p-1)/2`, `g = 4`. Exponents are mod `q`; group elements mod `p`. A received element `u` is only accepted if `1 < u < p` and `u^q mod p == 1`.
- Canonical bytes of any JSON value: `json.dumps(value, sort_keys=True, separators=(",", ":")).encode()`. Everything signed or hashed uses this.
- The one hash function used for every proof challenge:
  ```python
  def H(label, *values):
      items = ["ICS505", GROUP, label] + [
          v if isinstance(v, str) else format(v, "x") for v in values]
      data = json.dumps(items, separators=(",", ":")).encode()
      return int.from_bytes(hashlib.sha256(data).digest(), "big") % q
  ```
- All secret randomness comes from `secrets`, never `random`.
- Every program logs one line per event to its terminal and to `<program>.log`: timestamp, what it sent/received, the decision made, with the first 8 hex digits of any value involved.
- `--weak <name>` toggles the weakened mode; without it, the program is the secure version.
- Private keys/values never leave their owning program's own files.

## What this part does

You build and run `member.py` — one codebase, executed as five separate processes (M1–M5). It's the client-side mirror of A's server in every milestone: you hold the secrets, A verifies them. You depend on C's crypto core and certs, and your code must interoperate with A's continuously within each sprint — this is the tightest pairing in the team.

## M1 — Secure channel & login

1. Pick fresh `x` per connection; send `{"cert": your_cert, "X": X}`; verify the server's `{"cert", "Y", "sig"}` reply (check cert + sig over `["hs-server", GROUP, name, X, Y]`); reply with your own sig over `["hs-member", GROUP, name, X, Y]`. Erase `x` when the connection ends.
2. Derive the same session keys as A via ECDH(x, Y) → HKDF (identical derivation, your side).
3. Encrypt/decrypt frames the same way: nonce = big-endian counter from 0, independent per direction.
4. Registration (once): pick login secret `x_M` in `Z_q`, separate from your ECDSA key; send `X_M = g^(x_M) mod p`.
5. Interactive login: pick fresh `k`, send `R = g^k mod p`; on receiving challenge `e`, send `z = k + e·x_M mod q`.
6. Non-interactive login: on receiving `N`, pick fresh `k`, compute `R = g^k`, `e = H("login", name, X_M, R, N)`, `z = k + e·x_M mod q`, send `(R, z)`.
7. Every request after login: `{"op", "seq", "body"}` + your ECDSA signature over `["request", GROUP, name, seq, op, body]`, with `seq` strictly increasing.

## M2 — Treasury key

8. Receive your share `s_i` from the founder's file (never read another member's file).
9. On receiving commitments `C_0, C_1, C_2` from the server, check `g^(s_i) = h_i` where `h_i = C_0 · C_1^i · C_2^(i^2) mod p`. **On failure: send a signed complaint to the server and refuse to take part — don't silently continue.**
10. On an open request you agree to, after logging in: send `d_i = c_1^(s_i) mod p` with a proof — random `w`, `T_1 = g^w`, `T_2 = c_1^w`, `e = H("dec", i, c_1, h_i, d_i, T_1, T_2)`, `z = w + e·s_i mod q`.

## M3 — Private vote

11. Encrypt your vote `v` (1 = yes, 0 = no) under vault key `h`: fresh `r`, `c_1 = g^r`, `c_2 = g^v · h^r mod p`.
12. Sign `["ballot", GROUP, name, vote_number, c_1, c_2]` with your ECDSA key and send it.
13. If asked to help decrypt the vote total, same proof structure as step 10, applied to `(C_1, C_2)` instead of the vault's `(c_1, c_2)`.

## Weak modes you must implement here

This is where **A5 lives** — not in `mallory.py`. D's attack is just a man-in-the-middle that relays and tampers; the actual missing check has to exist in a real server or member for D to exploit. Gate each weakness behind its own `--weak` flag; the secure path (no flag) must do the opposite in every case.

- **`--weak no-encryption`** (for capture 1): after the handshake, send/accept frames as plain JSON instead of AES-GCM ciphertext.
- **`--weak unsigned-handshake`** (A1): skip sending/checking your handshake signature.
- **`--weak no-proof`** (A5): send `d_i` with no `(T_1, T_2, e, z)` proof at all. For the M3-process specifically (whichever of your 5 processes plays that role in the attack scenario), the weak mode sends `d_3 · g` instead of the real `d_3` — i.e. a tampered share with no proof to catch it.
- **`--weak unsigned-ballots`** (A7): send your ballot's `(c_1, c_2)` without your signature on it.

Coordinate with A on exact flag names so your `member.py` and their `server.py` agree on what `--weak <name>` means — the matching flag must exist on both sides for A1 and A5 to actually work end-to-end.

## Captures — what you actually need to do

Captures 1 (`1_plain`) and 2 (`2_secure`) are just you and A running normally (weak and secure respectively) — no Mallory involved, A owns producing these, you just run as the counterpart. Captures 3 (`3_A1_mitm`), 6 (`6_replayed_frame`), and 7 (`7_A7_vote_mitm`) require D to be actively running `mallory.py` against you and A — for those, your job is just to run normally as a target while D drives the attack; D owns capturing and documenting them, not you.

## Checklist before calling any milestone done

**M1:**
- [ ] Replaying a captured non-interactive login (same `N`) is rejected by A on the second attempt
- [ ] Both login modes succeed end-to-end against A's real server, not a mock
- [ ] A tampered `body` with an otherwise-valid-looking signature is rejected on A's side — test it from here

**M2:**
- [ ] A deliberately corrupted share fails your own share-check and produces a signed complaint, logged
- [ ] Your decryption proof passes A's verification in a real 3-member open
- [ ] After setup, grep your own files/memory for anything beyond your own `s_i` — you should never see the full secret `s`

**M3:**
- [ ] Your ballot encrypts `v ∈ {0,1}` only — document (for D's benefit) that nothing here stops you from encrypting `v=5`, since that's the gap D's bonus attack doesn't need but your "be ready to explain" answer should cover
- [ ] Your signed ballot is rejected by A if tampered after signing
