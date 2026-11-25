# Treasury Project — Member A Brief: Server-side logic (all 3 milestones)

## Real starter mapping (read this before anything below)

The starter's modules are **shared files**, not split one-per-owner. Your functions
live across several files that B and C also edit — coordinate at the function
level, not the file level:

| Spec item below | Real function, real file |
|---|---|
| Cert verify | `verify_certificate()` in `treasury/certificates.py` |
| Handshake server side | server branch of `treasury/channel.py` (`generate_p256_keypair`, `build_handshake_transcript`, `derive_directional_keys`) |
| **`SecureChannel` class body (symmetric, used by both sides)** | **You own this.** `encrypt`/`decrypt`, nonce-counter logic — write it once in `treasury/channel.py`. B consumes it from `member.py`, does not write a second implementation. Decided to avoid two independent `encrypt`/`decrypt` bodies fighting at merge. |
| Interactive login verify | `verify_interactive_login()` in `treasury/login.py` |
| Non-interactive login verify | **missing from starter — you add `verify_noninteractive_login()` to `treasury/login.py`** |
| Signed request verify + ledger | `verify_request()` in `treasury/requests.py` |
| Decryption-share verify + combine | `verify_decryption_share()`, `combine_decryption_shares()` in `treasury/opening.py` |
| Lagrange coefficients | `lagrange_coefficient()` in `treasury/sharing.py` |
| Ballot verify | `verify_ballot()` in `treasury/voting.py` |
| Entry point | `treasury/server.py` — currently a one-shot smoke-test loop (`network.serve_forever`: accept → one message → close). **Replace with a persistent per-connection loop** (thread-per-connection is fine) that holds the handshake + ongoing encrypted frames on one socket. Don't just bolt crypto onto the existing one-shot handler. |
| RFC3526 `p`, `q`, `g` | **not in the starter** — C adds these (likely `config.py` or a new `treasury/group.py`); don't assume they already exist when you start M1 login code. |

## Before you implement each part — check `develop` is actually ready

`git pull origin develop` first, every time, before starting any item below. Don't code against what the spec *says* should exist — check it's *merged*:

- **`channel.py` (`SecureChannel`)**: your own work, no dependency — start anytime.
- **`verify_interactive_login`/`verify_noninteractive_login` (`login.py`)**: open `treasury/config.py` on `develop` and confirm `p`, `q`, `g` are real integers, not missing/placeholder. If they're not there yet, don't stub your own copy — wait for C's merge, or you'll both define the group differently and one side gets thrown away.
- **`verify_certificate` call sites**: confirm `treasury/certificates.py`'s `create_certificate`/`verify_certificate` on `develop` are implemented (not `raise NotImplementedError`) before wiring cert checks into your handshake code.
- **`verify_request` (`requests.py`)**: same RFC3526-group check as login; also confirm B's `sign_request` on `develop` produces the dict shape you expect (currently: `{"group","name","seq","op","body","sig"}`) — if B changes that shape later, your `verify_request` breaks silently.
- **`verify_decryption_share`/`combine_decryption_shares` (`opening.py`)**: confirm C's `sharing.py` commitments (`make_shares`, the `h_i = C_0·C_1^i·C_2^(i^2)` formula) are merged, and check B's `make_decryption_share` signature on `develop` — don't guess its return shape, read the merged version.
- **`lagrange_coefficient` (`sharing.py`)**: no cross-person dependency beyond the RFC3526 group — safe once that's merged.
- **`verify_ballot` (`voting.py`)**: confirm B's `encrypt_vote`/`ballot_transcript` are merged first, and that M2's vault key `h` flow actually works end-to-end (M3 depends on M2, per the strict build order) — don't start M3 verify code while M2 is still failing its own checklist.
- **`server.py`'s persistent loop rewrite**: no dependency, but do it before any of the verify functions above are wired in — they're useless bolted onto the one-shot `serve_forever`.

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

You build and run the one always-on program everyone else's messages pass through — `server.py`, on `127.0.0.1:5050`. Your piece exists in every milestone: trust-checking in M1, combining in M2, tallying in M3. You depend on **B** (member) and **C** (founder/certs/crypto core) — wait for C's crypto core before writing anything that signs or hashes, and expect to integrate against B's client continuously within each sprint.

## M1 — Secure channel & login (your foundation)

1. Accept a cert only if the founder's signature verifies, `group` matches `GROUP`, the name matches what you expect, and it hasn't expired.
2. Handshake, server side: receive `{"cert": member_cert, "X": X}`, reply `{"cert": server_cert, "Y": Y, "sig": sig over ["hs-server", GROUP, name, X, Y]}`, then verify the member's reply signature over `["hs-member", GROUP, name, X, Y]`. Close the connection on any failure. Erase your fresh `y` when the connection ends.
3. Derive session keys via ECDH(y, X) → HKDF-SHA256 (no salt, `info = "ICS505|" + GROUP + "|channel|" + SHA256(canonical(["hs", GROUP, name, X, Y]))`) → 64 bytes, split member→server / server→member.
4. Decrypt/verify every frame: 12-byte nonce + AES-256-GCM ciphertext, nonce a big-endian per-direction counter from 0. Close the connection on an out-of-order counter or failed decryption.
5. Registration: store the *first* `X_M` received per name; reject later re-registrations for the same name.
6. Interactive login: send a random 128-bit challenge `e`; accept iff `g^z = R · X_M^e mod p`.
7. Non-interactive login: send a fresh random 128-bit `N`; recompute `e = H("login", name, X_M, R, N)`; accept iff `g^z = R · X_M^e mod p`; track used `N` values and accept each only once.
8. Signed requests: accept `{"op", "seq", "body"}` only if the ECDSA signature over `["request", GROUP, name, seq, op, body]` verifies **and** `seq` is strictly greater than that member's last accepted `seq`. Append to the ledger.

## M2 — Treasury key (you combine, you don't generate)

9. **Verify the founder's signature over `(C_0, C_1, C_2)` before doing anything else with them.** If it doesn't verify, refuse to distribute them and log why. Only then re-distribute the commitments to every member on request.
10. On an open request, collect `d_i` + proof `(T_1, T_2, e, z)` from each agreeing member. Accept `d_i` only if **both** `g^z = T_1 · h_i^e` **and** `c_1^z = T_2 · d_i^e mod p` hold.
11. With 3 accepted members `S`: compute Lagrange coefficients `λ_i = Π_{j∈S, j≠i} j·(j-i)^(-1) mod q`, then `D = Π d_i^(λ_i) mod p`, `m = c_2 · D^(-1) mod p`. Derive the file key from `m` and decrypt the vault C gave you.
12. `t`/`n` must be runtime parameters — test with values other than 3-of-5.

## M3 — Private vote

13. On a signed spending request, open a vote with a fresh vote number.
14. Accept exactly one signed ballot `(c_1, c_2)` per member.
15. Multiply all `c_1` into `C_1`, all `c_2` into `C_2`, mod `p`.
16. Run the same 3-member decrypt-with-proof flow as M2 on `(C_1, C_2)`. Recover `T` (yes count) by trying `g^0, g^1, ..., g^n` against the result. Request passes if `T ≥ 3`.

## Weak modes you must implement here

D cannot build these in `mallory.py` — every attack needs *your* program to have a real weakness switched on. Gate each behind its own `--weak` flag; the secure path (no flag) must do the opposite in every case.

- **`--weak no-encryption`** (for capture 1): after the handshake, send/accept frames as plain JSON instead of AES-GCM ciphertext.
- **`--weak unsigned-handshake`** (A1): skip verifying the member's handshake signature (and skip checking your own cert chain strictly, if that's what the attack needs to let Mallory's proxy through undetected on your side).
- **`--weak no-proof`** (A5): accept `d_i` with no `(T_1, T_2, e, z)` proof at all — just take the value and use it in the combine step.
- **`--weak unsigned-ballots`** (A7): accept a ballot's `(c_1, c_2)` without checking the member's signature on it.

Coordinate with D on exact flag names so their `mallory.py` and your `server.py` agree on what `--weak <name>` means.

## Captures — what you actually need to do

Captures 1 (`1_plain`) and 2 (`2_secure`) are just you and B running normally (weak and secure respectively) — no Mallory involved, you own producing these. Captures 3 (`3_A1_mitm`), 6 (`6_replayed_frame`), and 7 (`7_A7_vote_mitm`) require D to be actively running `mallory.py` against you — for those, your job is just to run normally as the target while D drives the attack; D owns capturing and documenting them, not you.

## Checklist before calling any milestone done

**M1:**
- [ ] A cert signed by someone other than the founder, from another `GROUP`, or with the wrong name is rejected — test all three
- [ ] A changed byte in an encrypted frame closes the connection
- [ ] A replayed frame closes the connection with a logged "unexpected counter" line
- [ ] Re-registering a name with a new `X_M` is rejected
- [ ] A stale/repeated `seq` is rejected; a tampered `body` with an otherwise-valid signature is rejected

**M2:**
- [ ] The vault opens with M1+M3+M5, and separately M2+M4+M5, giving the identical file both times
- [ ] Any 2 members together cannot open it
- [ ] A bad proof (`g^z ≠ T_1·h_i^e` or the second check) is rejected and logged, and you fall back to another member rather than failing the whole open
- [ ] Setup/opening still work with `t`/`n` other than 3/5

**M3:**
- [ ] Five members vote and `T` is correct for at least two different yes/no combinations
- [ ] Your log never contains an individual vote in the clear
- [ ] Rejecting a second ballot from the same member in one vote round is tested
