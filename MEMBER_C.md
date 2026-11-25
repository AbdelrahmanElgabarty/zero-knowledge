# Treasury Project — Member C Brief: Founder & Shared Crypto Core (all 3 milestones)

## Real starter mapping (read this before anything below)

The starter's modules are **shared files**, not split one-per-owner — your functions
live alongside A's and B's in the same files:

| Spec item below | Real function, real file |
|---|---|
| Canonical encoding + `H()` | `treasury/encoding.py` — **already done, matches spec exactly** (`canonical_json()`, `H(label, *values, q)`). Confirm it, don't rewrite it. |
| Certificate issue | `create_certificate()` in `treasury/certificates.py` (A/B/D call `verify_certificate()` in the same file) |
| RFC3526 group `p`, `q`, `g=4` | **not supplied by the starter at all** — `treasury/config.py` only has `GROUP`/ports/`t`/`n`/`WEAKNESS_NAMES`. You add `p`, `q`, `g` yourself: either into `config.py` directly, or a new `treasury/group.py` imported by everyone. Do this before A/B write login or `sharing.py`/`opening.py` code — they're blocked on it. |
| Sharing / commitments | `make_shares()`, `evaluate_polynomial()` in `treasury/sharing.py` (B's `verify_share()`, A's `lagrange_coefficient()` live in the same file) |
| Entry point | `treasury/founder.py` — stub `main()` only, everything below is TODO |

Your "build the core first" role is really: **freeze the RFC3526 group constants and confirm `encoding.py`/`certificates.py`'s shape**, since those are what blocks A and B from writing real crypto.

## Before you implement each part — check `develop` is actually ready

`git pull origin develop` first, every time, before starting any item below:

- **RFC3526 `p`, `q`, `g` + `create_certificate`/`verify_certificate`**: already merged to `develop` (PR #1) — confirm by checking `treasury/config.py` has real `p`/`q`/`g` values and `treasury/certificates.py`'s two functions aren't `raise NotImplementedError` before building anything that assumes them. Don't redo this work; if something's wrong with it, fix it in place, don't fork a second copy.
- **`make_shares`/`evaluate_polynomial` (`sharing.py`)**: no cross-person dependency beyond the RFC3526 group (already merged) — but check `develop`'s current `sharing.py` first anyway, since A's `lagrange_coefficient()` and B's `verify_share()` live in the same file and may already be there; don't overwrite their functions when you add yours.
- **Founder's M2 vault setup (`founder.py`)**: per the strict M1→M2→M3 build order, don't start this until A+B's M1 (handshake, login, signed requests) is actually merged and passing its own checklist on `develop` — not just "should be done by now."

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

Two things, and the first one blocks everyone else: the **shared crypto core** (canonical encoding, `H()`, `GROUP` config, certificate format) that A and B both import — build and freeze this *before* either of them writes real signing/hashing code. Second, `founder.py` itself, a one-time setup program: certificate issuance (M1), then the heaviest single week of the project at M2 setup, then idle in M3. You also own the design sheet.

## Day 0 — before M1 starts

- [ ] Lock `GROUP` in `treasury/config.py`
- [ ] Ship `crypto_core.py`: the canonical JSON encoder and `H()` exactly as above
- [ ] Ship the certificate format: `{"group": GROUP, "name": <name>, "public_key": <P-256 PEM>, "expires": <date>, "sig": <founder sig over the other 4 fields>}`
- [ ] Get A and B to sign off they're building against this exact spec before either starts their own signing code

## M1 — Secure channel & login

1. Generate your own P-256 key pair (the founder's).
2. Issue a certificate to the server and to M1–M5, each signed with your key over the canonical bytes of the other four fields.
3. Distribute each program its own cert plus your public key `founder.pub` at setup — never a private key.

## M2 — Treasury key (your heaviest week)

4. Pick random secret `s` and random `a_1, a_2` in `Z_q`. Define `f(x) = s + a_1·x + a_2·x^2 mod q`.
5. Compute each member's share `s_i = f(i)` and write it to a file only that member reads — this "stands in" for handing it over in person, so don't let any other program touch it.
6. Compute and sign commitments `C_0 = g^s`, `C_1 = g^(a_1)`, `C_2 = g^(a_2)`; upload them for the server to distribute.
7. Pick random `u`, set `m = g^u mod p`. Pick fresh `r`: `c_1 = g^r`, `c_2 = m · h^r mod p` (where `h = C_0`).
8. Encrypt a file of your choice with AES-256-GCM under a key derived from `m` via HKDF. Upload `c_1, c_2`, and the encrypted file.
9. **Immediately erase `s, a_1, a_2, u, r`** — verify with a memory/file check that none of them survive past this step. This is explicitly checked live: "after setup, `s` exists nowhere: no file holds it and no program computes it."
10. `t`/`n` are parameters you read at runtime, not constants — your setup code must work for values the examiner supplies on the spot (e.g. 2-of-4, 4-of-5).

## M3 — Private vote

You're not in the critical path here — the vault key you already built is all M3 needs. Use this week to get ahead on the design sheet (see below) rather than sitting idle.

## Design sheet (yours, ≤4 pages)

- `GROUP` value and every member's name/ID
- A table of **every value in the system**: who chooses it, who knows it, when it's created, public or secret — you'll have the fullest view of this since `s`, the shares, and the commitments all pass through your code
- The message flow of each milestone
- One line per attack: Mallory's goal, the weakness, the fix (coordinate with D for exact wording on A1/A5/A7)

## Checklist before calling any milestone done

**M1:**
- [ ] A cert signed by anyone other than you is rejected everywhere it's checked
- [ ] An expired cert is rejected

**M2:**
- [ ] The vault opens with M1+M3+M5 and separately M2+M4+M5, both giving the identical file
- [ ] `s, a_1, a_2, u, r` provably don't exist anywhere after setup completes
- [ ] A deliberately mismatched share (for testing B's share-check) produces a logged complaint on B's side
- [ ] Setup works when `t`/`n` are changed at runtime

**M3:**
- [ ] Nothing required of you here beyond availability for questions — confirm A+B don't need anything from `founder.py` mid-milestone
- [ ] Design sheet draft exists and is under 4 pages
