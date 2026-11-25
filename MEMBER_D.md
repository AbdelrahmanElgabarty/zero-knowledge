# Treasury Project — Member D Brief: Mallory & Attacks (`mallory.py`, all 3 milestones) + README

## Real starter mapping (read this before anything below)

`mallory.py` is the one entry point that genuinely stays yours alone — no shared-file
coordination needed here, unlike A/B/C. Two things to align with the real starter:

- `treasury/mallory.py` currently takes `--attack {A1..A7}` **and** `--weak <name>`
  as two separate required args (not just `--weak <name>` as this doc implies) —
  check your CLI matches that shape.
- Canonical weakness names, from `treasury/config.py`'s `WEAKNESS_NAMES`: exactly
  `unsigned-handshake`, `fixed-nonce`, `short-challenge`, `no-nonce`, `no-proof`,
  `no-share-check`, `unsigned-ballots`. Your doc's names below should match these
  character-for-character — verify before coding, don't paraphrase.
- A5's weak mode (`no-proof`) lives in `treasury/opening.py`'s `make_decryption_share`/
  `verify_decryption_share` (B writes the former, A the latter) — still not your file,
  as your doc already says.

## Before you implement each part — check `develop` is actually ready

`git pull origin develop` first, every time, before starting any item below. You can't attack a feature that isn't actually merged yet, even if the spec says it should exist by now:

- **A1 (`unsigned-handshake`)**: confirm `treasury/channel.py`'s `SecureChannel` (A's work) and `treasury/login.py`'s functions on `develop` aren't `raise NotImplementedError`, and that `treasury/server.py` has been rewritten off the one-shot baseline loop into a persistent connection — your proxy needs a real multi-message handshake to intercept, not the starter's single-message smoke test.
- **A5 (`no-proof`)**: confirm B's `make_decryption_share` and A's `verify_decryption_share`/`combine_decryption_shares` (`opening.py`) are both merged, and that `--weak no-proof` is actually wired into B's `member.py`, not just described in this doc.
- **A7 (`unsigned-ballots`)**: confirm M2's vault key flow fully works first (per the strict M1→M2→M3 order), then that B's `encrypt_vote`/`ballot_transcript` and A's `verify_ballot` (`voting.py`) are merged. Also confirm your own A1 proxy still works against whatever `channel.py` looks like on `develop` now — if A changed `SecureChannel`'s shape since you built A1, your reused proxy code may need updating before you can extend it for A7.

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

You build and run `mallory.py` and demonstrate all three attacks — one per milestone, each only startable once that milestone's real feature exists. You naturally have slack between milestones (you can't attack what isn't built yet); that slack is where the README gets written. **A5 is slightly different from A1/A7 — it's a `--weak` flag inside B's `member.py`, not code in your file; you drive the demo and write it up, but coordinate with B on the toggle itself.**

## Every attack follows the same four steps (from the Overview — use this structure every time)

1. Say Mallory's goal and which weakness you're switching on.
2. Start the programs with `--weak <name>`, run Mallory, show her log plus the Wireshark capture if one applies.
3. Show the damage.
4. Restart without `--weak`, run Mallory again, show exactly what stops her — the log line, and the line of code making the check.

## A1 — Milestone 1 (mandatory, real Mallory code)

`--weak unsigned-handshake`. Run as a proxy between M1 and the server: complete your own handshake with each side, read everything including M1's login. **Show first that you still can't alter M1's signed request** (since request signing is independent of the handshake), then restart secure and show the real handshake rejects your proxy outright.

**Captures 1 (`1_plain`) and 2 (`2_secure`) are A+B's** — they produce these just by running normally (weak and secure respectively), no Mallory involved. **Captures 3, 6, and 7 are yours to drive and document:**

- `3_A1_mitm.pcapng` — two TCP connections (M1→you on 6000, you→server on 5050; the `X` M1 sends differs from the `X` the server receives), produced during this A1 demo.
- `6_replayed_frame.pcapng` — while running as the A1 proxy (or standalone against a secure handshake), capture one encrypted frame and resend it verbatim; show the receiver's nonce-counter check rejects the replay. This is your action, not something that falls out of A+B's normal run.

## A5 — Milestone 2 (mandatory, lives in B's `member.py`)

`--weak no-proof`. With proofs off, M3 sends `d_3 · g` instead of `d_3`. **Damage to show:** the vault fails to open and nobody can tell who cheated. **Fix to show:** with proofs restored, the server (A) rejects M3's bad proof specifically and falls back to opening with another honest member. No Wireshark capture needed here — demonstrate with program logs (M3's bad proof, A's rejection line).

## A7 — Milestone 3 (bonus, reuses your A1 proxy)

`--weak unsigned-ballots`. **Extend your Milestone-1 proxy** — don't write a second one from scratch — to intercept vote frames: multiply the `c_2` of a captured "no" ballot by `g`, flipping it to a "yes" without decrypting anything. Damage: the total is off by one. Fix: signed ballots make the server reject the tampered one. Sync with A before starting, since this is the one place your work directly depends on their M1 code rather than standing alone.

Capture `7_A7_vote_mitm.pcapng` is yours too — produced the same way as 3 and 6, while you're actively running this attack.

## README (yours, write last)

Exact commands to start every program, run each milestone, run A1 and A5, and run A7, and produce each capture. Write this only once everything actually runs — not from memory of what was planned — and have someone who didn't write it try the commands verbatim.

## Checklist before calling any milestone done

**M1:**
- [ ] A1 runs in both modes: weak (you succeed, logged) and secure (your proxy attempt is logged and rejected)
- [ ] You've confirmed, live, that even in weak mode you cannot alter M1's signed request

**M2:**
- [ ] A5 runs in both modes: weak (vault fails to open, nobody identifiable) and secure (M3's bad proof rejected, another member opens it instead)
- [ ] You've confirmed the `--weak no-proof` toggle lives cleanly in B's code and doesn't leak into the secure path by default

**M3:**
- [ ] A7 runs in both modes: weak (ballot flipped, total off by one, logged) and secure (tampered/unsigned ballot rejected)
- [ ] Confirmed with A+B whether a 7th capture is expected for A7 — the spec's list of 6 captures is built around A1/A3/A4, not A7, so this may need a judgment call or a question to the TA
- [ ] README has been run command-by-command by a teammate who didn't write it, and covers every program, both mandatory attacks, A7, and all captures
