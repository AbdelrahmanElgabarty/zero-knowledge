# Zero Knowledge — Treasury Project Plan

*Team: Zero Knowledge. Repo: `zero-knowledge`. Cryptography course group project. 4 members. Deadline: 12 December 2026. Live evaluation follows (15 min/group).*

> Status: **draft v1** — refine as the team's actual pace and strengths become clear.

## 1. What we're building

A club treasury system (founder, server, members M1–M5, attacker Mallory) built on the provided starter project, across three milestones:

| Milestone | Goal | Mandatory attack |
|---|---|---|
| M1 — Secure channel & login | Certificates, signed key exchange, encrypted channel, zero-knowledge login, signed requests | A1 (unsigned handshake) |
| M2 — Treasury key | Shamir 3-of-5 vault key, opened without ever rebuilding the key | A5 (cheating member / missing proof) |
| M3 — Private spending vote | Homomorphically tallied encrypted votes | Bonus attack: **A7** (chosen — only bonus attack that lives in M3) |

Each milestone ships a deliberately weakened mode (`--weak <name>`) plus the secure mode that stops the same attack.

## 2. Module descriptions

| Module | What it is |
|---|---|
| **`server.py`** | The always-on program on `127.0.0.1:5050`. Verifies every certificate and handshake signature, runs the encrypted channel, checks both login proofs, enforces signed requests + sequence numbers, keeps the ledger. In M2 it verifies each member's decryption-share proof and combines valid shares (Lagrange interpolation) to recover the vault key. In M3 it opens votes, accepts one ballot per member, homomorphically combines the encrypted ballots, and coordinates the 3-member decrypt of the total. |
| **`member.py`** | One codebase, run as five separate processes (M1–M5). Does the client side of the handshake and both login modes, signs every outgoing request. Holds its own Shamir share `s_i`, checks it against the founder's commitments, produces the `(T1, T2, e, z)` decryption-share proof on request. Encrypts and signs its own ballot in M3. |
| **`founder.py`** | A one-time setup program, not continuously running. Issues every certificate (server + M1–M5). Generates the secret `s` and the sharing polynomial, computes shares and commitments, builds and encrypts the vault, then erases every secret intermediate value. Heaviest in M2 setup; idle in M3. |
| **Shared crypto core** (encoding, `H()`, `GROUP` config, cert format) | Not a standalone program — a small library every other module imports. Must be built and frozen **first**: if server and member disagree on it even slightly, nothing talks to anything. |
| **`mallory.py`** | Attack-only program, never part of the real system. Drives A1 (MITM proxy on the handshake) and A7 (bonus, M3, extends the same proxy). **A5 is not implemented here** — it's a `--weak no-proof` flag inside B's `member.py`; D runs and demos it by starting a member in that mode, but writes no decryption-share code of their own. Produces its own attacker log and drives the Wireshark captures (3, 6, 7). |

## 3. Language & tooling

- **Python 3.10+** — this is mandated by the assignment itself, not a team choice.
- **`cryptography` package** for everything real: P-256 key generation, ECDSA sign/verify, ECDH, HKDF, AES-256-GCM.
- **`ecdsa` package** only if a future attack needs a chosen signing nonce (not needed for A7, so skip unless scope changes).
- **Standard library**: `hashlib`, `secrets` (never `random` for anything secret), `json`, `socket`.
- **Testing**: use whatever the starter project already has wired up (likely `pytest`) — don't introduce a second test runner.
- **Wireshark + Npcap/loopback capture**, **CyberChef**, **SageMathCell** — browser tools, no install beyond Wireshark/Npcap.

## 4. Repository structure

We extended the provided starter project (not designed from scratch) — extracted and merged in. Its real layout does **not** match our original guess: protocol modules are shared files containing both sides' functions (member-side and server-side in the same file), not split one-file-per-owner. Real layout:

```
zero-knowledge/
├── treasury/
│   ├── config.py          # GROUP, ports, t/n defaults, WEAKNESS_NAMES — no p/q/g yet, add it here or in a new group.py → C adds RFC3526 group
│   ├── encoding.py         # canonical_json(), H(label,*values,q=) — DONE, matches spec exactly
│   ├── certificates.py     # Certificate dataclass, create_certificate() [C/founder], verify_certificate() [A+B+D, everyone who checks a cert]
│   ├── channel.py          # P-256 keypair, handshake transcript, HKDF derive, SecureChannel.encrypt/decrypt — shared by A (server side) and B (member side)
│   ├── login.py            # register_login_secret/make_interactive_response/make_noninteractive_response [B] + verify_interactive_login [A] — verify_noninteractive_login is MISSING, must be added
│   ├── requests.py         # request_transcript(), sign_request() [B], verify_request() [A]
│   ├── sharing.py          # evaluate_polynomial/make_shares [C], verify_share [B], lagrange_coefficient [A]
│   ├── opening.py          # make_decryption_share [B], verify_decryption_share/combine_decryption_shares [A]
│   ├── voting.py           # encrypt_vote/ballot_transcript [B], verify_ballot [A]
│   ├── network.py          # baseline one-shot TCP helpers (accept→one message→close) — A/B REPLACE this with a persistent per-connection loop for M1, don't just extend it
│   ├── framing.py          # length-prefixed JSON framing — done
│   ├── logging_utils.py    # shared log-line formatter — done
│   ├── founder.py          # entry point (TODO body) → C
│   ├── server.py           # entry point, currently baseline smoke-test only → A rewrites main()/handle()
│   ├── member.py           # entry point, currently baseline smoke-test only → B rewrites main()
│   └── mallory.py          # entry point (TODO body) → D
├── tests/
│   ├── test_encoding.py    # starter-provided, passing
│   └── test_framing.py     # starter-provided, passing
│   # add test_channel.py / test_login.py / test_sharing.py / test_opening.py / test_voting.py as each module fills in
├── docs/
│   └── IMPLEMENTATION_CHECKLIST.md   # starter-provided per-milestone checklist, read alongside this plan
├── captures/
│   ├── 1_plain/
│   ├── 2_secure/
│   ├── 3_A1_mitm/
│   ├── 6_replayed_frame/
│   └── 7_A7_vote_mitm/          # extra — confirm with TA if expected beyond the listed 6
├── recordings/
├── design_sheet.pdf
├── README.md
└── requirements.txt
```

**Shared-module consequence:** A and B (and C for `sharing.py`) are not isolated by file — every sprint's work lands in the same ~7 modules from more than one person. Coordinate function-by-function within each file (git handles non-overlapping functions in one file fine; conflicts only arise if two people touch the same function), and treat "my file" language in §5 below as "my functions in these files," not file-level ownership.

Branching: one feature branch per owner (`feature/<component>-<milestone>`, e.g. `feature/server-m1`), PR into `develop` at each sprint's build deadline so the commit history actually shows each member's work across the weeks, as required. `main` stays protected by convention (README's "Branching model") — only the repo owner merges into it, once, at the very end. Never target `main` directly.

## 5. Team roles

Component ownership, **persistent across all three milestones** — not one person per milestone. This is what lets the team actually do the milestones in order: every sprint needs a slice of work from all four people, so nobody sits idle while another milestone is "someone else's." Ownership is by **function within shared modules**, not by file — see §4.

| Role | Owns (functions, by module) | Across the project |
|---|---|---|
| **A** | `server.py` entry point; `verify_interactive_login`+`verify_noninteractive_login` (login.py, add the missing one); `verify_request` (requests.py); `verify_certificate` call sites; `verify_decryption_share`/`combine_decryption_shares`/`lagrange_coefficient` (opening.py, sharing.py); `verify_ballot` (voting.py); server side of `channel.py`'s handshake+`SecureChannel` use | Cert/login verification (M1) → proof verification + Lagrange combine (M2) → vote tally (M3) |
| **B** | `member.py` entry point; `register_login_secret`/`make_interactive_response`/`make_noninteractive_response` (login.py); `sign_request` (requests.py); `verify_share` (sharing.py); `make_decryption_share` (opening.py); `encrypt_vote`/`ballot_transcript` (voting.py); member side of `channel.py` | Handshake/login/signing (M1) → share-check + decryption proof (M2) → ballot encryption (M3) |
| **C** | `founder.py` entry point; `create_certificate` (certificates.py); `make_shares`/`evaluate_polynomial` (sharing.py); RFC3526 group constants (new, in config.py or group.py); `encoding.py` already matches spec, just confirm | Build core first (M1) → heaviest at M2 setup (sharing, commitments, vault) → idle M3, does the design sheet instead |
| **D** | `mallory.py` + all 3 attacks | A1 (M1) → A5 (M2) → A7 (M3), each timed right after that milestone's feature lands; also owns the README |

Rotation note: do a 30–45 min walkthrough after each milestone so everyone can speak to any part of the code — the live eval questions any student about any file, not just what they wrote.

## 6. Module pick summary

Use these couple-sentence blurbs to pick from — full detail is in each person's own brief file (`MEMBER_A.md` / `B` / `C` / `D`).

- **A — Server.** You build and run the one program everyone else's messages pass through: cert/login verification and the ledger in M1, proof verification and the Lagrange combine in M2, the vote tally in M3. No attack, but you touch every milestone's "trust" logic.
- **B — Member.** The client-side mirror of A, in every milestone: handshake/login/signing in M1, the share-check and decryption-proof in M2, ballot encryption in M3. No attack either — densest pure-protocol work of the four.
- **C — Founder & crypto core.** You build the shared primitives everyone else depends on first, then go heaviest in M2 (secret sharing, commitments, the vault) and go quiet in M3. No attack, but you own the design sheet — you'll know every value in the system better than anyone.
- **D — Mallory & attacks.** You build and run the attacker program against each milestone right after it lands: A1 in M1, A5 in M2, A7 in M3 (bonus). Naturally has slack between milestones since you can't attack what isn't built yet — that slack goes to the README.

## 7. Sprint plan & deadlines

Milestones run strictly **in order** — this is the whole point of switching to component ownership. Each sprint below needs a contribution from all four people, not just one owner; nobody is idle waiting for a later sprint to start. Schedule restarted from today (Mon 23 Nov) since the work was only split today. Sprint 3 is deliberately tight — M3 is the smallest milestone.

| Sprint | Dates | Who does what | Build deadline | Retest/buffer | Demo |
|---|---|---|---|---|---|
| **Sprint 1 — M1** | Mon 23 – Sun 29 Nov | C: crypto core + certs (first) · A: handshake/channel/ledger · B: both logins/signing · D: A1 once A+B's channel works | Thu 26 Nov | Fri 27 – Sat 28 Nov | Sun 29 Nov |
| **Sprint 2 — M2** | Mon 30 Nov – Sat 5 Dec | C: sharing/commitments/vault (heaviest week) · A: proof verification + combine · B: share-check + decryption proof · D: A5 demo once the opening flow works | Thu 3 Dec | Fri 4 Dec | Sat 5 Dec |
| **Sprint 3 — M3 + A7** | Sun 6 – Wed 9 Dec | A: vote tally · B: ballot encryption · D: A7 (coordinate with A on the reused proxy) · C: quiet, finishes the design sheet | Mon 7 Dec | Tue 8 Dec | Wed 9 Dec |
| **Sprint 4 — hardening** | Thu 10 – Fri 11 Dec | C: polish design sheet · D: README + recordings + drives captures 3/6/7 · A + B: produce captures 1/2 + full rehearsal | Thu 10 Dec (all deliverables drafted) | Fri 11 Dec (full rehearsal) | **Submit well before Sat 12 Dec** |

Sprint reviews use the assignment's own literal "Show live" checklist per milestone — no need to invent acceptance criteria. If a build deadline slips, the retest/buffer days are the first thing to sacrifice, not the demo date — flag it in standup immediately rather than quietly eating into the next sprint.

## 8. Day-to-day process

- **Standup**: async or 10 min, every 2 days. What's done / what's next / what's blocked.
- **Board**: GitHub Projects on the submission repo itself (Backlog / In Progress / Review / Done), issues tagged by sprint + owner.
- **Integration checkpoint**: within each sprint, A's and B's pieces must talk to each other live before that sprint is called done — they're building the two halves of the same milestone in parallel with each other, every sprint, not just in Sprint 1.
- **Retro**: 10 min at end of each sprint — specifically flag anything that surprised us at integration, and whether D's attack for that milestone is realistically landing before the demo or needs to slip into the buffer days.

## 9. Sprint 4 task split

- **C** → design sheet (value table, message flows — maps directly onto what they built, and they had a quiet Sprint 3 to get a head start)
- **D** → README + all screen recordings + drives and documents captures 3 (`3_A1_mitm`), 6 (`6_replayed_frame`), 7 (`7_A7_vote_mitm`) — these need Mallory actively running, so only D can produce them
- **A + B** → produce captures 1 (`1_plain`) and 2 (`2_secure`) by just running normally (weak and secure) · full rehearsal of the "fresh start" live-eval sequence

## 10. Deliverables checklist

- [ ] Private GitHub repo, TA invited, commit history shows all 4 members across weeks
- [ ] README with exact run commands for every program, milestone, mandatory attacks, bonus attack, each capture
- [ ] Design sheet (≤4 pages): GROUP + member IDs, value table, message flows, one line per attack
- [ ] Wireshark captures (own folder + program logs each): `1_plain`, `2_secure` (A+B, normal runs), `3_A1_mitm`, `6_replayed_frame`, `7_A7_vote_mitm` (D, Mallory actively running) — 5 total since we picked A7 over A3/A4, whose captures (`4_A3_short_challenge`, `5_A4_replay`) don't apply; confirm this substitution with the TA
- [ ] Screen recording per attack (≤3 min each, four-step format)

## 11. Open decisions

- [ ] Confirm A7 as the bonus attack with the whole team
- [ ] Lock the `GROUP` value (sorted student IDs, `-`-joined) before anyone starts coding
- [x] ~~Decide GitHub repo name~~ — **Zero Knowledge**, repo `zero-knowledge`
- [ ] Invite TA to the repo
- [ ] Extract the starter ZIP and reconcile §4's proposed file mapping against its real structure
