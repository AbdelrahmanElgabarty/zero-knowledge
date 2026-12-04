# CLAUDE.md

<!-- handoff:learnings:begin -->
## Session Learnings (auto-updated by handoff)

### Implicit Rules
- Stack: Python 3.10+, cryptography package (P-256 ECDSA/ECDH, AES-256-GCM); stdlib secrets/hashlib/json/socket only for crypto code, never random.
- Canonical encoding: json.dumps(value, sort_keys=True, separators=(',',':')).encode() for everything signed or hashed.
- Project hash H(label, *values, q) in treasury/encoding.py takes q as a param, not a module global; already correct, do not rewrite.
- RFC3526 group-14 (p 2048-bit, q=(p-1)/2, g=4): NOT in treasury/config.py yet — C's responsibility, not implemented. Don't assume it exists; A's parts that need it (login.py, requests.py, sharing.py, opening.py verify functions) are blocked until C merges it.
- GROUP = sorted student IDs joined with '-'; must appear in every cert, hash and signed-message transcript; enforce explicitly in verify functions.
- Branching: feature/<component> branches PR into develop, never main directly; only repo owner (user) merges into main at the end.
- Each program logs one line per event incl. first 8 hex digits of values involved, to terminal and <program>.log file.
- --weak <name> CLI flag toggles weakened demo modes; canonical names fixed in treasury/config.py WEAKNESS_NAMES: unsigned-handshake, fixed-nonce, short-challenge, no-nonce, no-proof, no-share-check, unsigned-ballots. Do not paraphrase in docs or code.
- `SecureChannel` class body in treasury/channel.py (encrypt/decrypt, nonce-counter logic) is owned by A alone — don't write a second implementation.

### Key Decisions
- Decision: no placeholder standing in for teammate component (config.py/certificates.py) — Reason: ownership boundaries; prior placeholder hid soundness bug and was reverted.
- Decision: test-only mocks allowed, never committed placeholders — Reason: unblock tests without owning teammate code.
- Decision: code at 3rd-year-student understandability level, no speculative defensive code (e.g. rejected broad try/except around server dispatch loop) — Reason: course project readability; generic defense without named problem adds noise.
- Decision: channel.py SecureChannel body owned solely by A — Reason: avoid two competing implementations with B.
- Decision: server must store commitment R from login-interactive and use stored value in login-proof, never client-resupplied — Reason: Schnorr soundness (prior bug).
- Decision: malformed hex off wire must reject gracefully, not bare int(x,16) crash — Reason: remote crash surface.
- Decision: team member work tracked in Jira via owner-B/C/D labels, Jira assignee only for user's own A tickets — Reason: teammates not yet invited to SCRUM site; user directive 'only assign to me what I own'.
- Decision: Mermaid dependency diagram kept OUT of repo, local-only at Desktop member-briefs folder — Reason: user explicitly refused diagram on GitHub.
- Decision: cross-check Jira against repo/PR merges and correct ticket status whenever something merges — Reason: standing user directive, keep tracker honest.

<!-- handoff:learnings:end -->
