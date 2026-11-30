# Zero Knowledge — Treasury Project

Cryptography course group project: a club treasury's secure channel, Shamir-shared vault key, and private spending vote, built across three milestones (M1–M3), each with a required attack demonstration. Deadline: **12 December 2026**.

See `PLAN.md` for the full sprint schedule, role split, and module descriptions, and each `MEMBER_X.md` for your individual spec and checklist.

## Team & roles

| Person | Owns | Across the project |
|---|---|---|
| **A** | `server.py` | Cert/login verification (M1) → proof verification + Lagrange combine (M2) → vote tally (M3) |
| **B** | `member.py` | Handshake/login/signing (M1) → share-check + decryption proof (M2) → ballot encryption (M3) |
| **C** | `founder.py` + shared crypto core | Build core first (M1) → heaviest at M2 setup → idle M3, does the design sheet instead |
| **D** | `mallory.py` + all 3 attacks | A1 (M1) → A5 (M2) → A7 bonus (M3); also owns this README |

## Branching model

- **`main`** — the submission branch. Protected. **Only the repo owner can merge into `main`**, and only once, near the deadline, after `develop` is fully tested and the deliverables checklist is complete.
- **`develop`** — the actual working branch. Everyone branches off this, and PRs merge back into this, for the entire project.
- **Feature branches**, one per person per milestone, named:
  ```
  feature/<component>-<milestone>
  ```
  where `<component>` is the file/role you own (`server`, `member`, `founder`, `mallory`) — e.g. `feature/server-m1`, `feature/member-m2`, `feature/mallory-m3-attack`. Since each component maps to exactly one person for the whole project, the name identifies both the owner and the piece at a glance. Keep branches short-lived — open the PR as soon as the piece is testable, not when it's "finished."

## Workflow

1. Branch off the latest `develop`: `git checkout develop && git pull && git checkout -b feature/<component>-<milestone>`
2. Commit as you go. Don't squash your whole milestone into one commit — the submission requires commit history showing each member's work across the weeks.
3. Open a PR into `develop` (never into `main` directly — `main` will reject it).
4. At least one other teammate reviews before merging into `develop`, since two people's code (server/member) interoperate directly every sprint — a second pair of eyes catches wire-format drift before it becomes an integration bug.
5. Only once `develop` passes a full milestone's "Show live" checklist does that sprint count as done.
6. **Merging `develop` → `main` happens exactly once**, by the repo owner, during Sprint 4 (hardening), after the full rehearsal — not per-sprint.

## Rules for agents working in this repo

- Never push directly to `main`. If a push to `main` is rejected, that's branch protection working as intended — open a PR into `develop` instead.
- Never force-push to `develop` or `main`.
- Don't rename or restructure files already in the starter project — extend them in place.
- `GROUP`, `H()`, and the canonical encoding live in the shared crypto core — don't redefine them locally in your own module.
- Before opening a PR, run whatever test suite exists in `tests/` — don't rely on manual testing alone.

## Repository structure

See `PLAN.md` §4 for the full proposed layout and per-file ownership.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate   # or venv\Scripts\activate on Windows
pip install -r requirements.txt
```

Commands for running each program, Milestone 1, and attack A1 are in the **Milestone 1** section below.

## Milestone 1 — Secure channel and login

### Start the programs

Four terminals, in order, each with the virtual environment activated:

```bash
# Terminal 1 — one-time setup
python -m treasury.founder --reset --n 4

# Terminal 2 — leave running
python -m treasury.server

# Terminal 3 — exits after its one request
python -m treasury.member --name M1 --register --login interactive --spend 50 --reason pizza

# Terminal 4 — exits after its one request
python -m treasury.member --name M2 --register --login noninteractive --spend 25 --reason snacks
```

This brings up the founder (once), the server, and two members who each register, log in (M1 interactive, M2 non-interactive), and send one signed request — covering the M1 "Show live" checklist (both login modes, signed requests in the ledger).

**Keys and certificates.** The server and each member create their own P-256 key pair; the founder only signs their public key. On every founder run (with or without `--reset`), for every program whose `runtime/<name>/public_key.pem` is missing, the founder starts that program's own key generation as a separate process (`python -m treasury.server --keygen`, `python -m treasury.member --name M1 --keygen`). That process writes `private_key.pem` and `public_key.pem` into its own folder and logs the public key hash in its own log. The founder then reads only `public_key.pem`, logs `received public key of <name>: hash ...`, and writes `cert.json` and `founder.pub` into that folder. The founder never reads `private_key.pem`. Each program can also create its key pair manually: `python -m treasury.server --keygen`, `python -m treasury.member --name M1 --keygen` (and so on for every member). To use keys made that way, run those commands first, then `python -m treasury.founder --n 4` without `--reset` (`--reset` deletes the program folders, keys included).

### A1 — MITM on the unsigned handshake

**Weak mode:**

```bash
python -m treasury.founder --reset --n 4
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza --weak unsigned-handshake
```

**Tamper check** (shows a signed request can't be altered even in weak mode):

```bash
python -m treasury.mallory --attack A1 --weak unsigned-handshake --tamper-field amount --tamper-value 5000
```

**Secure mode** (drop `--weak` from server and member only):

```bash
python -m treasury.founder --reset --n 4
python -m treasury.server
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza
```

### Making the captures

Wireshark: loopback interface (on Windows, "Adapter for loopback traffic capture"; on macOS, `lo0`), filter `tcp.port == 5050 || tcp.port == 6000`. Start the capture before the first terminal command in each sequence below; clear `runtime/` first so the logs hold only that one run.

```bash
rm -rf runtime
```

**1_plain** (plaintext, no encryption):

```bash
python -m treasury.founder --reset --n 4
python -m treasury.server --weak no-encryption
python -m treasury.member --name M1 --register --login interactive --spend 50 --reason pizza --weak no-encryption
```

**2_secure** (same run, secure version):

```bash
python -m treasury.founder --reset --n 4
python -m treasury.server
python -m treasury.member --name M1 --register --login interactive --spend 50 --reason pizza
```

**3_A1_mitm**: the A1 weak-mode sequence above. `founder.log` in this folder holds a first setup at 15:57:20, then `--reset` at 15:57:34; the capture is the second run.

**6_replayed_frame**:

```bash
python -m treasury.founder --reset --n 4
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake --replay-nth 1
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza --weak unsigned-handshake
```

After each capture: save the `.pcapng` into its own folder under `captures/`, then copy that run's logs in:

```bash
cp runtime/logs/*.log captures/<folder-name>/
```
