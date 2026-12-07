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

Each program runs in its own terminal, with the virtual environment activated. Run the steps in this order.

**Step 1: fresh start.** Delete the old keys and files: the whole `runtime/` folder. Run one of these in the project folder.

```powershell
# PowerShell
Remove-Item -Recurse -Force runtime -ErrorAction SilentlyContinue
```

```bash
# Git Bash / macOS
rm -rf runtime
```

**Step 2: each program creates its own P-256 key pair**, each in its own terminal. Every command writes `private_key.pem` (never leaves that folder) and `public_key.pem` into `runtime/<name>/`, then exits.

```bash
# Terminal 2 (server)
python -m treasury.server --keygen

# Terminal 3 (M1)
python -m treasury.member --name M1 --keygen

# Terminal 4 (M2)
python -m treasury.member --name M2 --keygen

# Terminal 5 (M3)
python -m treasury.member --name M3 --keygen

# Terminal 6 (M4)
python -m treasury.member --name M4 --keygen

# Terminal 7 (M5)
python -m treasury.member --name M5 --keygen
```

**Step 3: the founder sets everything up once.** One run creates the founder's own P-256 key pair, reads each program's `public_key.pem`, and writes `cert.json` and `founder.pub` into each program's folder. If a public key is missing or is not a P-256 PEM key, it logs one line per program (with that program's `--keygen` command), writes no certificate at all, and exits with code 1; run the `--keygen` command, then step 3 again. Running step 3 again on an existing setup keeps the founder key pair and every program's keys, and issues new certificates.

```bash
# Terminal 1 (founder)
python -m treasury.founder
```

The threshold t and the number of members n are parameters, not fixed numbers in the code. The defaults are t = 3 and n = 5 (`--t 3 --n 5`); the examiner may ask for other values, for example `python -m treasury.founder --t 2 --n 4` after `--keygen` runs for the server and M1 to M4 only.

**Step 4: run the server and the members.**

```bash
# Terminal 2 (server): leave running
python -m treasury.server

# Terminal 3 (M1): exits after its one request
python -m treasury.member --name M1 --register --login interactive --spend 50 --reason pizza

# Terminal 4 (M2): exits after its one request
python -m treasury.member --name M2 --register --login noninteractive --spend 25 --reason snacks
```

Steps 1 to 3 are the **setup** used by every sequence below (the setup covers the founder, the server, and M1 to M5). Step 4 brings up the server and two members who each register, log in (M1 interactive, M2 non-interactive), and send one signed request. This covers the M1 "Show live" checklist (both login modes, signed requests in the ledger). Use `--login both` to run both login modes for one member.

### A1 — MITM on the unsigned handshake

**Weak mode** (after the setup, steps 1 to 3):

```bash
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza --weak unsigned-handshake
```

**Tamper check** (shows a signed request can't be altered even in weak mode). Start Mallory like this instead of the line above:

```bash
python -m treasury.mallory --attack A1 --weak unsigned-handshake --tamper-field amount --tamper-value 5000
```

**Secure mode** (after the setup, steps 1 to 3; drop `--weak` from server and member only):

```bash
python -m treasury.server
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza
```

### Making the captures

Wireshark: loopback interface (on Windows, "Adapter for loopback traffic capture"; on macOS, `lo0`), filter `tcp.port == 5050 || tcp.port == 6000`. Start the capture before the first terminal command in each sequence below. Step 1 of the setup deletes `runtime/`, so the logs hold only that one run.

Each sequence below starts with the setup (steps 1 to 3 of **Start the programs**). The committed captures were made before the programs created their own key pairs (the founder made them), so their `founder.log` files show the older setup lines.

**1_plain** (plaintext, no encryption), after the setup:

```bash
python -m treasury.server --weak no-encryption
python -m treasury.member --name M1 --register --login interactive --spend 50 --reason pizza --weak no-encryption
```

**2_secure** (same run, secure version), after the setup:

```bash
python -m treasury.server
python -m treasury.member --name M1 --register --login interactive --spend 50 --reason pizza
```

**3_A1_mitm**: the A1 weak-mode sequence above. `founder.log` in this folder holds a first setup at 15:57:20, then a second setup at 15:57:34 (made with the earlier `--reset` option); the capture is the second run.

**6_replayed_frame**, after the setup:

```bash
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake --replay-nth 1
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza --weak unsigned-handshake
```

After each capture: save the `.pcapng` into its own folder under `captures/`, then copy that run's logs in:

```bash
cp runtime/logs/*.log captures/<folder-name>/
```

## Milestone 2: The treasury key

Prerequisite: `GROUP` set in `treasury/config.py`, `pip install -r requirements.txt`, virtual environment active.
Run everything from the repo root, one terminal per program. Logs are written to `<program>.log`.

### Fresh start (keys, certificates)
```bash
rm -rf runtime *.log
python -m treasury.server --keygen
for i in 1 2 3 4 5; do python -m treasury.member --name M$i --keygen; done
python -m treasury.founder                              # phase 1: certificates
```

### Run Milestone 2 (secure version)
```bash
python -m treasury.server                               # terminal 1
python -m treasury.founder --vault --t 3 --n 5          # phase 2: shares, commitments, vault, erase secrets
# every member checks its share, M1 asks to open, M1, M3, M5 agree (run in this order):
python -m treasury.member --name M1 --register --share-check --open --send-share
python -m treasury.member --name M3 --register --send-share
python -m treasury.member --name M5 --register --send-share
# again with M2, M4, M5 (new --open): same file
```
Other thresholds: `--t 2 --n 4`, `--t 4 --n 5`. Optional: `--vault-file <path>` encrypts your own file.

### Mandatory attack A5: cheating member
```bash
# weak: server and members with --weak no-proof, M3 cheats
python -m treasury.server --weak no-proof
python -m treasury.founder --vault --t 3 --n 5
python -m treasury.member --name M1 --register --weak no-proof --open --send-share
python -m treasury.member --name M3 --register --weak no-proof --send-share --cheat M3
python -m treasury.member --name M5 --register --weak no-proof --send-share
# secure: fresh start, same commands without --weak, then M4 also: the server rejects M3 and opens with M4
```
Step by step: `docs/A5_RUNBOOK.md`.

### Bonus attack A6: dishonest founder
```bash
python -m treasury.server
python -m treasury.founder --vault --t 3 --n 5 --weak no-share-check        # founder gives M4 a bad share
python -m treasury.member --name M4 --register --weak no-share-check --share-check    # weak: M4 does not notice
# secure: fresh start, same founder command, member without --weak:
python -m treasury.member --name M4 --register --share-check                # M4 complains at setup
```
Step by step: `docs/A6_RUNBOOK.md`.

### Tests
```bash
python -m unittest discover -s tests
```
