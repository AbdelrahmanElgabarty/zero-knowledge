# A5 runbook: cheating member (mandatory)  [M2-26 live run, M2-27 recording]

Like I'm five: M3 hands in a *spoiled* cooked box. Without a taste test (the proof) the soup is ruined and nobody
knows who spoiled it. With the taste test the server throws M3's box away and cooks with another kid's.

Use one terminal per program (macOS: Cmd+T opens a new tab). Run everything from the repo root with `.venv` active.

## 0. Fresh start (do this before BOTH the weak run and the secure run)
```bash
rm -rf runtime *.log                                   # old keys, shares and logs
python -m treasury.server --keygen                     # server key pair
for i in 1 2 3 4 5; do python -m treasury.member --name M$i --keygen; done
python -m treasury.founder                             # phase 1: certificates (add --n 5 if it asks)
```

## 1. Say it (15 s)
"Mallory's goal: M3 sends d_3 * g instead of d_3, so the vault cannot open. The weakness is `--weak no-proof`:
members send d_i without a proof."

## 2. Run WEAK (45 s)
```bash
# Terminal 1
python -m treasury.server --weak no-proof
# Terminal 2 (server must be running)
python -m treasury.founder --vault --t 3 --n 5
# Terminal 3: the opening. M1 asks to open and agrees; M3 cheats; M5 agrees. First three shares are used.
python -m treasury.member --name M1 --register --weak no-proof --open --send-share
python -m treasury.member --name M3 --register --weak no-proof --send-share --cheat M3
python -m treasury.member --name M5 --register --weak no-proof --send-share
```
Point at: the server accepting shares with no proof check (no `g^z = T1*h_i^e` line).

## 3. Show the damage (30 s)
Expected: the vault does NOT open (AES-GCM tag mismatch) and no log line names M3.
Right away: `python scripts/collect_logs.py A5_weak`

## 4. Run SECURE (60 s)
Stop everything (Ctrl+C in the server), do the **Fresh start** again, then the same programs WITHOUT `--weak`:
```bash
python -m treasury.server
python -m treasury.founder --vault --t 3 --n 5
python -m treasury.member --name M1 --register --open --send-share
python -m treasury.member --name M3 --register --send-share --cheat M3
python -m treasury.member --name M5 --register --send-share
python -m treasury.member --name M4 --register --send-share      # the replacement member
```
Expected log lines (your wording may differ slightly):
- `decryption share from M1: ... g^z = T1*h_i^e and c1^z = T2*d^e: OK`
- `decryption share from M3: d=...  proof FAILED, rejected`
- `vault OPENED with S=[1, 4, 5]`

Show the code: `verify_dec_share` in `treasury/decryption.py`, the two lines
`pow(g, z, p) == T1 * pow(h_i, e, p) % p` and `pow(c1, z, p) == T2 * pow(d, e, p) % p`.
Then: `python scripts/collect_logs.py A5_secure`

## Things to verify on your first try (I could not see these in the code)
- Does `--register` on a second run of the same member in the same server session complain? If yes, use it only on each member's first run after the server starts.
- If login asks for a typed secret, add `--login noninteractive`.
- If `--open --send-share` together is refused, run `--open` first, then `--send-share` as a second command for M1.
- Does the server need `--weak no-proof`? Yes for A5: it is the server that skips the proof check.

## Pass / fail checklist (write the real result next to each in the PR)
- [ ] weak: vault did not open and no log names M3
- [ ] secure: M3 rejected with `proof FAILED`
- [ ] secure: vault opened with another member
- [ ] GROUP visible in the logs
- [ ] four members were used in the secure run (3 needed + one replacing M3)

## Be ready for the examiner
"Make M4 cheat instead" (`--name M4 --cheat M4`), "change one hex digit of z and show it is rejected",
"open with 2 of 4 / 4 of 5" (`--t 2 --n 4`), "why can't M3 fake the proof?"
(z = w + e*s_3 only works if the same s_3 is behind h_3 and d_3).
