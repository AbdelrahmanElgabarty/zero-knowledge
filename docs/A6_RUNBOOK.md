# A6 runbook: dishonest founder (bonus)  [M2-29 damage, M2-31 live run, M2-32 recording]

Like I'm five: the founder hands M4 a puzzle piece from a *different* puzzle. Without checking, M4 does not notice;
every time M4 helps open the chest it fails. With checking, M4 shouts "this piece does not fit!" at setup.

IMPORTANT: the founder is the attacker, so the founder keeps `--weak no-share-check` in BOTH the weak and the secure run.
What changes between the runs is only the **members**: weak = members skip the check, secure = members run it.

## 0. Fresh start (before each run)
```bash
rm -rf runtime *.log
python -m treasury.server --keygen
for i in 1 2 3 4 5; do python -m treasury.member --name M$i --keygen; done
python -m treasury.founder
```

## PART 1: steps 1 to 3 (this is M2-29)
1. **Say it (15 s):** "Goal: the founder gives M4 a share that does not match the commitments. Weakness: `--weak no-share-check`."
2. **Run weak (45 s):**
```bash
# Terminal 1
python -m treasury.server
# Terminal 2: the dishonest founder gives M4 a bad share
python -m treasury.founder --vault --t 3 --n 5 --weak no-share-check
# Terminal 3: members skip the share check, so nobody complains
python -m treasury.member --name M4 --register --weak no-share-check --share-check
```
3. **Damage (45 s):** open with M1, M2, M4: M4's share is rejected (`proof FAILED`) and the vault stays closed.
```bash
python -m treasury.member --name M1 --register --weak no-share-check --open --send-share
python -m treasury.member --name M2 --register --weak no-share-check --send-share
python -m treasury.member --name M4 --weak no-share-check --send-share        # rejected by the server
```
   Do a second opening that includes M4 to show EVERY opening with M4 fails; then an opening with M1, M2, M3 (new `--open`) -> works.
   Right away: `python scripts/collect_logs.py A6_weak`

## PART 2: step 4 (this is M2-31, together with part 1 = the full live run)
4. **Run secure (60 s):** fresh start; server as before; the founder STILL uses `--weak no-share-check`; members WITHOUT `--weak`:
```bash
python -m treasury.server
python -m treasury.founder --vault --t 3 --n 5 --weak no-share-check
python -m treasury.member --name M4 --register --share-check
```
   Expected: M4's log `share check FAILED` (g^(s_4) != h_4), server log `COMPLAINT from M4: ...`, M4 refuses to take part.
   Then `python -m treasury.member --name M4 --send-share` is refused too.
   Show the code line of the check: `verify_share(...)` in `treasury/sharing.py` (`pow(g, share, p) == h_i`).
   `python scripts/collect_logs.py A6_secure`

## Things to verify on your first try
- Whether the server also needs `--weak no-share-check` for the weak run: search the code (Ctrl+Shift+F in VS Code) for `no-share-check` in `treasury/server.py`. If it has no effect there, leave the server without it.
- Whether `--register` can be repeated in the same server session (see A5 runbook).

## Pass / fail checklist
- [ ] weak: M4 did not complain
- [ ] weak: every opening that includes M4 failed; the opening without M4 worked
- [ ] secure: M4 complained at setup and the server logged it
- [ ] GROUP visible in the logs

## Be ready
"Why is this the founder's fault and how does the commitment catch it?" h_4 is computed by everyone from the signed
commitments, so a share that is not f(4) can never satisfy g^(s_4) = h_4.
