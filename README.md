# Zero Knowledge: Treasury Project

ICS505 Cryptography group project: a secure channel with zero-knowledge login (M1), a 3-of-5 shared vault key (M2) and a private spending vote (M3).

GROUP = `16003070-16006612-16007284-16008929`

| Name | ID |
|---|---|
| Ziad Mohsen | 16003070 |
| Nourine Rasmy | 16006612 |
| Engy Rashdan | 16007284 |
| Abdelrahman ElGabarty | 16008929 |

## Setup

Python 3.10 or newer, from the project folder.

```bash
python -m venv .venv
.venv\Scripts\activate          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests    # optional
```

Run each program in its own terminal with the virtual environment active. Logs are written to `runtime/logs/`.

## Fresh start

Every section below begins with a fresh start. Stop any running server first.

```bash
Remove-Item -Recurse -Force runtime     # macOS/Linux: rm -rf runtime

python -m treasury.server --keygen
python -m treasury.member --name M1 --keygen
python -m treasury.member --name M2 --keygen
python -m treasury.member --name M3 --keygen
python -m treasury.member --name M4 --keygen
python -m treasury.member --name M5 --keygen
python -m treasury.founder              # issues the certificates
```

## Milestone 1: secure channel and login

```bash
python -m treasury.server               # leave running
python -m treasury.member --name M1 --register --spend 50 --reason pizza
python -m treasury.member --name M2 --register --spend 25 --reason snacks
```

Each member logs in both ways (interactive, then non-interactive). Use `--register` on a member's first command after a fresh start.

Refused certificates (another founder, another group, wrong name) and a changed or replayed encrypted frame:

```bash
python -m unittest -v tests.test_server.HandshakeTests.test_certificate_from_someone_other_than_the_founder_is_refused tests.test_server.HandshakeTests.test_certificate_for_another_group_is_refused tests.test_server.HandshakeTests.test_certificate_with_a_non_member_name_is_refused tests.test_server.ChannelTests.test_tampered_frame_closes_the_connection tests.test_server.ChannelTests.test_replayed_frame_closes_the_connection
```

The replayed frame is also shown live in capture 6.

## Milestone 2: shared vault key

Two openings of the same vault with different members:

```bash
python -m treasury.server               # leave running
python -m treasury.founder --vault --t 3 --n 5

python -m treasury.member --name M1 --register --open --send-share
python -m treasury.member --name M3 --register --send-share
python -m treasury.member --name M5 --register --send-share

python -m treasury.member --name M2 --register --open --send-share
python -m treasury.member --name M4 --register --send-share
python -m treasury.member --name M5 --send-share
```

`server.log` shows `vault opened` twice with the same `sha256`. After only two shares it logs `fewer than t: the vault stays closed`.

s exists nowhere after setup:

```bash
python -m unittest -v tests.test_founder.FounderEraseSecretsTests
```

**Other t and n** (example 2 of 4; for 4 of 5 change the numbers and use M1 to M5). After deleting `runtime/`:

```bash
python -m treasury.server --keygen
python -m treasury.member --name M1 --keygen
python -m treasury.member --name M2 --keygen
python -m treasury.member --name M3 --keygen
python -m treasury.member --name M4 --keygen
python -m treasury.founder --t 2 --n 4

python -m treasury.server               # leave running
python -m treasury.founder --vault --t 2 --n 4
python -m treasury.member --name M2 --register --open --send-share
python -m treasury.member --name M4 --register --send-share
```

## Milestone 3: private spending vote

Continue with the server from Milestone 2 (3 of 5).

```bash
python -m treasury.member --name M1 --spend 50 --reason pizza
```

The server logs `opened vote number N`. Use that number:

```bash
python -m treasury.member --name M1 --vote N --choice yes
python -m treasury.member --name M2 --vote N --choice yes
python -m treasury.member --name M3 --vote N --choice yes
python -m treasury.member --name M4 --vote N --choice no
python -m treasury.member --name M5 --vote N --choice no

python -m treasury.member --name M1 --tally
python -m treasury.member --name M3 --tally
python -m treasury.member --name M5 --tally
```

`server.log` shows `T=3 yes votes of n=5 -> PASSED`. A request passes if at least 3 vote yes.

## Attack A1: man in the middle on an unsigned handshake

Weak (attack works, Mallory reads the plaintext):

```bash
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza --weak unsigned-handshake
```

Secure (member rejects the handshake): fresh start, then

```bash
python -m treasury.server
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza
```

To show a signed request cannot be altered, add `--tamper-field amount --tamper-value 5000` to the weak Mallory command.

## Attack A5: cheating member

Weak (M3 sends a wrong share, the vault does not open and nobody knows why):

```bash
python -m treasury.server --weak no-proof
python -m treasury.founder --vault --t 3 --n 5
python -m treasury.member --name M1 --register --weak no-proof --open --send-share
python -m treasury.member --name M3 --register --weak no-proof --send-share --cheat M3
python -m treasury.member --name M5 --register --weak no-proof --send-share
```

Secure (M3's proof fails, M4 replaces it): fresh start, then

```bash
python -m treasury.server
python -m treasury.founder --vault --t 3 --n 5
python -m treasury.member --name M1 --register --open --send-share
python -m treasury.member --name M3 --register --send-share --cheat M3
python -m treasury.member --name M5 --register --send-share
python -m treasury.member --name M4 --register --send-share
```

## Bonus attack A6: dishonest founder

The dishonest founder gives M4 a bad share in both runs (`--cheat M4`).

Weak (M4 does not check; an opening that uses M4 fails):

```bash
python -m treasury.server
python -m treasury.founder --vault --t 3 --n 5 --cheat M4
python -m treasury.member --name M4 --register --weak no-share-check --share-check
python -m treasury.member --name M1 --register --weak no-share-check --open --send-share
python -m treasury.member --name M2 --register --weak no-share-check --send-share
python -m treasury.member --name M4 --weak no-share-check --send-share
```

An opening without M4 still works:

```bash
python -m treasury.member --name M2 --weak no-share-check --open --send-share
python -m treasury.member --name M1 --weak no-share-check --send-share
python -m treasury.member --name M3 --register --weak no-share-check --send-share
```

Secure (M4 checks its share and complains): fresh start, then

```bash
python -m treasury.server
python -m treasury.founder --vault --t 3 --n 5 --cheat M4
python -m treasury.member --name M4 --register --share-check
```

## Captures

In Wireshark, capture the loopback interface with filter `tcp.port == 5050 || tcp.port == 6000`. For each capture: fresh start, start capturing, run the commands, save the `.pcapng` into the folder, and copy that run's logs (`runtime/logs/*.log`) next to it.

**`captures/1_plain`**

```bash
python -m treasury.server --weak no-encryption
python -m treasury.member --name M1 --register --login interactive --spend 50 --reason pizza --weak no-encryption
```

**`captures/2_secure`**

```bash
python -m treasury.server
python -m treasury.member --name M1 --register --login interactive --spend 50 --reason pizza
```

**`captures/3_A1_mitm`**: the weak A1 commands above.

Captures 4 and 5 belong to attacks A3 and A4, which we did not choose.

**`captures/6_replayed_frame`** (the repeated frame closes the connection)

```bash
python -m treasury.server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake --replay-nth 1
python -m treasury.member --name M1 --port 6000 --register --login interactive --spend 50 --reason pizza --weak unsigned-handshake
```
