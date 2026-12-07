"""Copy every *.log of the current run into evidence/<name>/ so a PR can show the facts.
Run from the repo root AFTER the run, before restarting anything:
    python scripts/collect_logs.py A5_weak
    python scripts/collect_logs.py A5_secure
"""
import pathlib
import shutil
import sys

if len(sys.argv) != 2:
    sys.exit("usage: python scripts/collect_logs.py <name>   e.g. A5_weak")
dest = pathlib.Path("evidence") / sys.argv[1]
dest.mkdir(parents=True, exist_ok=True)
found = [p for p in pathlib.Path(".").rglob("*.log")
         if not any(part in {"venv", ".venv", ".git", "evidence"} for part in p.parts)]
for p in found:
    target = dest / (p.parent.name + "_" + p.name if p.parent != pathlib.Path(".") else p.name)
    shutil.copy2(p, target)
    print("copied", p, "->", target)
if not found:
    print("no .log files found; check where your programs write <program>.log")
