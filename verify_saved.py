"""Verify saved probe evidence using an independently obtained trust root."""
import argparse
from pathlib import Path
from types import SimpleNamespace
from probe import check
from run_client import verify

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("directory", type=Path)
p.add_argument("--root", required=True, type=Path)
p.add_argument("--run", required=True)
p.add_argument("--attempt", default="1")
args = p.parse_args()
for subject in ("ready", "receipt"):
    verify(args.directory, subject, args.root, args.run, args.attempt)
check(SimpleNamespace(ready=args.directory / "ready.json", receipt=args.directory / "receipt.json",
                      expected=args.directory / "expected.json"))
