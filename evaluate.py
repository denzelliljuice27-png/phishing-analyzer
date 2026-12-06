"""Measure the analyzer on your own labelled emails.

Usage:
    python evaluate.py [phishing_dir] [legit_dir]      (defaults: eval/phishing  eval/legit)

Put .eml files of known phishing in one folder and known-legitimate mail in the other.
A phishing email counts as "caught" at Medium or above; a legitimate one is a
"false positive" at Medium or above. Nothing is sent anywhere and no links are visited.
"""
import sys
from pathlib import Path

from analyzer import analyze
from eml_parser import EmlError, parse_eml

FLAGGED = ("Medium", "High", "Critical")


def run(folder: Path):
    rows = []
    for f in sorted(folder.glob("*.eml")):
        try:
            res = analyze(parse_eml(f.read_bytes()))
            rows.append((f.name, res["level"], res["score"]))
        except EmlError as e:
            print(f"  skipped {f.name}: {e}")
    return rows


def main():
    phish_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "eval/phishing")
    legit_dir = Path(sys.argv[2] if len(sys.argv) > 2 else "eval/legit")
    for d in (phish_dir, legit_dir):
        if not d.is_dir():
            sys.exit(f"Folder not found: {d}")

    phish, legit = run(phish_dir), run(legit_dir)
    caught = sum(1 for _, lvl, _ in phish if lvl in FLAGGED)
    fps = [(n, lvl, s) for n, lvl, s in legit if lvl in FLAGGED]

    print(f"\nPhishing caught (Medium or above): {caught}/{len(phish)}")
    for n, lvl, s in phish:
        if lvl not in FLAGGED:
            print(f"  MISSED   {n}: {lvl} ({s})")
    print(f"False positives on legitimate mail: {len(fps)}/{len(legit)}")
    for n, lvl, s in fps:
        print(f"  FALSE+   {n}: {lvl} ({s})")


if __name__ == "__main__":
    main()
