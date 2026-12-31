#!/usr/bin/env python3
"""De-identify a text file with the rules layer (standard library only).

    python3 redact_file.py note.txt                 # blacks out PHI, prints to the screen
    python3 redact_file.py note.txt --style tag     # replaces PHI with [NAME], [DATE], ...
    python3 redact_file.py note.txt -o clean.txt    # writes the result to a file
    python3 redact_file.py note.txt --spans         # lists what was found instead
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from phi_rules import find_phi, redact  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="Redact PHI from a text file with deterministic rules")
    ap.add_argument("path")
    ap.add_argument("--style", choices=["block", "tag"], default="block")
    ap.add_argument("-o", "--out")
    ap.add_argument("--spans", action="store_true", help="print the detected spans as JSON")
    args = ap.parse_args()
    with open(args.path, encoding="utf-8") as fh:
        text = fh.read()
    spans = find_phi(text)
    result = json.dumps(spans, indent=1) if args.spans else redact(text, spans, style=args.style)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(result)
    else:
        sys.stdout.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
