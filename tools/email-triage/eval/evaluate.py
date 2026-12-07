"""Run the triage on pinned Phishing Pot samples and report verdicts per split.

Samples are downloaded from the pinned commit, checked against their
SHA-256 and kept outside the repository (CC BY-NC 4.0). With --check, the
counts must equal expected.json, so a change to the heuristics that moves
the numbers has to update the recorded results on purpose.

Usage:
    python evaluate.py [DATA_DIR] [--check]
"""
from __future__ import annotations

import collections
import hashlib
import json
import pathlib
import sys
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from triage_eml import triage  # noqa: E402

RAW = "https://raw.githubusercontent.com/rf-peixoto/phishing_pot/{commit}/{path}"


def main(argv: list[str]) -> int:
    check = "--check" in argv
    args = [a for a in argv if a != "--check"]
    data_dir = pathlib.Path(args[0]) if args else HERE / "data"
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    results: dict[str, dict] = {}
    for sample in manifest["samples"]:
        target = data_dir / sample["path"]
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            url = RAW.format(commit=manifest["commit"], path=sample["path"])
            with urllib.request.urlopen(url, timeout=60) as response:
                target.write_bytes(response.read())
        raw = target.read_bytes()
        if hashlib.sha256(raw).hexdigest() != sample["sha256"]:
            print(f"{sample['path']}: SHA-256 mismatch", file=sys.stderr)
            return 1
        report = triage(raw)
        split = results.setdefault(sample["split"], {"verdicts": collections.Counter(), "findings": collections.Counter()})
        split["verdicts"][report.verdict] += 1
        for code, _, _ in report.findings:
            split["findings"][code] += 1
    summary = {
        name: {"verdicts": dict(sorted(v["verdicts"].items())), "findings": dict(v["findings"].most_common())}
        for name, v in results.items()
    }
    print(json.dumps(summary, indent=2))
    if check:
        expected = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))
        got = {name: v["verdicts"] for name, v in summary.items()}
        if got != expected:
            print(f"verdict counts changed: expected {expected}, got {got}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
