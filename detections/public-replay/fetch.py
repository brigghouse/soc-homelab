"""Download the recordings named in manifest.json and check them before use.

Each archive is fetched from the OTRF Security-Datasets repository at the
commit pinned in the manifest, its SHA-256 is compared with the manifest, and
only then is it extracted. A changed or truncated archive stops the run.
The recordings are not stored in this repository.

Usage:
    python fetch.py [DATA_DIR]      (default: ./data)
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import urllib.request
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
RAW = "https://raw.githubusercontent.com/OTRF/Security-Datasets/{commit}/{path}"


def main() -> int:
    data_dir = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "data"
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    archives = data_dir / "archives"
    archives.mkdir(parents=True, exist_ok=True)
    for rec in manifest["recordings"]:
        target = archives / pathlib.Path(rec["archive"]).name
        if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != rec["sha256"]:
            url = RAW.format(commit=manifest["commit"], path=rec["archive"])
            with urllib.request.urlopen(url, timeout=120) as response:
                target.write_bytes(response.read())
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if digest != rec["sha256"]:
            print(f"{rec['id']}: SHA-256 {digest} does not match the manifest", file=sys.stderr)
            return 1
        out = data_dir / rec["id"]
        with zipfile.ZipFile(target) as archive:
            for member in archive.namelist():
                # Extract by base name only, so a crafted path cannot leave the data folder.
                name = pathlib.PurePosixPath(member).name
                if not name:
                    continue
                out.mkdir(parents=True, exist_ok=True)
                (out / name).write_bytes(archive.read(member))
        if not (data_dir / rec["file"]).exists():
            print(f"{rec['id']}: expected {rec['file']} after extraction", file=sys.stderr)
            return 1
        print(f"ok {rec['id']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
