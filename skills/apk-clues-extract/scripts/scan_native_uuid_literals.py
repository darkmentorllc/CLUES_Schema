#!/usr/bin/env python3
"""Search native libraries in APK splits for specified 128-bit UUID encodings.

Hits are leads, not evidence of Bluetooth use or of a neighboring name's meaning.
Dynamic construction, compression and unexamined splits can defeat this scan.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import uuid
import zipfile


def encodings(value):
    u = uuid.UUID(value)
    return {
        "dashed_ascii": str(u).encode(),
        "undashed_ascii": u.hex.encode(),
        "big_endian_bytes": u.bytes,
        "reversed_bytes": u.bytes[::-1],
        "guid_little_endian_bytes": u.bytes_le,
    }


def inspect_library(stream, targets, chunk_size=1024 * 1024, max_hits=100):
    needles = [(value, form, needle, form.endswith("ascii"))
               for value, forms in targets.items() for form, needle in forms.items()]
    overlap = max(len(n[2]) for n in needles) - 1
    tail = b""
    total = 0
    digest = hashlib.sha256()
    hits = []
    counts = {}
    while block := stream.read(chunk_size):
        digest.update(block)
        data = tail + block
        offset = total - len(tail)
        for value, form, needle, ignore_case in needles:
            flags = re.IGNORECASE if ignore_case else 0
            for match in re.finditer(re.escape(needle), data, flags):
                pos = offset + match.start()
                if pos + len(needle) <= total:
                    continue
                key = (value, form)
                counts[key] = counts.get(key, 0) + 1
                if counts[key] <= max_hits:
                    hits.append({"uuid": value, "encoding": form, "offset": pos})
        total += len(block)
        tail = data[-overlap:] if overlap else b""
    return {"bytes": total, "sha256": digest.hexdigest(), "hits": hits,
            "truncated": any(count > max_hits for count in counts.values())}


def scan(paths, values):
    targets = {str(uuid.UUID(v)): encodings(v) for v in values}
    result = {"scope": "native .so files in supplied APKs only", "targets": list(targets),
              "apks": [], "limitations": ["Hits require source/code and Bluetooth-role review.",
              "A no-hit result does not exclude generated, encrypted, compressed, or omitted code."]}
    for path in paths:
        entry = {"path": str(path), "libraries": []}
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                if not member.is_dir() and member.filename.startswith("lib/") and member.filename.endswith(".so"):
                    with archive.open(member) as stream:
                        data = inspect_library(stream, targets)
                    data["path"] = member.filename
                    entry["libraries"].append(data)
        result["apks"].append(entry)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", nargs="+", type=Path, help="Every relevant delivered APK split")
    parser.add_argument("--uuid", action="append", required=True, help="128-bit UUID; repeat for each target")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = scan(args.apk, args.uuid)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"native UUID scan failed: {exc}", file=sys.stderr)
        return 1
    print(f"Scanned {sum(len(a['libraries']) for a in result['apks'])} native libraries; "
          f"saved results to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
