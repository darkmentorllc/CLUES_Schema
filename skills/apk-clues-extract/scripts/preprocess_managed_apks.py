#!/usr/bin/env python3
"""Inventory managed APK containers and optionally stage reusable DLL sidecars.

Uses ZIP directory entries for the inventory. With --stage, calls the existing
non-Java sidecar decoder only for APKs that actually contain managed payloads.
No JADX, ILSpy, network service, or LLM is involved.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import io
import json
import os
from pathlib import Path
import sys
import zipfile

from managed_clues import is_elf_store_member

MAX_EMBEDDED_APK_BYTES = 512 * 1024 * 1024
INVENTORY_VERSION = 2


def apk_paths(inputs: list[str]):
    """Yield input APKs in stable order without holding a corpus list in RAM."""
    seen = set()
    for value in inputs:
        root = Path(value).absolute()
        if root.is_file():
            if root.suffix.lower() in {".apk", ".xapk"} and str(root) not in seen:
                seen.add(str(root))
                yield root
            continue
        if not root.is_dir():
            raise FileNotFoundError(value)
        for parent, directories, names in os.walk(root):
            directories[:] = sorted(d for d in directories if not d.endswith("_jadx"))
            for name in sorted(names):
                if name.lower().endswith((".apk", ".xapk")):
                    path = Path(parent) / name
                    if str(path) not in seen:
                        seen.add(str(path))
                        yield path


def _containers(apk: zipfile.ZipFile, split: str | None = None) -> list[dict]:
    result = []
    for item in apk.infolist():
        name = item.filename
        if name == "assemblies/assemblies.blob":
            kind = "store"
        elif name.startswith("assemblies/") and name.lower().endswith(".dll"):
            kind = "direct"
        elif is_elf_store_member(name):
            kind = "elf_store"
        else:
            continue
        result.append({"kind": kind, "split": split, "member": name,
                       "bytes": item.file_size})
    return result


def _runtime_markers(apk: zipfile.ZipFile, split: str | None = None) -> list[dict]:
    """Flag likely managed runtimes whose DLL payload is not delivered here."""
    markers = []
    for item in apk.infolist():
        name = item.filename.lower()
        if (name == "assemblies/assemblies.manifest" or
                name.endswith(("/libmonodroid.so", "/libxamarin-app.so"))):
            markers.append({"split": split, "member": item.filename})
    return markers


def inventory_one(path: Path, stage: bool = False, base: str | None = None,
                  work_dir: str = "/tmp") -> dict:
    try:
        stat = path.stat()
        record = {"apk": str(path), "size": stat.st_size, "mtime_ns": stat.st_mtime_ns,
                  "inventory_version": INVENTORY_VERSION}
        with zipfile.ZipFile(path) as apk:
            if path.suffix.lower() == ".xapk":
                containers = []
                markers = []
                splits = [item for item in apk.infolist() if item.filename.lower().endswith(".apk")]
                if not splits:
                    raise ValueError("XAPK has no APK splits")
                for item in splits:
                    if item.file_size > MAX_EMBEDDED_APK_BYTES:
                        raise ValueError(f"oversized XAPK split {item.filename}")
                    with zipfile.ZipFile(io.BytesIO(apk.read(item))) as inner:
                        containers.extend(_containers(inner, item.filename))
                        markers.extend(_runtime_markers(inner, item.filename))
            else:
                containers = _containers(apk)
                markers = _runtime_markers(apk)
        record["containers"] = containers
        record["runtime_markers"] = markers
        record["kinds"] = sorted({item["kind"] for item in containers})
        record["status"] = ("managed" if containers else
                            "runtime_without_assemblies" if markers else "absent")
        if stage and containers:
            import predecompiled_nonjava
            staged = predecompiled_nonjava.stage_apk(str(path), base, work_dir)
            record["staging"] = {key: value for key, value in staged.items() if key != "apk"}
            if staged["status"].startswith(("error:", "invalid_apk")):
                record["status"] = "error:staging"
        return record
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        return {"apk": str(path), "status": f"error:{type(exc).__name__}",
                "reason": str(exc)[:200]}


def _previous(path: Path) -> dict[str, dict]:
    previous = {}
    if not path.exists():
        return previous
    with path.open(encoding="utf-8") as source:
        for line in source:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue  # An interrupted final line is retried.
            if isinstance(item, dict) and "apk" in item:
                previous[item["apk"]] = item
    return previous


def _trim_incomplete_line(path: Path) -> None:
    """Drop a torn final JSONL write before appending resumed results."""
    if not path.exists():
        return
    with path.open("rb+") as report:
        end = report.seek(0, os.SEEK_END)
        if not end:
            return
        report.seek(end - 1)
        if report.read(1) == b"\n":
            return
        cursor = end
        while cursor:
            size = min(4096, cursor)
            cursor -= size
            report.seek(cursor)
            block = report.read(size)
            newline = block.rfind(b"\n")
            if newline >= 0:
                report.truncate(cursor + newline + 1)
                return
        report.truncate(0)


def _reusable(path: Path, record: dict | None, stage: bool) -> bool:
    if (not record or record.get("inventory_version") != INVENTORY_VERSION
            or record.get("status", "").startswith("error:")):
        return False
    try:
        stat = path.stat()
    except OSError:
        return False
    if record.get("size") != stat.st_size or record.get("mtime_ns") != stat.st_mtime_ns:
        return False
    if not stage or record.get("status") in {"absent", "runtime_without_assemblies"}:
        return True
    if record.get("staging", {}).get("status") not in {"staged", "cached"}:
        return False
    import predecompiled_nonjava
    sidecar = predecompiled_nonjava.find_sidecar(str(path))
    if sidecar is None:
        return False
    meta = predecompiled_nonjava._first_meta(sidecar)
    return bool(meta and meta.get("assemblies")
                and meta.get("managed_kind") in record.get("kinds", []))


def _bounded_results(paths, jobs: int, stage: bool, base: str | None, work_dir: str):
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        iterator = iter(paths)
        pending = {}
        exhausted = False
        while pending or not exhausted:
            while not exhausted and len(pending) < jobs * 2:
                try:
                    path = next(iterator)
                except StopIteration:
                    exhausted = True
                    break
                future = pool.submit(inventory_one, path, stage, base, work_dir)
                pending[future] = path
            if pending:
                done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
                for future in done:
                    pending.pop(future)
                    yield future.result()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="+", help="APK/XAPK files or corpus directories")
    parser.add_argument("--output", type=Path, required=True, help="Resumable JSONL inventory")
    parser.add_argument("--stage", action="store_true", help="Decode managed DLLs into reusable .nonjava.tar.xz sidecars")
    parser.add_argument("--base", help="APK corpus root; required with --stage; sidecars go in <base>_jadx")
    parser.add_argument("--work-dir", default="/tmp", help="Scratch directory for sidecar creation")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--progress-interval", type=int, default=1000)
    args = parser.parse_args(argv)
    if args.jobs < 1 or args.progress_interval < 1 or (args.stage and not args.base):
        parser.error("use positive --jobs/--progress-interval and provide --base with --stage")
    if args.stage and not Path(args.work_dir).is_dir():
        parser.error("--work-dir must exist")
    base = os.path.abspath(args.base) if args.base else None
    _trim_incomplete_line(args.output)
    prior = _previous(args.output)
    counters = {"checked": 0, "reused": 0, "managed": 0, "suspected": 0,
                "staged": 0, "error": 0}

    def todo():
        for path in apk_paths(args.paths):
            if base and os.path.commonpath((base, str(path.absolute()))) != base:
                raise ValueError(f"APK outside --base: {path}")
            if _reusable(path, prior.get(str(path)), args.stage):
                counters["reused"] += 1
                continue
            yield path

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("a", encoding="utf-8") as report:
        for record in _bounded_results(todo(), args.jobs, args.stage, base, args.work_dir):
            report.write(json.dumps(record, sort_keys=True) + "\n")
            report.flush()
            counters["checked"] += 1
            counters["managed"] += bool(record.get("containers"))
            counters["suspected"] += record["status"] == "runtime_without_assemblies"
            counters["staged"] += record.get("staging", {}).get("status") in {"staged", "cached"}
            counters["error"] += record["status"].startswith("error:")
            if counters["checked"] % args.progress_interval == 0:
                print(json.dumps(counters), flush=True)
    print(json.dumps(counters), flush=True)
    return 2 if counters["error"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
