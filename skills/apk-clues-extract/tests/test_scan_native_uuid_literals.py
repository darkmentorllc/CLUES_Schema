import importlib.util
import io
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scan_native_uuid_literals.py"
spec = importlib.util.spec_from_file_location("native_uuid_scan", SCRIPT)
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


class NativeUuidScanTests(unittest.TestCase):
    def test_finds_text_and_binary_crossing_chunk_boundaries_once(self):
        value = "c74e0001-763c-4e54-85a8-43bb75035d75"
        u = uuid.UUID(value)
        data = b"aaaaa" + str(u).upper().encode() + b"bbbb" + u.bytes[::-1]
        result = scanner.inspect_library(io.BytesIO(data), {value: scanner.encodings(value)}, chunk_size=13)
        self.assertEqual({(h["encoding"], h["offset"]) for h in result["hits"]},
                         {("dashed_ascii", 5), ("reversed_bytes", 45)})

    def test_scans_all_split_libraries_not_dex(self):
        value = "c74e0001-763c-4e54-85a8-43bb75035d75"
        with tempfile.TemporaryDirectory() as temp:
            base, split = Path(temp) / "base.apk", Path(temp) / "arm.apk"
            with zipfile.ZipFile(base, "w") as archive:
                archive.writestr("classes.dex", value)
            with zipfile.ZipFile(split, "w") as archive:
                archive.writestr("lib/arm64-v8a/libcore.so", b"x" + uuid.UUID(value).bytes_le)
            result = scanner.scan([base, split], [value])
            self.assertEqual(result["apks"][0]["libraries"], [])
            lib = result["apks"][1]["libraries"][0]
            self.assertEqual(lib["path"], "lib/arm64-v8a/libcore.so")
            self.assertEqual([(h["encoding"], h["offset"]) for h in lib["hits"]],
                             [("guid_little_endian_bytes", 1)])


if __name__ == "__main__":
    unittest.main()
