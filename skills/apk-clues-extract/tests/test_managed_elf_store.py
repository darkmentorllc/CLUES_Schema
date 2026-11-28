import io
import pathlib
import struct
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import managed_clues as managed
import predecompiled_nonjava as sidecar
import preprocess_managed_apks as driver


def make_apk(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def make_elf_store(elf_class=2, layout=3):
    name = b"ClearSkySmartFleet.dll"
    dll = b"MZ" + b"\0" * 32
    index = b"\0" * ((8 if elf_class == 1 else 12) + (layout == 3))
    offset = 20 + len(index) + 28 + 4 + len(name)
    payload = (struct.pack("<5I", 0x41424158, 0x80010000 | layout, 1, 1, len(index))
               + index
               + struct.pack("<7I", 0, offset, len(dll), 0, 0, 0, 0)
               + struct.pack("<I", len(name)) + name + dll)
    return b"\x7fELF" + bytes([elf_class]) + b"\0" * 63 + payload


class ManagedElfStoreTest(unittest.TestCase):
    def test_named_guid_with_no_role_in_field_name_reaches_typed_lookup(self):
        signal = "a2f46591-f12e-412d-a251-7dd31fefb7d8"
        unused = "6d312cd5-f41f-4769-b720-b60828cf1939"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "Device.cs").write_text(f'''
                using Plugin.BLE.Abstractions.Contracts;
                public class Device {{
                    private static readonly Guid IndicatorGuid = new Guid("{signal}");
                    private static readonly Guid OtherGuid = new Guid("{unused}");
                    public async Task<ICharacteristic> ReadAsync(IService service) {{
                        return await service.GetCharacteristicAsync(IndicatorGuid);
                    }}
                }}
            ''')
            metadata = {"package_id": "com.example.app", "version_name": "1.0", "version_code": 1}
            rows = managed._scan_sources(root, "Example.dll", metadata, "/sample.apk", "test", set())
            self.assertEqual([(row["UUID"], row["UUID_usage_array"]) for row in rows],
                             [(signal, ["GATT Characteristic"])])

    def test_v2_elf_stores_are_detected_and_decoded_in_both_abis(self):
        for abi, elf_class in (("armeabi-v7a", 1), ("arm64-v8a", 2)):
            with self.subTest(abi=abi), tempfile.TemporaryDirectory() as tmp:
                member = f"lib/{abi}/libassemblies.{abi}.blob.so"
                apk = pathlib.Path(tmp) / "sample.apk"
                apk.write_bytes(make_apk({member: make_elf_store(elf_class, layout=2)}))
                self.assertEqual(managed.managed_kind(str(apk)), "elf_store")
                with zipfile.ZipFile(apk) as archive:
                    self.assertEqual([item["member"] for item in driver._containers(archive)], [member])
                self.assertEqual(managed._assemblies(str(apk)),
                                 [("ClearSkySmartFleet.dll", b"MZ" + b"\0" * 32)])

    def test_elf32_and_elf64_index_widths(self):
        for elf_class in (1, 2):
            apk = make_apk({"lib/abi/libassembly-store.so": make_elf_store(elf_class)})
            with tempfile.TemporaryDirectory() as tmp:
                path = pathlib.Path(tmp) / "sample.apk"
                path.write_bytes(apk)
                self.assertEqual(managed._assemblies(str(path))[0][0],
                                 "ClearSkySmartFleet.dll")

    def test_xapk_split_store_is_discovered_and_decoded(self):
        base = make_apk({"classes.dex": b"dex"})
        split = make_apk({"lib/arm64-v8a/libassembly-store.so": make_elf_store()})
        with tempfile.TemporaryDirectory() as tmp:
            apk_dir = pathlib.Path(tmp) / "apks"
            apk_dir.mkdir()
            path = apk_dir / "sample.xapk"
            path.write_bytes(make_apk({"base.apk": base, "config.arm64_v8a.apk": split}))
            self.assertEqual(managed.managed_kind(str(path)), "elf_store")
            self.assertEqual(managed._assemblies(str(path)), [("ClearSkySmartFleet.dll", b"MZ" + b"\0" * 32)])
            staged = sidecar.stage_apk(str(path), str(apk_dir), work_dir=tmp)
            self.assertEqual(staged["status"], "staged")
            self.assertEqual(staged["kind"], "elf_store")
            self.assertEqual(sidecar.load_assemblies(str(path)), managed._assemblies(str(path)))

    def test_inline_typed_calls_get_roles_without_field_declarations(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "BleSerial.cs"
            source.write_text('''using Plugin.BLE;
                class BleSerial {
                    void Go() {
                        device.GetServiceAsync(Guid.Parse("0ccd0a00-2d15-4ae0-977d-7f93fe729cf8"));
                        service.GetCharacteristicAsync(Guid.Parse("0ccd0a01-2d15-4ae0-977d-7f93fe729cf8"));
                    }
                }
            ''')
            meta = {"package_id": "com.jlg.clearsky", "version_name": "2.0.2",
                    "version_code": "22", "inferred_company": "JLG Industries"}
            records = managed._scan_sources(pathlib.Path(tmp), "ClearSkySmartFleet.dll",
                                            meta, "sample.xapk", "Codex", set())
            self.assertEqual({r["UUID"]: r["UUID_usage_array"] for r in records}, {
                "0ccd0a00-2d15-4ae0-977d-7f93fe729cf8": ["GATT Service"],
                "0ccd0a01-2d15-4ae0-977d-7f93fe729cf8": ["GATT Characteristic"],
            })

    def test_typed_service_id_comparison_is_a_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "Ble.cs"
            source.write_text('''using Plugin.BLE;
                foreach (IService deviceService in DeviceServices) {
                    if (object.Equals(deviceService.Id,
                        Guid.Parse("000035e0-8eb0-4405-a6aa-800f66d02188"))) {}
                }
            ''')
            meta = {"package_id": "com.ecolab.apps.marketguard365", "version_name": "1",
                    "version_code": "1", "inferred_company": "Unknown"}
            records = managed._scan_sources(pathlib.Path(tmp), "App.dll", meta,
                                            "sample.apk", "Codex", set())
            self.assertEqual([(r["UUID"], r["UUID_usage_array"], r["UUID_name"])
                              for r in records], [
                ("000035e0-8eb0-4405-a6aa-800f66d02188", ["GATT Service"], "Unknown")
            ])

    def test_cccd_field_is_not_a_characteristic(self):
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "Ble.cs").write_text('''using Plugin.BLE;
                class Ble {
                    static Guid NotifyDescriptorUuid = Guid.Parse("00002902-0000-1000-8000-00805f9b34fb");
                    void Go(ICharacteristic characteristic) {
                        characteristic.GetDescriptorAsync(NotifyDescriptorUuid);
                    }
                }
            ''')
            meta = {"package_id": "com.example.ble", "version_name": "1",
                    "version_code": "1", "inferred_company": "Unknown"}
            records = managed._scan_sources(pathlib.Path(tmp), "App.dll", meta,
                                            "sample.apk", "Codex", set())
            self.assertEqual(records, [])

    def test_managed_inventory_can_resume_and_then_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk_dir = pathlib.Path(tmp) / "apks"
            apk_dir.mkdir()
            path = apk_dir / "managed.apk"
            path.write_bytes(make_apk({"lib/arm64-v8a/libassembly-store.so": make_elf_store()}))
            report = pathlib.Path(tmp) / "inventory.jsonl"
            inventory_args = [str(apk_dir), "--output", str(report)]
            self.assertEqual(driver.main(inventory_args), 0)
            self.assertEqual(driver.main(inventory_args), 0)
            self.assertEqual(len(report.read_text().splitlines()), 1)
            stage_args = inventory_args + ["--stage", "--base", str(apk_dir),
                                           "--work-dir", tmp]
            self.assertEqual(driver.main(stage_args), 0)
            self.assertEqual(driver.main(stage_args), 0)
            self.assertEqual(len(report.read_text().splitlines()), 2)
            self.assertIsNotNone(sidecar.find_sidecar(str(path)))

    def test_runtime_without_delivered_dll_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "base.apk"
            path.write_bytes(make_apk({"lib/arm64-v8a/libmonodroid.so": b"\x7fELF"}))
            record = driver.inventory_one(path)
            self.assertEqual(record["status"], "runtime_without_assemblies")
            self.assertEqual(record["containers"], [])
            self.assertEqual(record["runtime_markers"][0]["member"],
                             "lib/arm64-v8a/libmonodroid.so")

    def test_old_bundle_only_sidecar_does_not_mask_new_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk_dir = pathlib.Path(tmp) / "apks"
            apk_dir.mkdir()
            path = apk_dir / "managed.apk"
            path.write_bytes(make_apk({
                "lib/arm64-v8a/libassembly-store.so": make_elf_store(),
                "assets/index.android.bundle": b"bundle",
            }))
            with mock.patch.object(managed, "managed_kind", return_value="absent"):
                old = sidecar.stage_apk(str(path), str(apk_dir), work_dir=tmp)
            self.assertEqual(old["assemblies"], 0)
            refreshed = sidecar.stage_apk(str(path), str(apk_dir), work_dir=tmp)
            self.assertEqual(refreshed["status"], "staged")
            self.assertEqual(refreshed["kind"], "elf_store")
            self.assertEqual(refreshed["assemblies"], 1)


if __name__ == "__main__":
    unittest.main()
