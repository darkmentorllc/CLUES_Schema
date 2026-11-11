"""Sonos protocol constructor roles must follow typed UUID argument slots."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import extract_clues as extractor  # noqa: E402


BASE = "c44f42b1-f5cf-479b-b515-9f1bb0099c"
SERVICE = "0000fe07-0000-1000-8000-00805f9b34fb"
BATTERY_SERVICE = "0000180f-0000-1000-8000-00805f9b34fb"
BATTERY_LEVEL = "00002a19-0000-1000-8000-00805f9b34fb"
DESCRIPTOR = "00002902-0000-1000-8000-00805f9b34fb"


class SonosProtocolConstructorRoleTests(unittest.TestCase):
    @staticmethod
    def write(root, rel, text):
        path = root / "sources" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def scan(self, *, channel=True, mask=40, extra="", skip_gatt=False, descriptor_reused=False):
        with tempfile.TemporaryDirectory(prefix="sonos-constructor-") as tmp:
            root = Path(tmp)
            self.write(root, "com/sonos/sdk/bluetooth/protocol/GattSpec.java", f'''package com.sonos.sdk.bluetooth.protocol;
import java.util.UUID;
interface GattSpec {{
    class Companion {{
        static UUID sonosGattServiceUuid;
        static UUID sonosGattDescriptorUuid;
        static {{
            UUID service = UUID.fromString("{SERVICE}");
            sonosGattServiceUuid = service;
            UUID descriptor = UUID.fromString("{DESCRIPTOR}");
            sonosGattDescriptorUuid = descriptor;
        }}
    }}
}}
''')
            self.write(root, "com/sonos/sdk/bluetooth/protocol/ProtocolSpec.java", '''package com.sonos.sdk.bluetooth.protocol;
import java.util.UUID;
class ProtocolSpec {
    public ProtocolSpec(String id, Policy policy, UUID service, UUID input, UUID output, UUID descriptor) {
        this.service = service;
        this.inChar = input;
        this.outChar = output;
        this.descriptor = descriptor;
    }
    public ProtocolSpec(String id, Policy policy, UUID service, UUID input, UUID output, int mask) {
        this(id, policy, service, (mask & 8) != 0 ? null : input, output, (UUID) null);
    }
}
''')
            if channel:
                self.write(root, "com/sonos/sdk/bluetooth/protocol/BleDataChannel.java", '''package com.sonos.sdk.bluetooth.protocol;
class BleDataChannel {
    BleDataChannel(ProtocolSpec spec) {
        this.serviceUuid = spec.service;
        this.writeCharacteristicUuid = spec.inChar;
        this.readCharacteristicUuid = spec.outChar;
        this.descriptorUuid = spec.descriptor;
    }
}
''')
            self.write(root, "com/sonos/sdk/bluetooth/connection/BleConnection.java", '''package com.sonos.sdk.bluetooth.connection;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothGattCharacteristic;
class BleConnection {
    void check(BluetoothGattService service, BluetoothGattCharacteristic characteristic, BleDataChannel channel) {
        if (service.getUuid().equals(channel.serviceUuid)) { }
        if (characteristic.getUuid().equals(channel.readCharacteristicUuid)) { }
        if (characteristic.getUuid().equals(channel.writeCharacteristicUuid)) { }
    }
}
''')
            if descriptor_reused:
                self.write(root, "other/Ble.java", f'''package other;
import java.util.UUID;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothGattCharacteristic;
class Ble {{
    UUID reused = UUID.fromString("{DESCRIPTOR}");
    BluetoothGattCharacteristic get(BluetoothGattService service) {{
        return service.getCharacteristic(reused);
    }}
}}
''')
            decls = "\n".join(
                f'UUID u{s} = UUID.fromString("{BASE}{s}");'
                for s in ("98", "99", "9a", "9b", "9c", "9d", "9e", "9f", "a5", "a6", "a7", "a8")
            )
            calls = "\n".join(
                f'new ProtocolSpec("p{i}", policy, svc, u{a}, u{b}, desc);'
                for i, (a, b) in enumerate((("98", "99"), ("9a", "9b"), ("9c", "9d"), ("9e", "9f"), ("a5", "a6"), ("a7", "a8")))
            )
            self.write(root, "com/sonos/sdk/bluetooth/protocol/PlayerGattSpec.java", f'''package com.sonos.sdk.bluetooth.protocol;
import java.util.UUID;
class PlayerGattSpec {{
    void profile() {{
        {decls}
        UUID svc = GattSpec.Companion.sonosGattServiceUuid;
        UUID desc = GattSpec.Companion.sonosGattDescriptorUuid;
        UUID batteryService = UUID.fromString("{BATTERY_SERVICE}");
        UUID batteryLevel = UUID.fromString("{BATTERY_LEVEL}");
        {calls}
        new ProtocolSpec("battery_service", policy, batteryService, (UUID) null, batteryLevel, {mask});
        {extra}
    }}
}}
''')
            if not skip_gatt:
                return extractor.scan_jadx_output(str(root))
            original = extractor.scan_one_file

            def skip_constants_file(path, *args, **kwargs):
                if str(path).endswith("/protocol/GattSpec.java"):
                    return {}
                return original(path, *args, **kwargs)

            with patch.object(extractor, "scan_one_file", side_effect=skip_constants_file):
                return extractor.scan_jadx_output(str(root))

    def test_two_characteristic_slots_and_kotlin_overload(self):
        found = self.scan()
        for suffix in ("98", "99", "9a", "9b", "9c", "9d", "9e", "9f", "a5", "a6", "a7", "a8"):
            with self.subTest(suffix=suffix):
                row = found[BASE + suffix]
                self.assertEqual(row["classification"], "GATT Characteristic")
                self.assertIn(SERVICE, row["parent_candidates"])
        self.assertEqual(found[BATTERY_LEVEL]["classification"], "GATT Characteristic")
        self.assertNotIn(DESCRIPTOR, {u for u, row in found.items() if row["classification"] == "GATT Characteristic"})
        filtered, _ = extractor.filter_vendor_specific(found, {}, set())
        self.assertNotIn("2a19", filtered)

    def test_missing_channel_binding_does_not_infer_roles(self):
        found = self.scan(channel=False)
        self.assertNotEqual(found[BASE + "98"]["classification_source"], "cross-file usage:sonos-protocol")

    def test_kotlin_mask_can_disable_input_slot(self):
        found = self.scan(extra=f'''UUID ignored = UUID.fromString("{BASE}a9");
        new ProtocolSpec("masked", policy, svc, ignored, u99, 8);''')
        self.assertNotEqual(found[BASE + "a9"]["classification_source"], "cross-file usage:sonos-protocol")

    def test_parent_survives_when_initial_scan_skips_constants_file(self):
        found = self.scan(skip_gatt=True)
        self.assertEqual(found[SERVICE]["classification"], "GATT Service")
        self.assertIn(SERVICE, found[BASE + "98"]["parent_candidates"])
        roles = extractor._resolved_uuid_roles(found)
        kept, _ = extractor.filter_vendor_specific(found, {"fe07": "Sonos"}, set())
        entry = kept[BASE + "98"]
        record = extractor.build_record(
            BASE + "98", entry,
            {"package_id": "com.sonos.acr2", "version_name": "1", "version_code": 1},
            "app.apk", "test", "Sonos", resolved_roles=roles,
        )
        self.assertEqual(record.get("parent_UUID"), "fe07")

    def test_descriptor_uuid_with_independent_gatt_use_is_preserved(self):
        found = self.scan(descriptor_reused=True)
        self.assertIn(DESCRIPTOR, found)
        self.assertEqual(found[DESCRIPTOR]["classification"], "GATT Characteristic")

    def test_conflicting_direct_service_use_is_not_overwritten(self):
        found = self.scan(extra="android.bluetooth.BluetoothGatt gatt = null; gatt.getService(u98);")
        self.assertTrue(found[BASE + "98"]["classification_source"].startswith("ambiguous-"))
        self.assertNotIn(SERVICE, found[BASE + "98"]["parent_candidates"])


if __name__ == "__main__":
    unittest.main()
