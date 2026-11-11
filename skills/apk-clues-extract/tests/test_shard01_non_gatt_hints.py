import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import extract_clues as extractor  # noqa: E402


class Shard01NonGattHintTests(unittest.TestCase):
    def scan(self, source: str) -> dict[str, dict]:
        with tempfile.TemporaryDirectory(prefix="clues-shard01-fp-") as tmp:
            path = Path(tmp) / "Synthetic.java"
            path.write_text(source, encoding="utf-8")
            return extractor.scan_one_file(str(path))

    def test_onesignal_app_and_misspelled_channel_ids_are_filtered(self):
        app_id = "89785e84-3330-4e07-b216-be05b666c212"
        channel_id = "7641ca74-3235-40d5-9394-bee29349b247"
        source = f'''package com.apporioinfolabs.multiserviceoperator.developer;
final class NotificationPoster {{
    private String ONE_SIGNAL_CHNNEL_ID = "{channel_id}";
    private String ONE_SIGNAL_APP_ID = "{app_id}";
}}
'''
        found = self.scan(source)
        self.assertNotIn(app_id, found)
        self.assertNotIn(channel_id, found)
        self.assertNotIn(app_id, extractor.KNOWN_NON_BLE_UUIDS)
        self.assertNotIn(channel_id, extractor.KNOWN_NON_BLE_UUIDS)

    def test_onesignal_compact_spelling_remains_filtered(self):
        app_id = "ae30e7f9-04dc-40bb-8e43-a06d05f75b45"
        source = f'''package com.example.settings;
final class PushSettings {{
    private static final String KLIPSCH_ONESIGNAL_APP_ID = "{app_id}";
}}
'''
        self.assertNotIn(app_id, self.scan(source))

    def test_scoped_shard01_client_ids_are_filtered(self):
        cases = [
            (
                "com.microsoft.identity.common.adal.internal",
                "Broker",
                "WEBCP_CLIENT_ID",
                "74bcdadc-2fdc-4bb3-8459-76d06952a0e9",
            ),
            (
                "com.ce.android.brand.havajava",
                "HavaJavaProperties",
                "CLIENT_ID",
                "8364a024-4051-46e3-8428-86d6d28bcec6",
            ),
            (
                "zendesk.android.internal.frontendevents",
                "FrontendEventsRepository",
                "CLIENT_ID",
                "383f2407-53f9-475b-87bd-6d2f1ce12105",
            ),
            (
                "zendesk.analyticskit.android.model",
                "AnalyticsSettings",
                "CLIENT_ID",
                "383f2407-53f9-475b-87bd-6d2f1ce12105",
            ),
            (
                "com.zebra.sdk.comm.internal",
                "BluetoothUuids",
                "STATUS_CHANNEL_ID",
                "aeb33570-0b7b-11e3-8ffd-0800200c9a66",
            ),
        ]
        for package, class_name, field, value in cases:
            with self.subTest(package=package, field=field):
                source = f'''package {package};
final class {class_name} {{
    private static final String {field} = "{value}";
}}
'''
                self.assertNotIn(value, self.scan(source))
                self.assertNotIn(value, extractor.KNOWN_NON_BLE_UUIDS)

    def test_cielo_configuration_ids_are_scoped_not_globally_filtered(self):
        fields = ["CLIENT_ID_MULESOFT", "MOBILE_PUSH_APP_ID",
                  "TAP_ON_PHONE_CLIENT_ID", "TAP_ON_PHONE_CLIENT_ID_DEFAULT"]
        for i, field in enumerate(fields):
            value = f"11550000-0000-4000-8000-{i:012x}"
            with self.subTest(field=field):
                source = f"""package p072o;
final class BackHandlerKtBackHandler21invokeinlinedonDispose1 {{
    BluetoothGatt gatt;
    static final String {field} = \"{value}\";
}}
"""
                self.assertNotIn(value, self.scan(source))
                self.assertNotIn(value, extractor.KNOWN_NON_BLE_UUIDS)
                other = f"""package example.ble;
final class Other {{
    static final java.util.UUID SERVICE = java.util.UUID.fromString(\"{value}\");
    void use(BluetoothGatt gatt) {{ gatt.getService(SERVICE); }}
}}
"""
                self.assertIn(value, self.scan(other))

    def test_square_analytics_feature_ids_are_scoped_to_exact_classes(self):
        cases = [("CartConstants", "FEATURE_ID"),
                 ("PosGridConstants", "FEATURE_ID"),
                 ("ScanToPayConstants", "FEATURE_ID"),
                 ("PricingAndPackagingEventsKt", "PRICING_AND_PACKAGING_FEATURE_ID"),
                 ("RemoveGuestEventKt", "REMOVE_GUEST_FEATURE_ID")]
        for i, (class_name, field) in enumerate(cases):
            value = f"11660000-0000-4000-8000-{i:012x}"
            with self.subTest(field=field, class_name=class_name):
                source = f"""package com.squareup.metron.events.rst.metron;
final class {class_name} {{
    BluetoothGatt gatt;
    static final String {field} = \"{value}\";
}}
"""
                self.assertNotIn(value, self.scan(source))
                self.assertNotIn(value, extractor.KNOWN_NON_BLE_UUIDS)
                other = f"""package example.ble;
final class Other {{
    static final java.util.UUID SERVICE = java.util.UUID.fromString(\"{value}\");
    void use(BluetoothGatt gatt) {{ gatt.getService(SERVICE); }}
}}
"""
                self.assertIn(value, self.scan(other))

    def test_garmin_oauth_id_does_not_suppress_other_bluetooth_uses(self):
        value = "11770000-0000-4000-8000-000000000001"
        source = f"""package be.energylab.start2run;
final class BuildConfig {{
    BluetoothGatt gatt;
    static final String GARMIN_CLIENT_ID = \"{value}\";
}}
"""
        self.assertNotIn(value, self.scan(source))
        self.assertNotIn(value, extractor.KNOWN_NON_BLE_UUIDS)
        other = f"""package example.ble;
final class Other {{
    static final java.util.UUID SERVICE = java.util.UUID.fromString(\"{value}\");
    void use(BluetoothGatt gatt) {{ gatt.getService(SERVICE); }}
}}
"""
        self.assertIn(value, self.scan(other))

    def test_appzone_flow_ids_are_scoped_to_banking_constants(self):
        fields = extractor.NON_GATT_CLASS_FIELD_HINTS[(
            "com.appzonegroup.branchlessbanking.utility", "AppConstants")]
        self.assertEqual(len(fields), 6)
        for i, field in enumerate(sorted(fields)):
            value = f"11880000-0000-4000-8000-{i:012x}"
            with self.subTest(field=field):
                source = f"""package com.appzonegroup.branchlessbanking.utility;
final class AppConstants {{
    BluetoothGatt gatt;
    private static final String {field} = \"{value}\";
}}
"""
                self.assertNotIn(value, self.scan(source))
                self.assertNotIn(value, extractor.KNOWN_NON_BLE_UUIDS)
                other = f"""package example.ble;
final class Other {{
    static final java.util.UUID SERVICE = java.util.UUID.fromString(\"{value}\");
    void use(BluetoothGatt gatt) {{ gatt.getService(SERVICE); }}
}}
"""
                self.assertIn(value, self.scan(other))

    def test_sodimac_backend_tenant_ids_are_narrowly_scoped(self):
        fields = ["ARGENTINA_TENANT_ID", "BRAZIL_TENANT_ID", "CHILE_TENANT_ID", "MEXICO_TENANT_ID"]
        for i, field in enumerate(fields):
            value = f"11990000-0000-4000-8000-{i:012x}"
            with self.subTest(field=field):
                source = f"""package cl.sodimac;
final class BuildConfig {{
    BluetoothGatt gatt;
    static final String {field} = \"{value}\";
}}
"""
                self.assertNotIn(value, self.scan(source))
                self.assertNotIn(value, extractor.KNOWN_NON_BLE_UUIDS)
                other = f"""package example.ble;
final class Other {{
    static final java.util.UUID SERVICE = java.util.UUID.fromString(\"{value}\");
    void use(BluetoothGatt gatt) {{ gatt.getService(SERVICE); }}
}}
"""
                self.assertIn(value, self.scan(other))

    def test_zendesk_repeated_analytics_client_id_literal_is_scoped_to_declaring_class(self):
        client_id = "383f2407-53f9-475b-87bd-6d2f1ce12105"
        source = f'''package zendesk.android.internal.frontendevents;
final class FrontendEventsRepository {{
    private static final String CLIENT_ID = "{client_id}";
    void sendEvent() {{ api.sendPageViewEvent("{client_id}"); }}
}}
'''
        self.assertNotIn(client_id, self.scan(source))
        self.assertNotIn(client_id, extractor.KNOWN_NON_BLE_UUIDS)

    def test_same_client_id_value_is_not_globally_dropped(self):
        client_id = "383f2407-53f9-475b-87bd-6d2f1ce12105"
        source = f'''package com.example.other;
final class OtherConfig {{
    private static final String CLIENT_ID = "{client_id}";
}}
'''
        self.assertIn(client_id, self.scan(source))
        self.assertNotIn(client_id, extractor.KNOWN_NON_BLE_UUIDS)

    def test_antlr_atn_serialization_constants_filtered_via_semantic_aliases(self):
        values = {
            "33761b2d-78bb-4a43-8b0b-4f5bee8aacf3": "BASE_SERIALIZED_UUID",
            "1da0c57d-6c06-438a-9b27-10bcb3ce0f61": "ADDED_PRECEDENCE_TRANSITIONS",
            "aadb8d7e-aeef-4415-ad2b-8204d6cf042e": "ADDED_LEXER_ACTIONS",
        }
        source = '''package org.antlr.v4.runtime.atn;
import java.util.UUID;
final class ATNDeserializer {
    private static final UUID BASE_SERIALIZED_UUID;
    private static final UUID ADDED_PRECEDENCE_TRANSITIONS;
    private static final UUID ADDED_LEXER_ACTIONS;
    private static final UUID SERIALIZED_UUID;
    static {
        UUID uuidFromString = UUID.fromString("33761B2D-78BB-4A43-8B0B-4F5BEE8AACF3");
        BASE_SERIALIZED_UUID = uuidFromString;
        UUID uuidFromString2 = UUID.fromString("1DA0C57D-6C06-438A-9B27-10BCB3CE0F61");
        ADDED_PRECEDENCE_TRANSITIONS = uuidFromString2;
        UUID uuidFromString3 = UUID.fromString("AADB8D7E-AEEF-4415-AD2B-8204D6CF042E");
        ADDED_LEXER_ACTIONS = uuidFromString3;
        SERIALIZED_UUID = uuidFromString3;
    }
}
'''
        found = self.scan(source)
        for value in values:
            with self.subTest(uuid=value):
                self.assertNotIn(value, found)
                self.assertNotIn(value, extractor.KNOWN_NON_BLE_UUIDS)

    def test_obfuscated_antlr_atn_format_uuids_are_filtered(self):
        values = (
            "33761b2d-78bb-4a43-8b0b-4f5bee8aacf3",
            "1da0c57d-6c06-438a-9b27-10bcb3ce0f61",
            "aadb8d7e-aeef-4415-ad2b-8204d6cf042e",
            "59627784-3be5-417a-b9eb-8131a7286089",
        )
        source = """package um;
import java.io.InvalidClassException;
import java.util.UUID;
class h {
 static {
""" + "\n".join(f' UUID x{i} = UUID.fromString("{v}");' for i, v in enumerate(values)) + """
 }
 void fail() { throw new InvalidClassException("Could not deserialize ATN with UUID"); }
}
"""
        found = self.scan(source)
        for value in values:
            self.assertNotIn(value, found)
            self.assertNotIn(value, extractor.KNOWN_NON_BLE_UUIDS)

    def test_obfuscated_antlr_signature_with_gatt_code_is_not_suppressed(self):
        values = (
            "33761b2d-78bb-4a43-8b0b-4f5bee8aacf3",
            "1da0c57d-6c06-438a-9b27-10bcb3ce0f61",
            "aadb8d7e-aeef-4415-ad2b-8204d6cf042e",
            "59627784-3be5-417a-b9eb-8131a7286089",
        )
        source = """package example;
import android.bluetooth.BluetoothGatt;
import java.io.InvalidClassException;
import java.util.UUID;
class Mixed {
""" + "\n".join(f' static UUID x{i} = UUID.fromString("{v}");' for i, v in enumerate(values)) + """
 void fail() { throw new InvalidClassException("Could not deserialize ATN with UUID"); }
 void find(BluetoothGatt gatt) { gatt.getService(x0); }
}
"""
        found = self.scan(source)
        self.assertIn(values[0], found)
        self.assertEqual(found[values[0]]["classification"], "GATT Service")

    def test_antlr_format_value_in_gatt_context_is_not_globally_filtered(self):
        value = "33761b2d-78bb-4a43-8b0b-4f5bee8aacf3"
        source = f"""package example;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattService;
import java.util.UUID;
class BleProfile {{
 static final UUID SERVICE = UUID.fromString("{value}");
 BluetoothGattService find(BluetoothGatt gatt) {{ return gatt.getService(SERVICE); }}
}}
"""
        found = self.scan(source)
        self.assertIn(value, found)
        self.assertEqual(found[value]["classification"], "GATT Service")

    def test_onesignal_uuid_survives_explicit_gatt_service_use(self):
        app_id = "89785e84-3330-4e07-b216-be05b666c212"
        source = f'''package com.example.ble;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattService;
import java.util.UUID;
final class BleConfig {{
    private static final String ONE_SIGNAL_APP_ID = "{app_id}";
    BluetoothGattService find(BluetoothGatt gatt) {{
        return gatt.getService(UUID.fromString(ONE_SIGNAL_APP_ID));
    }}
}}
'''
        found = self.scan(source)
        self.assertIn(app_id, found)
        self.assertEqual(found[app_id]["classification"], "GATT Service")

    def test_havajava_client_id_survives_explicit_gatt_service_use(self):
        client_id = "8364a024-4051-46e3-8428-86d6d28bcec6"
        source = f'''package com.ce.android.brand.havajava;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattService;
import java.util.UUID;
final class HavaJavaProperties {{
    private static final String CLIENT_ID = "{client_id}";
    BluetoothGattService find(BluetoothGatt gatt) {{
        return gatt.getService(UUID.fromString(CLIENT_ID));
    }}
}}
'''
        found = self.scan(source)
        self.assertIn(client_id, found)
        self.assertEqual(found[client_id]["classification"], "GATT Service")

    def test_antlr_uuid_alias_survives_explicit_gatt_service_use(self):
        service_uuid = "1da0c57d-6c06-438a-9b27-10bcb3ce0f61"
        source = f'''package org.antlr.v4.runtime.atn;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattService;
import java.util.UUID;
final class ATNDeserializer {{
    private static final UUID ADDED_PRECEDENCE_TRANSITIONS;
    static {{
        UUID uuidFromString = UUID.fromString("33761B2D-78BB-4A43-8B0B-4F5BEE8AACF3");
        BASE_SERIALIZED_UUID = uuidFromString;
        UUID uuidFromString2 = UUID.fromString("{service_uuid}");
        ADDED_PRECEDENCE_TRANSITIONS = uuidFromString2;
        UUID uuidFromString3 = UUID.fromString("AADB8D7E-AEEF-4415-AD2B-8204D6CF042E");
        ADDED_LEXER_ACTIONS = uuidFromString3;
    }}
    BluetoothGattService find(BluetoothGatt gatt) {{
        return gatt.getService(ADDED_PRECEDENCE_TRANSITIONS);
    }}
}}
'''
        found = self.scan(source)
        self.assertIn(service_uuid, found)
        self.assertEqual(found[service_uuid]["classification"], "GATT Service")


if __name__ == "__main__":
    unittest.main()

class StormCharacteristicBindingTests(unittest.TestCase):
    def test_constructor_uuid_is_not_classified_from_nearby_service_name(self):
        value = '8a220001-c95f-44d9-9df3-04fdedadde47'
        source = f'''package com.ecsproject.remotestormmonitor.ble.characteristics;
public final class BleParameterCharacteristic extends AbstractBleCharacteristic<ParameterBundle> {{
    public BleParameterCharacteristic() {{
        UUID service = UUID.fromString(Constants.Bluetooth.ECS_PARAMETER_SERVICE_UUID);
        this.serviceUuid = service;
        UUID value = UUID.fromString("{value}");
        this.uuid = value;
    }}
    public UUID getServiceUuid() {{ return this.serviceUuid; }}
    public UUID getUuid() {{ return this.uuid; }}
}}
'''
        with tempfile.TemporaryDirectory(prefix='clues-storm-role-') as tmp:
            f = Path(tmp) / 'BleParameterCharacteristic.java'
            f.write_text(source, encoding='utf-8')
            result = extractor.scan_one_file(str(f))[value]
            self.assertEqual(result['classification'], 'GATT Characteristic')
            self.assertEqual(result['classification_source'], 'constructor-param:storm-characteristic-binding')
            f.write_text(source.replace('com.ecsproject.remotestormmonitor.ble.characteristics', 'com.example.unrelated'), encoding='utf-8')
            other = extractor.scan_one_file(str(f))[value]
            self.assertNotEqual(other['classification_source'], 'constructor-param:storm-characteristic-binding')
            f.write_text(source.replace('this.uuid = value;', 'this.other = value;'), encoding='utf-8')
            unbound = extractor.scan_one_file(str(f))[value]
            self.assertNotEqual(unbound['classification_source'], 'constructor-param:storm-characteristic-binding')

class BedJetEnumeratedBindingTests(unittest.TestCase):
    def test_switch_case_binds_typed_characteristic_not_service(self):
        value = '00002004-bed0-0080-aa55-4265644a6574'
        source = f'''package com.bedjet.bedjet.ui.main;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothGattCharacteristic;
class MainActivity {{
  private static final String BEDJET_COMMAND_UUID = "{value}";
  void check(BluetoothGattService service) {{
    Iterator<BluetoothGattCharacteristic> it = service.getCharacteristics().iterator();
    BluetoothGattCharacteristic next = it.next();
    switch (uuid) {{
      case "{value}": this.mBedJetCommandCharacteristic = next; break;
    }}
  }}
}}
'''
        with tempfile.TemporaryDirectory(prefix='clues-bedjet-role-') as tmp:
            f = Path(tmp) / 'MainActivity.java'
            f.write_text(source, encoding='utf-8')
            result = extractor.scan_one_file(str(f))[value]
            self.assertEqual(result['classification'], 'GATT Characteristic')
            self.assertEqual(result['classification_source'], 'usage:bedjet-enumerated-characteristic')
            f.write_text(source.replace('this.mBedJetCommandCharacteristic = next;', 'this.other = next;'), encoding='utf-8')
            other = extractor.scan_one_file(str(f))[value]
            self.assertNotEqual(other['classification_source'], 'usage:bedjet-enumerated-characteristic')

class KBeaconConfigurationBindingTests(unittest.TestCase):
    def test_chr_config_constant_wins_over_nearby_service_word(self):
        value = 'ee0c208b-8786-40ba-ab96-99b91ac981d8'
        source = f'''package com.asepsis.majestic.cleaningscheduler.kbeacon;
import android.bluetooth.BluetoothGattService;
class Utils {{
    static UUID SRV_BEACON_CUSTOM_UUID = UUID.fromString("ee0c2080-8786-40ba-ab96-99b91ac981d8");
    static UUID CHR_BEACON_CFG_UID_DATA_UUID = UUID.fromString("{value}");
}}
'''
        with tempfile.TemporaryDirectory(prefix='clues-kbeacon-role-') as tmp:
            f = Path(tmp) / 'Utils.java'
            f.write_text(source, encoding='utf-8')
            result = extractor.scan_one_file(str(f))[value]
            self.assertEqual(result['classification'], 'GATT Characteristic')
            self.assertEqual(result['classification_source'], 'constructor-param:kbeacon-config-characteristic')
            f.write_text(source.replace('com.asepsis.majestic.cleaningscheduler.kbeacon', 'com.example.unrelated'), encoding='utf-8')
            other = extractor.scan_one_file(str(f))[value]
            self.assertNotEqual(other['classification_source'], 'constructor-param:kbeacon-config-characteristic')

class KairinNonGattConfigTests(unittest.TestCase):
    def test_marketing_app_ids_are_only_filtered_in_confirmed_class(self):
        value = '101cb7a3-80db-4692-bd23-a218573f573a'
        template = '''package {package};
import android.bluetooth.BluetoothGatt;
class BuildConfig {{
    static final String MC_ITA_APPLICATION_ID = "{value}";
}}
'''
        with tempfile.TemporaryDirectory(prefix='clues-kairin-config-') as tmp:
            f = Path(tmp) / 'BuildConfig.java'
            f.write_text(template.format(package='com.airliquidehealthcare.kairin', value=value), encoding='utf-8')
            self.assertNotIn(value, extractor.scan_one_file(str(f)))
            f.write_text(template.format(package='com.example.unrelated', value=value), encoding='utf-8')
            self.assertIn(value, extractor.scan_one_file(str(f)))

class NonGattWindowBluetoothSinkTests(unittest.TestCase):
    def test_tostring_does_not_hide_exact_typed_gatt_sink(self):
        value = '4bff1234-07be-4d0c-93bb-8a402df6f123'
        other = 'eeff1234-07be-4d0c-93bb-8a402df6f123'
        source = f'''package com.example.typed;
import android.bluetooth.BluetoothGattService;
class Sample {{
    void lookup(BluetoothGattService service) {{
        String unrelated = "{other}";
        service.getCharacteristic(UUID.fromString("{value}"));
        System.out.println(service.toString());
    }}
}}
'''
        with tempfile.TemporaryDirectory(prefix='clues-window-sink-') as tmp:
            f=Path(tmp)/'Sample.java';f.write_text(source,encoding='utf-8')
            found=extractor.scan_one_file(str(f))
            self.assertIn(value,found)
            self.assertNotIn(other,found)
            self.assertEqual(found[value]['classification'],'GATT Characteristic')

class BrilliantGuardProfileBindingTests(unittest.TestCase):
    def test_service_named_characteristic_is_scoped_to_verified_profile(self):
        value = '4d7844b3-5519-11e9-8647-d663bd873d93'
        source = f'''package com.brilliantguard.bgble.bg.base;
class Constant {{
    static final String ADMIN_KEY_SERVICE_UUID = "{value}";
    static final String LOCK_SERVICE_UUID = "4d7844be-5519-11e9-8647-d663bd873d93";
    static final String MASTER_KEY_SERVICE_UUID = "4d7844bf-5519-11e9-8647-d663bd873d93";
}}
'''
        with tempfile.TemporaryDirectory(prefix='clues-brilliantguard-role-') as tmp:
            f=Path(tmp)/'Constant.java';f.write_text(source,encoding='utf-8')
            result=extractor.scan_one_file(str(f))[value]
            self.assertEqual(result['classification'],'GATT Characteristic')
            self.assertEqual(result['classification_source'],'usage:brilliantguard-verified-profile')
            f.write_text(source.replace('com.brilliantguard.bgble.bg.base','com.example.other'),encoding='utf-8')
            other=extractor.scan_one_file(str(f))[value]
            self.assertNotEqual(other['classification_source'],'usage:brilliantguard-verified-profile')
