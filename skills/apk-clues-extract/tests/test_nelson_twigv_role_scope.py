import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
import extract_clues


class NelsonTwigRoleScopeTests(unittest.TestCase):
    def scan(self, package, name):
        source = f'''package {package};
import java.util.UUID;
class {name} {{
 static UUID UUIDMainService, UUIDOperatingMode, UUIDNetwork;
 static {{
  UUID uuidFromString = UUID.fromString("00000000-5f5f-3232-3250-4e4f534c454e");
  UUIDMainService = uuidFromString;
  UUID uuidFromString2 = UUID.fromString("00010000-5f5f-3232-3250-4e4f534c454e");
  UUIDOperatingMode = uuidFromString2;
  UUID uuidFromString3 = UUID.fromString("00020000-5f5f-3232-3250-4e4f534c454e");
  UUIDNetwork = uuidFromString3;
 }}
}}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'Input.java'
            path.write_text(source)
            return extract_clues.scan_one_file(str(path))

    def test_verified_profile_distinguishes_service_and_characteristic(self):
        result = self.scan('com.nelsonirrigation.twigv.general', 'UUIDDefinitionsKt')
        self.assertEqual(result['00000000-5f5f-3232-3250-4e4f534c454e']['classification'], 'GATT Service')
        self.assertEqual(result['00010000-5f5f-3232-3250-4e4f534c454e']['classification'], 'GATT Characteristic')

    def test_same_uuid_in_unrelated_class_is_not_forced_to_characteristic(self):
        result = self.scan('com.other.app', 'UUIDDefinitionsKt')
        self.assertNotEqual(result['00010000-5f5f-3232-3250-4e4f534c454e']['classification'], 'GATT Characteristic')


if __name__ == '__main__':
    unittest.main()
