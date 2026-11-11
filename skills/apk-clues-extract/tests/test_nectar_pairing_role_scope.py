import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
import extract_clues


class NectarPairingRoleScopeTests(unittest.TestCase):
    def scan(self, package, name):
        source = f'''package {package};
class {name} {{
 static final String BLENetworkServiceUUID = "448c0e7e-c0ea-4071-89ca-12b97f24d3ef";
 static final String BLENetworkServiceCharSSIDUUID4 = "448c133b-c0ea-4071-89ca-12b97f24d3ef";
 static final String BLENetworkServiceCharResultUUID = "448cea63-c0ea-4071-89ca-12b97f24d3ef";
}}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'Input.java'
            path.write_text(source)
            return extract_clues.scan_one_file(str(path))

    def test_verified_pairing_class_distinguishes_service_and_children(self):
        result = self.scan('com.getnectar.nectar.pairing.utility', 'HubUtility')
        self.assertEqual(result['448c0e7e-c0ea-4071-89ca-12b97f24d3ef']['classification'], 'GATT Service')
        self.assertEqual(result['448c133b-c0ea-4071-89ca-12b97f24d3ef']['classification'], 'GATT Characteristic')

    def test_same_fields_in_another_class_are_not_force_classified(self):
        result = self.scan('com.other.app', 'HubUtility')
        self.assertNotEqual(result['448c133b-c0ea-4071-89ca-12b97f24d3ef']['classification'], 'GATT Characteristic')


    def test_same_fields_in_another_class_in_the_same_package_are_not_forced(self):
        result = self.scan('com.getnectar.nectar.pairing.utility', 'OtherUtility')
        self.assertNotEqual(result['448c133b-c0ea-4071-89ca-12b97f24d3ef']['classification'], 'GATT Characteristic')


if __name__ == '__main__':
    unittest.main()
