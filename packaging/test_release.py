import unittest

from release import msi_version


class ReleaseVersion(unittest.TestCase):
    def test_upgrades(self):
        names = ["0.1.9", "0.2.0-rc.1", "0.2.0-rc.2", "0.2.0", "0.2.1-rc.1"]
        versions = [tuple(map(int, msi_version(name).split("."))) for name in names]
        self.assertEqual(versions, sorted(set(versions)))

    def test_invalid(self):
        for name in ("0.2.0-rc.0", "0.2.0-rc.99", "0.2.0-preview", "0.2.999"):
            with self.assertRaises(ValueError):
                msi_version(name)
