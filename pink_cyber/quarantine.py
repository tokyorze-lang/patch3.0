
import tempfile
import unittest
from pathlib import Path

from pink_cyber.quarantine import (
    quarantine_file,
    restore_file
)


class QuarantineTests(unittest.TestCase):

    def test_quarantine_restore_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "sample.txt"
            source.write_text("pink cyber test", encoding="utf-8")

            record = quarantine_file(source)

            self.assertFalse(source.exists())
            self.assertTrue(
                Path(record["quarantine_path"]).exists()
            )

            restore_file(record["id"])

            self.assertEqual(
                source.read_text(encoding="utf-8"),
                "pink cyber test"
            )


if __name__ == "__main__":
    unittest.main()
