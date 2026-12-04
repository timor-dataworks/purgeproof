"""Unit tests for strictly read-only LocalStorage."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from purgeproof.storage import InvalidPathError, InvalidRangeError
from purgeproof.storage.local import LocalStorage


class TestLocalStorage(unittest.TestCase):
    def test_reads_byte_ranges_and_blocks_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = root / "metadata"
            meta.mkdir(parents=True)
            (meta / "v1.metadata.json").write_bytes(b"0123456789abcdef")

            store = LocalStorage(root)
            self.assertEqual(store.get_range("metadata/v1.metadata.json", 4, 10), b"456789")

            listed = store.list_prefix("metadata/")
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].path, "metadata/v1.metadata.json")

            with self.assertRaises(InvalidPathError):
                store.get_bytes("../etc/passwd")

            with self.assertRaises(InvalidRangeError):
                store.get_range("metadata/v1.metadata.json", 10, 99)


if __name__ == "__main__":
    unittest.main()
