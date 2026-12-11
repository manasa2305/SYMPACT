
import json
import tempfile
import unittest
from pathlib import Path

from analyzer import audit_log as al


class TestAuditLog(unittest.TestCase):

    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.log = tmp / "audit.jsonl"
        self.key = tmp / ".key"
        for action in ("APPROVED", "REJECTED", "BLOCKED"):
            al.append_event({"action": action}, path=self.log,
                            key_path=self.key, mirror=False)

    def verify(self):
        return al.verify_log(self.log, self.key)

    def lines(self):
        return self.log.read_text().splitlines()

    def write(self, lines):
        self.log.write_text("\n".join(lines) + "\n")

    def test_clean_log_verifies(self):
        self.assertEqual(self.verify(), {"ok": True, "entries": 3})

    def test_key_file_is_private(self):
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)

    def test_edited_line_detected(self):
        lines = self.lines()
        record = json.loads(lines[1])
        record["action"] = "APPROVED"
        lines[1] = json.dumps(record)
        self.write(lines)
        result = self.verify()
        self.assertFalse(result["ok"])
        self.assertEqual(result["line"], 2)

    def test_deleted_line_detected(self):
        lines = self.lines()
        del lines[1]
        self.write(lines)
        self.assertFalse(self.verify()["ok"])

    def test_rehashed_forgery_needs_key(self):
        # An attacker recomputes the SHA-256 but cannot compute the HMAC.
        lines = self.lines()
        record = json.loads(lines[2])
        record.pop("hash"); record.pop("mac")
        record["action"] = "APPROVED"
        digest, _ = al._seal(record, b"wrong key")
        lines[2] = json.dumps(dict(record, hash=digest, mac="00" * 32))
        self.write(lines)
        result = self.verify()
        self.assertFalse(result["ok"])
        self.assertIn("HMAC", result["reason"])

    def test_chain_continues_after_reload(self):
        al.append_event({"action": "X"}, path=self.log, key_path=self.key,
                        mirror=False)
        self.assertEqual(self.verify()["entries"], 4)


if __name__ == "__main__":
    unittest.main()
