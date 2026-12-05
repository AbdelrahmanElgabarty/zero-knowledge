"""Saving the member's private files survives a short Windows file lock."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from treasury import member


class ReplaceRetryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "member_state.json"
        member._write_private(self.path, {"seq": 1})

    def saved(self):
        return json.loads(self.path.read_text(encoding="utf-8"))

    def test_short_lock_is_retried(self):
        real = os.replace
        failures = [PermissionError("locked")] * 3

        def flaky(source, target):
            if failures:
                raise failures.pop()
            real(source, target)

        with mock.patch.object(member.os, "replace", side_effect=flaky) as replace:
            member._write_private(self.path, {"seq": 2})
        self.assertEqual(replace.call_count, 4)
        self.assertEqual(self.saved(), {"seq": 2})

    def test_lasting_lock_still_raises_and_keeps_the_old_file(self):
        with mock.patch.object(member.os, "replace", side_effect=PermissionError("locked")) as replace:
            with self.assertRaises(PermissionError):
                member._write_private(self.path, {"seq": 2})
        self.assertEqual(replace.call_count, member.REPLACE_ATTEMPTS)
        self.assertEqual(self.saved(), {"seq": 1})


if __name__ == "__main__":
    unittest.main()
