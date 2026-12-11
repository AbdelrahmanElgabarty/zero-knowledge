"""M3-4: no vote appears in the clear in any log (M3 Show live: "The server's log contains
no vote in the clear").

A full vote runs against the real server with real member clients: a spending request,
five encrypted ballots, the tally and t tally shares. Afterwards the server log and every
member log are searched for anything that would reveal one member's vote, or the random
number r of a ballot. The only place where "yes" may appear is the server's result line,
which shows the TOTAL ("T=3 yes votes of n=5"), never who voted what.
"""
import re
import unittest
from unittest import mock

from treasury import voting

from tests.test_tally import TallyTestCase

# The one server line that may say "yes": the total, never a single vote.
TOTAL = re.compile(r"T=\d+ yes votes of n=\d+")
# Harmless sentence in the server's tally line: it contains the word "no" and the word "ballot".
HARMLESS = "no single ballot is decrypted"
# Anything like v=1, v = 0, choice=yes.
LEAK = re.compile(r"\bchoice\b|\bv\s*=\s*[01]\b|\bvoted\s+(yes|no)\b|\bvote\s+(yes|no)\b",
                  re.IGNORECASE)


class VoteLogPrivacyTests(TallyTestCase):
    def run_vote(self, yes):
        """Open a vote, five members vote, three members send tally shares; keep every r."""
        captured = []
        real = voting.secrets.randbelow

        def spy(upper):
            value = real(upper)
            for candidate in (value, value + 1):
                text = format(candidate, "x")
                if len(text) >= 16:                    # a real secret, not a small helper number
                    captured.append(text[:8])
            return value

        with mock.patch.object(voting.secrets, "randbelow", side_effect=spy):
            self.vote(yes)
        self.tally([1, 2, 3])
        return captured

    def server_lines(self):
        return self.lines("")                          # every line of the server log

    def member_text(self, i):
        return self.text(f"M{i}")

    def test_the_total_is_correct_and_no_single_vote_is_logged(self):
        self.run_vote(yes=(1, 3, 5))
        [result] = self.results()
        self.assertIn("T=3 yes votes of n=5 -> PASSED", result)

        for line in self.server_lines():
            self.assertIsNone(LEAK.search(line), f"server log reveals a vote: {line}")
            if "yes" in line.lower():
                self.assertRegex(line, TOTAL, f"'yes' outside the total: {line}")
            if "ballot" in line:
                cleaned = line.replace(HARMLESS, "")
                self.assertIsNone(re.search(r"\b(yes|no)\b", cleaned, re.IGNORECASE),
                                  f"a ballot line shows a choice: {line}")

    def test_no_member_log_shows_the_choice(self):
        self.run_vote(yes=(1, 3, 5))
        for i in range(1, 6):
            for line in self.member_text(i).splitlines():
                self.assertIsNone(LEAK.search(line), f"M{i} log reveals a vote: {line}")
                self.assertIsNone(re.search(r"\b(yes|no)\b", line, re.IGNORECASE),
                                  f"M{i} log shows a choice: {line}")

    def test_the_random_number_r_of_a_ballot_is_never_logged(self):
        captured = self.run_vote(yes=(2, 4))
        self.assertGreaterEqual(len(captured), 5)      # at least one r for each of the 5 ballots
        everything = "\n".join(self.server_lines() +
                               [self.member_text(i) for i in range(1, 6)])
        for r_start in set(captured):
            self.assertNotIn(r_start, everything, "the start of an r appears in a log")

    def test_the_log_is_the_same_kind_for_yes_and_no(self):
        """A yes ballot and a no ballot are logged with the same words: only hex differs."""
        self.run_vote(yes=(1, 3, 5))
        shape = lambda line: re.sub(r"\d+", "N", re.sub(r"[0-9a-f]{8}", "H", line))
        ballots = [shape(line) for line in self.lines("ballot from ")]
        self.assertEqual(len(ballots), 5)
        self.assertEqual(len(set(ballots)), 1, "ballot log lines differ by more than hex")


if __name__ == "__main__":
    unittest.main()
