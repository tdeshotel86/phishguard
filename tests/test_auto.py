"""Tests for automatic mode using a pretend Gmail server (no network)."""
import os
import tempfile
import unittest
from pathlib import Path

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class FakeIMAP:
    """Just enough of imaplib.IMAP4_SSL to test run_once."""

    def __init__(self, messages, validity="1"):
        self.messages = dict(messages)  # uid -> raw bytes
        self.moved = {}
        self.validity = validity
        self.folders = set()

    def __call__(self, host):
        return self

    def login(self, user, pw):
        return "OK", [b""]

    def create(self, name):
        if name in self.folders:
            return "NO", [b"exists"]
        self.folders.add(name)
        return "OK", [b""]

    def select(self, name, readonly=False):
        return "OK", [str(len(self.messages)).encode()]

    def response(self, code):
        return code, [self.validity.encode()]

    def uid(self, cmd, *args):
        if cmd == "SEARCH":
            crit = args[1]
            uids = sorted(self.messages)
            if crit.startswith("UID "):
                lo = int(crit.split()[1].split(":")[0])
                # Real IMAP returns the newest message for "N:*" even if below N.
                uids = [u for u in uids if u >= lo] or uids[-1:]
            return "OK", [" ".join(map(str, uids)).encode()]
        if cmd == "FETCH":
            u = int(args[0])
            return "OK", [(b"1 (BODY[] {n}", self.messages[u]), b")"]
        if cmd == "MOVE":
            u = int(args[0])
            self.moved[u] = args[1]
            del self.messages[u]
            return "OK", [b""]
        raise AssertionError(cmd)

    def logout(self):
        return "BYE", [b""]


class AutoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["APPDATA"] = self.tmp.name
        from phishguard import config
        self.config = config
        self.settings = config.Settings(email="jsmith42@gmail.com")

    def tearDown(self):
        self.tmp.cleanup()

    def run_once(self, server, **kw):
        from phishguard.auto import run_once
        return run_once(self.settings, password="x", connect=server, **kw)

    def raw(self, name):
        return (SAMPLES / name).read_bytes()

    def test_moves_only_phishing_and_remembers_position(self):
        server = FakeIMAP({1: self.raw("legit_friend.eml"), 2: self.raw("phish_paypal.eml"),
                           3: self.raw("legit_newsletter.eml")})
        summary = self.run_once(server)
        self.assertEqual(server.moved, {2: "PhishGuard"})
        self.assertIn("moved 1", summary)
        self.assertIn("PhishGuard", server.folders)

        # Second run: nothing new, nothing re-checked.
        summary = self.run_once(server)
        self.assertIn("Checked 0", summary)

        # New phishing arrives.
        server.messages[4] = self.raw("phish_invoice.eml")
        self.run_once(server)
        self.assertEqual(server.moved[4], "PhishGuard")

    def test_email_moved_back_by_user_is_left_alone(self):
        server = FakeIMAP({1: self.raw("phish_paypal.eml")})
        self.run_once(server)
        # The user drags it back to the Inbox; Gmail gives it a new UID.
        server.messages[2] = self.raw("phish_paypal.eml").replace(
            b"Subject:", b"Message-ID: <abc@x>\nSubject:", 1)
        server.messages[3] = server.messages[2]
        self.run_once(server)
        self.assertEqual(sorted(server.moved), [1, 2])  # first copy with this ID moved
        # Now pretend it was dragged back again as uid 5: must stay.
        server.messages[5] = server.messages.pop(3)
        self.run_once(server)
        self.assertNotIn(5, server.moved)

    def test_dry_run_moves_nothing(self):
        server = FakeIMAP({1: self.raw("phish_paypal.eml")})
        summary = self.run_once(server, dry_run=True)
        self.assertEqual(server.moved, {})
        self.assertIn("moved 1", summary)

    def test_suspicious_setting(self):
        mild = (b"From: a <a@b.com>\nSubject: Final notice\nMessage-ID: <m1@b>\n"
                b"Content-Type: text/plain\n\nDear customer, act now. https://bit.ly/x\n")
        from phishguard.detector import analyze
        self.assertEqual(analyze(mild).verdict, "SUSPICIOUS")
        server = FakeIMAP({1: mild})
        self.assertIn("1 suspicious left", self.run_once(server))
        self.config.reset_state()
        self.settings.move_suspicious = True
        server = FakeIMAP({1: mild})
        self.run_once(server)
        self.assertIn(1, server.moved)

    def test_folder_names(self):
        from phishguard.auto import valid_folder
        self.assertTrue(valid_folder("PhishGuard"))
        self.assertFalse(valid_folder("My Folder"))
        self.assertFalse(valid_folder("INBOX"))


class SchedulerTests(unittest.TestCase):
    def test_task_xml_is_well_formed(self):
        import xml.dom.minidom
        from phishguard import scheduler
        xml_text = scheduler.task_xml(5).replace('encoding="UTF-16"', 'encoding="UTF-8"')
        dom = xml.dom.minidom.parseString(xml_text.encode())
        self.assertEqual(dom.getElementsByTagName("Interval")[0].firstChild.data, "PT5M")
        self.assertIn("phishguard_background.pyw", xml_text)


if __name__ == "__main__":
    unittest.main()
