"""Run with:  python -m unittest discover tests   (from the phishguard folder)"""
import unittest
from pathlib import Path

from phishguard.detector import analyze, mentions_brand

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class SampleTests(unittest.TestCase):
    def verdict(self, name):
        return analyze((SAMPLES / name).read_bytes()).verdict

    def test_phishing_samples_flagged(self):
        self.assertEqual(self.verdict("phish_paypal.eml"), "LIKELY PHISHING")
        self.assertEqual(self.verdict("phish_invoice.eml"), "LIKELY PHISHING")

    def test_legit_samples_safe(self):
        self.assertEqual(self.verdict("legit_newsletter.eml"), "LOOKS SAFE")
        self.assertEqual(self.verdict("legit_friend.eml"), "LOOKS SAFE")


class BrandTests(unittest.TestCase):
    def test_short_brands_need_whole_word(self):
        self.assertFalse(mentions_brand("groups.google.com", "ups"))
        self.assertFalse(mentions_brand("firstbank.com", "irs"))
        self.assertTrue(mentions_brand("ups-delivery.info", "ups"))

    def test_lookalikes(self):
        self.assertTrue(mentions_brand("paypa1-secure.com", "paypal"))
        self.assertTrue(mentions_brand("arnazon-orders.net", "amazon"))

    def test_real_brand_domain_not_flagged(self):
        r = analyze(b'From: "Amazon" <shipment-tracking@amazon.com>\nSubject: Your order shipped\n'
                    b'Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n'
                    b'Content-Type: text/plain\n\nYour package is on the way. https://www.amazon.com/orders\n')
        self.assertEqual(r.verdict, "LOOKS SAFE", r.findings)

    def test_google_groups_not_flagged(self):
        r = analyze(b'From: "Book Club Groups" <club@googlegroups.com>\nSubject: Meeting\n'
                    b'Content-Type: text/plain\n\nSee you Thursday.\n')
        self.assertEqual(r.score, 0, r.findings)


if __name__ == "__main__":
    unittest.main()


class FalseAlarmTests(unittest.TestCase):
    """Real false alarms reported from a Gmail scan."""

    def test_quora_digest_counts_and_topics(self):
        r = analyze(b'From: Quora Digest <english-quora-digest@quora.com>\n'
                    b'Subject: How do retirees afford to live on Social Security?\n'
                    b'Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n'
                    b'Content-Type: text/html\n\n'
                    b'<p>Many people rely on social security and a bank account.</p>'
                    b'<a href="https://www.quora.com/answer/1">3.5k</a> '
                    b'<a href="https://www.quora.com/answer/2">1.1k</a>\n')
        self.assertEqual(r.verdict, "LOOKS SAFE", r.findings)

    def test_linkedin_app_domain(self):
        r = analyze(b'From: LinkedIn <notifications-noreply@linkedin.com>\n'
                    b'Subject: You appeared in recent searches\n'
                    b'Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n'
                    b'Content-Type: text/html\n\n'
                    b'<a href="https://www.linkedinmobileapp.com/?trk=x">Get the app</a>\n')
        self.assertEqual(r.score, 0, r.findings)

    def test_domain_like_link_text_still_checked(self):
        r = analyze(b'From: x <a@b.com>\nSubject: hi\nContent-Type: text/html\n\n'
                    b'<a href="https://evil.example.net/">chase.com</a>\n')
        self.assertTrue(any("shows 'chase.com'" in f.reason for f in r.findings), r.findings)

    def test_real_request_for_ssn_flagged(self):
        r = analyze(b'From: x <a@b.com>\nSubject: hi\nContent-Type: text/plain\n\n'
                    b'Please enter your social security number to continue.\n')
        self.assertTrue(any("sensitive" in f.reason for f in r.findings), r.findings)


class SpamFolderTests(unittest.TestCase):
    """Scams from a real Spam-folder scan that scored too low."""

    BLOCKED = (b'From: jsmith42 <imcfllf@dcvexgrv.r8t5.everyzone.biz>\n'
               b'To: jsmith42@gmail.com\n'
               b'Subject: We have blocked your account. Your photos and videos will be deleted\n'
               b'Content-Type: text/html\n\n'
               b'<p>Dear customer, please update your payment.</p>'
               b'<a href="https://storage.googleapis.com/abc123/index.html">Update now</a>\n')

    def test_own_username_as_sender_name(self):
        r = analyze(self.BLOCKED, user_address="jsmith42@gmail.com")
        self.assertEqual(r.verdict, "LIKELY PHISHING", r.findings)
        self.assertTrue(any("your own username" in f.reason for f in r.findings))

    def test_own_username_found_from_to_header(self):
        r = analyze(self.BLOCKED)  # e.g. `file` or `paste` mode, no login address
        self.assertTrue(any("your own username" in f.reason for f in r.findings))

    def test_free_hosting_link_wording(self):
        r = analyze(self.BLOCKED)
        reasons = " ".join(f.reason for f in r.findings)
        self.assertIn("free hosting service (storage.googleapis.com)", reasons)
        self.assertNotIn("isn't an official google", reasons)

    def test_real_self_sent_mail_not_flagged(self):
        r = analyze(b'From: jsmith42 <jsmith42@gmail.com>\nTo: jsmith42@gmail.com\n'
                    b'Subject: note to self\nContent-Type: text/plain\n\nbuy milk\n',
                    user_address="jsmith42@gmail.com")
        self.assertEqual(r.score, 0, r.findings)

    def test_random_domains(self):
        from phishguard.detector import random_looking_domain
        for d in ["ksdzlgveyznfjoppdoxeqihdqc.us", "xiqlcb.eupxpk.fbyuhm.us",
                  "dcvexgrv.r8t5.everyzone.biz", "rnietkkaochxrnxnobefiuyq.com"]:
            self.assertTrue(random_looking_domain(d), d)
        for d in ["sendgrid.net", "rsgsv.net", "info.schwab.com", "hrblock.com",
                  "twitchtv.com", "linkedin.com", "e.newyorktimes.com"]:
            self.assertFalse(random_looking_domain(d), d)
