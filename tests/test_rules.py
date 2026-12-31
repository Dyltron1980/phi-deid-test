"""Unit tests for each recognizer in phi_rules. Run: python3 -m unittest discover -s tests

Examples are written for the general formats, not copied from the synthetic test set.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from phi_rules import engine as E  # noqa: E402
from phi_rules import find_phi, redact  # noqa: E402


def texts(spans, category=None):
    return [s["text"] for s in spans if category is None or s["category"] == category]


def covered(text, needle, spans):
    s = text.index(needle)
    e = s + len(needle)
    return all(any(sp["start"] <= i < sp["end"] for sp in spans) for i in range(s, e) if not text[i].isspace())


def flagged(text, needle, spans):
    s = text.index(needle)
    e = s + len(needle)
    return any(sp["start"] < e and s < sp["end"] for sp in spans)


class TestEmailUrlIp(unittest.TestCase):
    def test_email(self):
        t = "Reach me at j.doe+clinic@mail.hospital-x.org today."
        self.assertEqual(texts(E.find_emails(t)), ["j.doe+clinic@mail.hospital-x.org"])

    def test_url(self):
        t = "See https://portal.clinic.com/u/88341?x=1, or www.myhealth.net/abc. Also records.org/p/7."
        got = texts(E.find_urls(t))
        self.assertIn("https://portal.clinic.com/u/88341?x=1", got)
        self.assertIn("www.myhealth.net/abc", got)
        self.assertIn("records.org/p/7", got)

    def test_url_not_email_domain(self):
        self.assertEqual(texts(E.find_urls("mail a@b.com now")), [])

    def test_ipv4_ipv6(self):
        t = "Login from 10.20.30.40 and 2001:db8:85a3::8a2e:370:7334 at 10:45."
        got = texts(E.find_ips(t))
        self.assertIn("10.20.30.40", got)
        self.assertIn("2001:db8:85a3::8a2e:370:7334", got)
        self.assertNotIn("10:45", got)

    def test_ip_not_version_or_date(self):
        self.assertEqual(texts(E.find_ips("version 1.2.3 dated 4.5.21")), [])


class TestSsnPhone(unittest.TestCase):
    def test_ssn_formats(self):
        t = "SSN 123-45-6789; spouse SS#: 234 56 7890; social security number 345678901."
        got = texts(E.find_ssns(t))
        for s in ("123-45-6789", "234 56 7890", "345678901"):
            self.assertIn(s, got)

    def test_bare_nine_digits_need_context(self):
        self.assertEqual(texts(E.find_ssns("Lot 345678901 expired.")), [])

    def test_phone_formats(self):
        t = "Call (415) 555-2671 x23, cell 415.555.9912, or +1-212-555-0199. UK: +44 20 7946 0958."
        got = texts(E.find_phones(t))
        self.assertIn("(415) 555-2671 x23", got)
        self.assertIn("415.555.9912", got)
        self.assertIn("+1-212-555-0199", got)
        self.assertIn("+44 20 7946 0958", got)

    def test_fax_vs_phone(self):
        t = "Phone: 303-555-1000   Fax: 303-555-1001"
        cats = {s["text"]: s["category"] for s in E.find_phones(t)}
        self.assertEqual(cats["303-555-1000"], "telephone")
        self.assertEqual(cats["303-555-1001"], "fax")

    def test_local_phone_needs_context(self):
        self.assertEqual(texts(E.find_phones("pager 555-1234")), ["555-1234"])
        self.assertEqual(texts(E.find_phones("range 120-1500")), [])


class TestDates(unittest.TestCase):
    def test_formats(self):
        t = ("Seen 2023-07-14 and Jul. 4th, 2021; DOB 03/09/1948; adm 9-1-22; f/u 14 March 2024; "
             "next on 5/12; born the 3rd of June; surgery in Sept 2019; letter dated 1.2.2020.")
        got = texts(E.find_dates(t))
        for d in ("2023-07-14", "Jul. 4th, 2021", "03/09/1948", "9-1-22", "14 March 2024", "5/12",
                  "the 3rd of June", "Sept 2019", "1.2.2020"):
            self.assertTrue(any(d in g for g in got), d)

    def test_not_dates(self):
        t = "BP 120/80, took 5 days, you may go in 2019, march to the ward, dose 2.5 mg."
        self.assertEqual(texts(E.find_dates(t)), [])

    def test_year_kept_inside_full_date(self):
        # the kit's ground truth marks the whole date, year included
        self.assertEqual(texts(E.find_dates("on April 2, 1999.")), ["April 2, 1999"])


class TestAges(unittest.TestCase):
    def test_over_89(self):
        t = "Age: 102. She is a 95-year-old woman, 91 y.o., aged 90, in her late 90s."
        self.assertEqual(set(texts(E.find_ages(t))), {"102", "95", "91", "90", "90s"})

    def test_under_90_ignored(self):
        self.assertEqual(texts(E.find_ages("Age: 89. A 45-year-old man.")), [])


class TestGeographic(unittest.TestCase):
    def test_full_address(self):
        t = "Address: 1600 West Elm Street Apt 3B, Springfield, Greene County, IL 62704-1234\n"
        sp = E.find_geographic(t)
        for part in ("1600 West Elm Street Apt 3B", "Springfield", "Greene County", "62704-1234"):
            self.assertTrue(covered(t, part, sp), part)
        self.assertFalse(flagged(t, "IL", sp))

    def test_po_box_and_city_state(self):
        t = "Mail to PO Box 4471, Dayton, OH 45401. She moved to Bend, Oregon last year."
        sp = E.find_geographic(t)
        for part in ("PO Box 4471", "Dayton", "45401", "Bend"):
            self.assertTrue(covered(t, part, sp), part)

    def test_town_in_free_text(self):
        t = "She volunteers at the library in Maple Springs."
        self.assertTrue(covered(t, "Maple Springs", E.find_geographic(t)))

    def test_not_places(self):
        t = "Seen in Cardiology. Speaks Spanish at home. Follow up in December."
        self.assertEqual(texts(E.find_geographic(t)), [])


class TestContextIds(unittest.TestCase):
    def cats(self, t):
        return {s["text"]: s["category"] for s in E.merge_spans(E.find_context_ids(t))}

    def test_mrn_plan_account(self):
        c = self.cats("MRN# 00A-77812. Medicare MBI: 1EG4TE5MK73. Policy no. XJ-449102. Acct 9981-2231-04.")
        self.assertEqual(c.get("00A-77812"), "mrn")
        self.assertEqual(c.get("1EG4TE5MK73"), "health_plan_id")
        self.assertEqual(c.get("XJ-449102"), "health_plan_id")
        self.assertEqual(c.get("9981-2231-04"), "account_number")

    def test_ocr_keywords(self):
        c = self.cats("MR N0: 4471230   Seria1 # QX-77120")
        self.assertIn("QX-77120", c)

    def test_license_device_vehicle_biometric(self):
        c = self.cats("DEA AB1234563. Insulin pump serial number 7731-AZ-09. VIN 1HGCM82633A004352. "
                      "Plate: 7ABC 123. Iris template ID IR-55102.")
        self.assertEqual(c.get("AB1234563"), "license_number")
        self.assertEqual(c.get("7731-AZ-09"), "device_id")
        self.assertEqual(c.get("1HGCM82633A004352"), "vehicle_id")
        self.assertEqual(c.get("7ABC 123"), "vehicle_id")
        self.assertEqual(c.get("IR-55102"), "biometric_id")

    def test_other_ids_and_username(self):
        c = self.cats("NPI 1234567893. Portal username: k_lee.88. Accession #: S22-0412.")
        self.assertEqual(c.get("1234567893"), "other_unique_id")
        self.assertEqual(c.get("k_lee.88"), "other_unique_id")
        self.assertEqual(c.get("S22-0412"), "other_unique_id")

    def test_photo(self):
        t = "Attached facial photograph scan_0042.JPG and wound.png"
        got = texts(E.find_context_ids(t), "photo_reference")
        self.assertIn("facial photograph scan_0042.JPG", got)

    def test_lab_values_not_ids(self):
        self.assertEqual(texts(E.find_context_ids("Glucose 142 mg/dL, A1c 7.1%, ID consult placed.")), [])


class TestGenericIds(unittest.TestCase):
    def test_code_shapes(self):
        got = texts(E.find_generic_ids("Ref KX20931177 and 88123456 noted; COVID-19 and HbA1c are fine."))
        self.assertIn("KX20931177", got)
        self.assertIn("88123456", got)
        self.assertNotIn("COVID-19", got)


class TestNames(unittest.TestCase):
    def test_labels_titles_credentials(self):
        t = ("Patient: O'Neill, Brenda K.\nReferring: Dr. Amit Shah\nSigned: Lucia Ferraro, NP\n"
             "Brenda reports less pain. Dr. Shah agrees.")
        sp = E.find_names(t)
        for part in ("O'Neill, Brenda K.", "Dr. Amit Shah", "Lucia Ferraro, NP", "Dr. Shah"):
            self.assertTrue(covered(t, part, sp), part)
        self.assertTrue(covered(t, "Brenda reports", sp) or flagged(t, "Brenda reports", sp))

    def test_relations(self):
        t = "Lives with her son Marcus. Argued with Tomas, her nephew."
        sp = E.find_names(t)
        self.assertTrue(covered(t, "Marcus", sp))
        self.assertTrue(covered(t, "Tomas", sp))

    def test_first_last_from_lists(self):
        t = "Thank you for seeing Kenneth Albright today."
        self.assertTrue(covered(t, "Kenneth Albright", E.find_names(t)))

    def test_mailing_block(self):
        t = "March 3, 2020\n\nGrace Whitmore\n412 Lilac Lane\nAustin, TX 78701\n"
        self.assertTrue(covered(t, "Grace Whitmore", E.find_names(t)))

    def test_eponyms_and_words_not_names(self):
        t = ("Patient: Hope Garcia. History of Parkinson's disease and Hodgkin lymphoma. "
             "\"Will I get better?\" she asked. Hope is in good spirits. We hope so. "
             "Started on Bell's palsy protocol.")
        sp = E.find_names(t)
        self.assertFalse(flagged(t, "Parkinson's disease", sp))
        self.assertFalse(flagged(t, "Hodgkin lymphoma", sp))
        self.assertFalse(flagged(t, "Will I", sp))
        self.assertFalse(flagged(t, "hope so", sp))
        self.assertTrue(covered(t, "Hope is", sp) or flagged(t, "Hope is", sp))

    def test_org_names_not_people(self):
        t = "Mercy Vale Medical Center\nDr. Ana Ruiz"
        sp = E.find_names(t)
        self.assertFalse(flagged(t, "Mercy Vale", sp))
        self.assertTrue(covered(t, "Dr. Ana Ruiz", sp))


class TestEngine(unittest.TestCase):
    def test_deterministic_and_merged(self):
        t = "Patient: Jane Roe  DOB 01/02/1930  Age: 96  MRN: 5531902  Phone (602) 555-0110"
        a, b = find_phi(t), find_phi(t)
        self.assertEqual(a, b)
        for x, y in zip(a, a[1:]):
            self.assertLessEqual(x["end"], y["start"])

    def test_redact_block_and_tag(self):
        t = "Call 602-555-0110 now."
        sp = find_phi(t)
        self.assertEqual(redact(t, sp), "Call \u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2588 now.")
        self.assertEqual(redact(t, sp, style="tag"), "Call [TELEPHONE] now.")


if __name__ == "__main__":
    unittest.main()
