"""Small hand-written notes in styles the synthetic generator does not produce.

Not a true held-out set (the same person wrote the rules and these notes), but a check that the
rules work on free-form text. Prints each miss and asserts a recall floor.
Run: python3 -m unittest tests.test_handwritten -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from phi_rules import find_phi  # noqa: E402

NOTES = [
    ("""ED TRIAGE 03/14/2025 02:17
62 yo M brought by EMS from home (418 Brookside Ave, Tulsa OK 74105). Wife Denise at bedside,
cell (918) 555-4410. Pt states "I fell off the ladder." PMH: CAD, Paget's disease of bone.
PCP: Dr. Okafor. Ins: BCBS member ID ZGP884120339. Belongings tagged, bag #A-55120.
Disposition: admit to 4 West under Dr. Hannah Lindqvist.""",
     ["03/14/2025", "418 Brookside Ave", "Tulsa", "74105", "Denise", "(918) 555-4410", "Dr. Okafor",
      "ZGP884120339", "Dr. Hannah Lindqvist"]),
    ("""Portal message from: marisol.ortega77@gmail.com
Hi it's Marisol Ortega (DOB 7/22/1961). My CPAP machine (serial no. RS2-0098812) stopped working
after I moved to Flagstaff. Can someone call me at 928.555.3001? My daughter Inez can also pick up
the new one. thanks!""",
     ["marisol.ortega77@gmail.com", "Marisol Ortega", "7/22/1961", "RS2-0098812", "Flagstaff",
      "928.555.3001", "Inez"]),
    ("""RADIOLOGY REPORT
Name: TRAN, MINH       Acc: RAD-2024-118823       Exam date: 11 Feb 2024
Ordering: Rebecca Stone, DO
FINDINGS: No acute fracture. Hardware from prior ORIF (implant lot/serial #ZM-4471-0921) intact.
Images uploaded to https://pacs.example-health.org/study/118823. Read from workstation 172.16.4.22.""",
     ["TRAN, MINH", "RAD-2024-118823", "11 Feb 2024", "Rebecca Stone, DO", "ZM-4471-0921",
      "https://pacs.example-health.org/study/118823", "172.16.4.22"]),
    ("""Nursing note - 0700. Resident Mr. Abernathy (age 97) slept well. Son Gerald called from Ohio
asking about the March 3rd care conference; told him to phone the unit at 614-555-0176.
Medicare #: 7EK3-QT2-AB41. SSN on file 512-44-9087. Ambulated with walker. Alzheimer's
behaviors minimal. Plan: continue donepezil.""",
     ["Mr. Abernathy", "97", "Gerald", "March 3rd", "614-555-0176", "7EK3-QT2-AB41", "512-44-9087"]),
]
NOT_PHI = ["Paget's disease", "CAD", "Alzheimer's", "donepezil", "Ohio", "BCBS"]


class TestHandwritten(unittest.TestCase):
    def test_recall(self):
        total = found = 0
        misses = []
        for text, phi in NOTES:
            spans = find_phi(text)
            for item in phi:
                total += 1
                s = text.index(item)
                ok = all(any(sp["start"] <= i < sp["end"] for sp in spans)
                         for i in range(s, s + len(item)) if not text[i].isspace())
                found += ok
                if not ok:
                    misses.append(item)
        flagged = []
        for text, _ in NOTES:
            spans = find_phi(text)
            for neg in NOT_PHI:
                if neg in text:
                    s = text.index(neg)
                    if any(sp["start"] < s + len(neg) and s < sp["end"] for sp in spans):
                        flagged.append(neg)
        print("\nhand-written notes: %d/%d identifiers covered; misses: %s; non-PHI flagged: %s"
              % (found, total, misses or "none", flagged or "none"))
        self.assertGreaterEqual(found / float(total), 0.85)


if __name__ == "__main__":
    unittest.main()
