#!/usr/bin/env python3
"""Generate the synthetic PHI de-identification test set (deterministic, seeded).

ALL DATA IS SYNTHETIC. Names, numbers and addresses are invented. Phone/fax numbers
use the fictional 555-01xx range, SSNs use the never-issued 9xx area, emails and
URLs use example.* domains, and IP addresses come from the documentation ranges
(RFC 5737). No real patient records are used.

Markup inside templates:
  [[category|text]]   an identifier (ground truth, category = HIPAA Safe Harbor)
  {{text}}            a negative: looks identifier-like but is NOT PHI (must be kept)
"""
import json
import os
import random
import re

SEED = 20261231
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")

CATEGORIES = [
    "name", "geographic", "date", "age_over_89", "telephone", "fax", "email", "ssn",
    "mrn", "health_plan_id", "account_number", "license_number", "vehicle_id",
    "device_id", "url", "ip_address", "biometric_id", "photo_reference", "other_unique_id",
]
SAFE_HARBOR = {
    "name": "(A) Names",
    "geographic": "(B) Geographic subdivisions smaller than a state",
    "date": "(C) Dates (except year) directly related to an individual",
    "age_over_89": "(C) Ages over 89",
    "telephone": "(D) Telephone numbers",
    "fax": "(E) Fax numbers",
    "email": "(F) Email addresses",
    "ssn": "(G) Social security numbers",
    "mrn": "(H) Medical record numbers",
    "health_plan_id": "(I) Health plan beneficiary numbers",
    "account_number": "(J) Account numbers",
    "license_number": "(K) Certificate/license numbers",
    "vehicle_id": "(L) Vehicle identifiers and serial numbers, including license plates",
    "device_id": "(M) Device identifiers and serial numbers",
    "url": "(N) Web URLs",
    "ip_address": "(O) IP addresses",
    "biometric_id": "(P) Biometric identifiers",
    "photo_reference": "(Q) Full-face photographs and comparable images",
    "other_unique_id": "(R) Any other unique identifying number, characteristic or code",
}

FIRST = ["Margaret", "Harold", "Dolores", "Eugene", "Priya", "Marcus", "Linda", "Walter",
         "Gloria", "Terrence", "Beatrice", "Samuel", "Ingrid", "Rafael", "Constance",
         "Leonard", "Yolanda", "Clifford", "Rosalind", "Bernard", "Sylvia", "Darnell"]
WORD_FIRST = ["Rose", "April", "May", "June", "Hope", "Faith", "Grace", "Summer", "Joy",
              "Daisy", "Hazel", "Ruby", "Iris", "Olive", "Pearl", "Bill", "Will", "Mark",
              "Art", "Frank", "Gene", "Ray", "Jack", "Penny", "Robin", "Carol", "Victor",
              "Dean", "Cliff", "Bob", "Dawn", "Autumn", "Holly", "Sage", "Melody"]
LAST = ["Calloway", "Whitfield", "Okafor", "Brennan", "Delgado", "Hargrove", "Lindqvist",
        "Moreau", "Pemberton", "Kowalski", "Ashworth", "Nakamura", "Ferreira", "Castellan",
        "Drummond", "Ellison", "Fontaine", "Gundersen", "Hollingsworth", "Ibarra"]
WORD_LAST = ["Park", "Stone", "Baker", "Hunter", "Price", "Rich", "Young", "White", "Green",
             "Brown", "Black", "Lane", "Ford", "Fields", "Day", "Moon", "Banks", "Rivers",
             "Woods", "Marsh", "Bishop", "Mason", "Carpenter", "Pope", "Frost", "Winter"]
STREETS = ["Larkspur Lane", "Birchwood Drive", "Old Mill Road", "Sycamore Court",
           "Harborview Terrace", "Juniper Street", "Wexford Avenue", "Cranberry Hill Road",
           "Foxglove Way", "Tamarack Circle", "Kestrel Boulevard", "Pemberly Street"]
CITIES = ["Fairhaven", "Millbrook", "Cedar Falls", "Riverton", "Ashland", "Glenwood",
          "Northgate", "Lakeside", "Stonebridge", "Elmhurst", "Westbrook", "Kingsport"]
COUNTIES = ["Harlow County", "Bracken County", "Tillamook County", "Wexford County",
            "Dunmore County", "Ashford County"]
HOSPITALS = ["Saint Brigid Medical Center", "Lakeshore Regional Hospital",
             "Northgate Community Hospital", "Mercy Vale Medical Center",
             "Riverbend General Hospital"]
CLINICS = ["Fairhaven Family Medicine", "Cedar Grove Cardiology", "Millbrook Neurology Clinic",
           "Harborview Orthopedics", "Westbrook Behavioral Health"]
PLANS = ["Bluehaven Health Plan", "Cornerstone Mutual", "Pinnacle Senior Advantage",
         "Everwell Insurance", "Granite State Health"]
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
          "September", "October", "November", "December"]
DRUGS = ["metformin", "lisinopril", "atorvastatin", "amlodipine", "levothyroxine",
         "gabapentin", "omeprazole", "furosemide", "warfarin", "sertraline", "apixaban",
         "metoprolol", "prednisone", "albuterol", "insulin glargine"]
EPONYMS = ["Parkinson's disease", "Hodgkin lymphoma", "Alzheimer's disease", "Crohn's disease",
           "Graves' disease", "Bell's palsy", "Cushing syndrome", "Lou Gehrig's disease",
           "Down syndrome", "Wilson's disease", "Addison's disease", "Barrett's esophagus",
           "Raynaud's phenomenon", "Meniere's disease", "Sjogren syndrome", "Hashimoto's thyroiditis",
           "Tourette syndrome", "Kaposi sarcoma", "Paget's disease", "Huntington's disease"]
SCORES = ["Parkinson's Disease Rating Scale", "Glasgow Coma Scale", "Apgar score",
          "Mini-Mental State Examination", "Braden Scale", "CHA2DS2-VASc score"]
STATES = ["OH", "PA", "MI", "WI", "NY"]

MARK = re.compile(r"\[\[([a-z_0-9]+)\|(.*?)\]\]|\{\{(.*?)\}\}", re.S)


def render(template):
    text_parts, ids, negs = [], [], []
    pos = 0
    out_len = 0
    for m in MARK.finditer(template):
        plain = template[pos:m.start()]
        text_parts.append(plain)
        out_len += len(plain)
        if m.group(1) is not None:
            cat, val = m.group(1), m.group(2)
            if cat not in CATEGORIES:
                raise ValueError("bad category " + cat)
            ids.append({"text": val, "category": cat, "start": out_len, "end": out_len + len(val)})
        else:
            val = m.group(3)
            negs.append({"text": val, "start": out_len, "end": out_len + len(val)})
        text_parts.append(val)
        out_len += len(val)
        pos = m.end()
    text_parts.append(template[pos:])
    text = "".join(text_parts)
    if "[[" in text or "{{" in text or "]]" in text or "}}" in text:
        raise ValueError("unparsed markup left in document")
    return text, ids, negs


def I(cat, val):
    return "[[%s|%s]]" % (cat, val)


def N(val):
    return "{{%s}}" % val


class B:
    """Tiny document builder: b.t(text), b.i(cat, text), b.n(text)."""
    def __init__(self):
        self.parts = []

    def t(self, s):
        self.parts.append(str(s))
        return self

    def i(self, cat, s):
        self.parts.append(I(cat, str(s)))
        return self

    def n(self, s):
        self.parts.append(N(str(s)))
        return self

    def text(self):
        return "".join(self.parts)


class Gen:
    def __init__(self, rng):
        self.r = rng

    def pick(self, seq):
        return self.r.choice(seq)

    def digits(self, n):
        return "".join(self.r.choice("0123456789") for _ in range(n))

    def letters(self, n):
        return "".join(self.r.choice("ABCDEFGHJKLMNPRSTUVWXYZ") for _ in range(n))

    def person(self, word_name=False):
        if word_name:
            f = self.pick(WORD_FIRST)
            l = self.pick(WORD_LAST) if self.r.random() < 0.6 else self.pick(LAST)
        else:
            f = self.pick(FIRST)
            l = self.pick(LAST) if self.r.random() < 0.7 else self.pick(WORD_LAST)
        return f, l

    def date(self, fmt=None):
        y = self.r.randint(1931, 2026)
        mo = self.r.randint(1, 12)
        d = self.r.randint(1, 28)
        fmt = fmt or self.pick(["mdy_slash", "iso", "long", "dmony", "mon_d", "mdy_dash", "dot", "ordinal", "short_mon"])
        if fmt == "mdy_slash":
            return "%d/%d/%d" % (mo, d, y) if self.r.random() < 0.5 else "%02d/%02d/%d" % (mo, d, y)
        if fmt == "iso":
            return "%d-%02d-%02d" % (y, mo, d)
        if fmt == "long":
            return "%s %d, %d" % (MONTHS[mo - 1], d, y)
        if fmt == "dmony":
            return "%d %s %d" % (d, MONTHS[mo - 1][:3], y)
        if fmt == "mon_d":
            return "%s %d" % (MONTHS[mo - 1], d)
        if fmt == "mdy_dash":
            return "%02d-%02d-%02d" % (mo, d, y % 100)
        if fmt == "dot":
            return "%d.%d.%02d" % (mo, d, y % 100)
        if fmt == "ordinal":
            suf = "th" if 10 <= d <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(d % 10, "th")
            return "the %d%s of %s" % (d, suf, MONTHS[mo - 1])
        if fmt == "short_mon":
            return "%s %d, %d" % (MONTHS[mo - 1][:3], d, y)
        raise ValueError(fmt)

    def phone(self):
        style = self.pick(["paren", "dash", "dot", "plain", "intl"])
        n = self.digits(2)
        if style == "paren":
            return "(%s) 555-01%s" % (self.digits(3), n)
        if style == "dash":
            return "%s-555-01%s" % (self.digits(3), n)
        if style == "dot":
            return "%s.555.01%s" % (self.digits(3), n)
        if style == "plain":
            return "%s55501%s" % (self.digits(3), n)
        return "+1 %s 555 01%s" % (self.digits(3), n)

    def zip(self):
        z = self.digits(5)
        return z + "-" + self.digits(4) if self.r.random() < 0.3 else z

    def ssn(self):
        a = str(self.r.randint(900, 999))
        sep = self.pick(["-", "", " "])
        return sep.join([a, self.digits(2), self.digits(4)])

    def email(self, f, l):
        dom = self.pick(["example.com", "example.org", "example.net", "mail.example.com"])
        style = self.pick(["dot", "under", "initial"])
        f2, l2 = re.sub(r"[^a-z]", "", f.lower()), re.sub(r"[^a-z]", "", l.lower())
        if style == "dot":
            return "%s.%s@%s" % (f2, l2, dom)
        if style == "under":
            return "%s_%s%s@%s" % (f2, l2, self.digits(2), dom)
        return "%s%s@%s" % (f2[0], l2, dom)

    def url(self):
        return self.pick([
            "https://portal.example.org/patients/%s" % self.digits(6),
            "www.example.com/records/" + self.letters(2).lower() + self.digits(4),
            "http://mychart.example.net/share/%s" % self.letters(6).lower(),
            "https://example.org/~%s" % self.pick(LAST).lower(),
        ])

    def ip(self):
        base = self.pick(["192.0.2.", "198.51.100.", "203.0.113."])
        return base + str(self.r.randint(1, 254))

    def mrn(self):
        return self.pick([self.digits(7), "%s-%s" % (self.digits(3), self.digits(4)),
                          self.letters(1) + self.digits(8)])

    def plate(self):
        return self.pick(["%s%s%s %s" % (self.digits(1), self.letters(3), self.digits(1), self.digits(2)),
                          "%s-%s" % (self.letters(3), self.digits(4)),
                          "%s %s" % (self.digits(3), self.letters(3)),
                          "%s%s" % (self.letters(2), self.digits(5))])

    def vin(self):
        return "".join(self.r.choice("ABCDEFGHJKLMNPRSTUVWXYZ0123456789") for _ in range(17))

    def street(self):
        return "%d %s" % (self.r.randint(10, 9899), self.pick(STREETS))


def age_piece(b, age):
    if age > 89:
        b.i("age_over_89", str(age))
    else:
        b.t(str(age))


def build_docs(g):
    r = g.r
    docs = []

    def add(dtype, b, messy=False):
        docs.append({"type": dtype, "template": b.text() if isinstance(b, B) else b, "messy": messy})

    # ---------- Discharge summaries (7) ----------
    for k in range(7):
        f, l = g.person(k in (1, 3, 5))
        df, dl = g.person(k in (2, 6))
        age = r.randint(90, 101) if k in (0, 2, 4, 6) else r.randint(45, 88)
        b = B()
        b.t(g.pick(HOSPITALS).upper() + "\nDISCHARGE SUMMARY\n\nPatient: ").i("name", l + ", " + f)
        b.t("        MRN: ").i("mrn", g.mrn()).t("\nDOB: ").i("date", g.date()).t("        Age: ")
        age_piece(b, age)
        b.t("   Sex: " + g.pick(["F", "M"]) + "\nAddress: ").i("geographic", g.street())
        b.t(", ").i("geographic", g.pick(CITIES)).t(", ").i("geographic", g.pick(COUNTIES))
        b.t(", " + g.pick(STATES) + " ").i("geographic", g.zip())
        b.t("\nPhone: ").i("telephone", g.phone()).t("     Health plan ID: ").i("health_plan_id", g.letters(3) + g.digits(9))
        b.t("\nAdmission: ").i("date", g.date()).t("     Discharge: ").i("date", g.date())
        b.t("\nAttending: ").i("name", "Dr. " + df + " " + dl).t("\n\n")
        b.t("CHIEF COMPLAINT: " + g.pick(["Shortness of breath", "Chest pain", "Worsening confusion", "Fall at home", "Abdominal pain"]) + ".\n\n")
        b.t("HISTORY: ").i("name", f).t(" is a ")
        age_piece(b, age)
        b.t("-year-old with a history of ").n(g.pick(EPONYMS)).t(", hypertension and type 2 diabetes, admitted after %d days of symptoms. Home medications include " % r.randint(2, 5))
        b.n(g.pick(DRUGS)).t(" and ").n(g.pick(DRUGS)).t(". The patient lives with a spouse in a single-story home.\n\n")
        b.t("HOSPITAL COURSE: Treated with IV diuretics and monitored on telemetry. ").n(g.pick(SCORES))
        b.t(" documented on day 1. Cardiology was consulted; ").n("echo").t(" showed EF %d%%. Condition improved and " % r.randint(30, 60))
        b.i("name", f).t(" was ambulating independently by discharge.\n\n")
        b.t("DISCHARGE MEDICATIONS: ").n(g.pick(DRUGS)).t(" %d mg daily; " % r.choice([10, 20, 25, 40])).n(g.pick(DRUGS)).t(" daily.\n\n")
        b.t("FOLLOW-UP: See ").i("name", "Dr. " + dl).t(" in clinic on ").i("date", g.date("mon_d"))
        b.t(". Records available at ").i("url", g.url()).t(". Questions: call ").i("telephone", g.phone())
        b.t(" or fax records to ").i("fax", g.phone()).t(".\nDictated by ").i("name", df + " " + dl + ", MD")
        b.t(" on ").i("date", g.date()).t(". Transcribed from workstation ").i("ip_address", g.ip()).t(".\n")
        if k == 3:
            b.t("Patient portal username: ").i("other_unique_id", f.lower() + "." + re.sub("[^a-z]", "", l.lower()) + g.digits(3)).t("\n")
        if k == 5:
            b.t("Emergency contact: ").i("name", g.person()[0] + " " + g.person()[1]).t(" (").i("telephone", g.phone())
            b.t("). Patient's car in garage B, plate ").i("vehicle_id", g.plate()).t(".\n")
        if k == 3:
            b.t("Biometric: palm-vein template ").i("biometric_id", "PVT-" + g.digits(7)).t(" enrolled at registration.\n")
        add("discharge_summary", b)

    # ---------- Progress notes (7) ----------
    for k in range(7):
        f, l = g.person(k in (0, 2, 4))
        nf, nl = g.person(k == 6)
        b = B()
        b.t("PROGRESS NOTE\nDate of service: ").i("date", g.date()).t("   Time: %d:%s\n" % (r.randint(7, 16), r.choice(["00", "15", "30", "45"])))
        b.t("Patient: ").i("name", f + " " + l).t("   MRN ").i("mrn", g.mrn()).t("   DOB ").i("date", g.date()).t("\n\n")
        b.t("S: ").i("name", f).t(" reports " + ("improved" if k % 2 else "continued") + " fatigue over the past %d weeks. " % r.randint(2, 6))
        b.n("Denies").t(" fever or chills. Symptoms are worse in the mornings. Takes ").n(g.pick(DRUGS)).t(" as prescribed.\n")
        b.t("O: BP %d/%d, HR %d, T 98.%d F. Lungs clear. " % (r.randint(110, 150), r.randint(65, 95), r.randint(60, 95), r.randint(0, 9)))
        b.n("Will").t(" recheck labs.\nA: ").n(g.pick(EPONYMS)).t(" - stable. Hypertension - controlled.\n")
        b.t("P: Continue current regimen. Return ").i("date", g.date("mon_d")).t(". Patient asked to upload home readings to ").i("url", g.url()).t(".\n")
        if k in (0, 3, 5):
            b.t("Nurse: ").i("name", nf + " " + nl + ", RN").t(". Callback number ").i("telephone", g.phone()).t(".\n")
        if k == 1:
            b.t("Patient mentioned her daughter ").i("name", "April").t(" will drive her; the next visit is in ").n("May").t(".\n")
            b.t("Patient SSN ").i("ssn", g.ssn()).t(" confirmed for billing.\n")
        if k == 2:
            b.t("Social history: retired ").n(g.pick(["baker", "teacher", "carpenter", "park ranger"]))
            b.t("; volunteers at the community garden in ").i("geographic", g.pick(CITIES)).t(".\n")
        if k == 3:
            b.t("Identification: full-face photograph ").i("photo_reference", "patient_face_" + g.digits(4) + ".jpg")
            b.t(" attached to chart; retinal scan ID ").i("biometric_id", "RS" + g.digits(6)).t(".\n")
        if k == 4:
            b.t("Patient email: ").i("email", g.email(f, l)).t(". Signed electronically by ").i("name", nf + " " + nl).t(".\n")
        if k == 5:
            b.t("Hearing aid serial number ").i("device_id", "HA" + g.digits(8)).t(" noted. Driver's license ")
            b.i("license_number", g.letters(1) + g.digits(7)).t(" copied for ID.\n")
        if k == 6:
            b.t("Interpreter ID ").i("other_unique_id", "INT-" + g.digits(5)).t(" used for the visit. Account #: ").i("account_number", g.digits(10)).t(".\n")
        add("progress_note", b)

    # ---------- Referral letters (6) ----------
    for k in range(6):
        f, l = g.person(k in (1, 4))
        rf, rl = g.person(False)
        sf, sl = g.person(False)
        age = r.randint(91, 99) if k == 5 else r.randint(40, 88)
        b = B()
        # Letterhead address of the clinic is an organization address, not PHI; left unlabeled on purpose.
        b.t(g.pick(CLINICS) + "\n" + g.street() + "\n" + g.pick(CITIES) + ", " + g.pick(STATES) + "\n\n")
        b.i("date", g.date("long")).t("\n\n").i("name", "Dr. " + sf + " " + sl).t("\n" + g.pick(HOSPITALS) + "\n\n")
        b.t("Re: ").i("name", f + " " + l).t(", DOB ").i("date", g.date()).t(", MRN ").i("mrn", g.mrn()).t("\n\n")
        b.t("Dear ").i("name", "Dr. " + sl).t(",\n\nThank you for seeing ").i("name", f + " " + l).t(", a ")
        age_piece(b, age)
        b.t("-year-old patient of mine, for evaluation of " + g.pick(["tremor", "recurrent syncope", "chronic cough", "memory changes"]) + ". ")
        b.n(g.pick(EPONYMS)).t(" was considered but is less likely. Current medications: ").n(g.pick(DRUGS)).t(", ").n(g.pick(DRUGS)).t(".\n\n")
        b.i("name", f).t(" can be reached at ").i("telephone", g.phone()).t(" or ").i("email", g.email(f, l))
        b.t(". Please send your consultation note by fax to ").i("fax", g.phone()).t(".\n\nSincerely,\n")
        b.i("name", rf + " " + rl + ", MD").t("\nLicense No. ").i("license_number", g.pick(["MD", "OH", "PA"]) + g.digits(6))
        b.t("\nNPI ").i("other_unique_id", "1" + g.digits(9)).t("\n")
        if k == 1:
            b.t("Guarantor SSN: ").i("ssn", g.ssn()).t(".\n")
        if k == 2:
            b.t("cc: ").i("name", g.person(True)[0] + " " + g.person()[1]).t(", case manager\n")
        if k == 3:
            b.t("Death certificate number ").i("license_number", "DC-" + g.digits(7)).t(" pending. Birth certificate no. ")
            b.i("license_number", g.digits(3) + "-" + g.digits(2) + "-" + g.digits(5)).t(" on file.\n")
        add("referral_letter", b)

    # ---------- Lab reports (6) ----------
    for k in range(6):
        f, l = g.person(k in (0, 3))
        of, ol = g.person(k == 5)
        b = B()
        b.t(g.pick(HOSPITALS) + " - LABORATORY REPORT\nPatient Name: ").i("name", l.upper() + ", " + f.upper())
        b.t("\nMedical Record #: ").i("mrn", g.mrn()).t("\nSpecimen collected: ").i("date", g.date())
        b.t(" %d:%s\nReported: " % (r.randint(5, 11), r.choice(["05", "20", "42"]))).i("date", g.date())
        b.t("\nOrdering provider: ").i("name", of + " " + ol + ", MD").t("\nAccession #: ").i("other_unique_id", g.letters(2) + g.digits(8)).t("\n\n")
        b.t("Test                  Result      Units      Reference\n")
        b.t("Glucose               %-3d         mg/dL      70-99\n" % r.randint(70, 180))
        b.t("Creatinine            0.%-2d        mg/dL      0.6-1.3\n" % r.randint(7, 14))
        b.t("Hemoglobin A1c        %d.%d         %%          <5.7\n" % (r.randint(5, 9), r.randint(0, 9)))
        b.t("TSH                   %d.%d         mIU/L      0.4-4.5\n\n" % (r.randint(1, 4), r.randint(0, 9)))
        b.t("Comments: ").n("Specimen").t(" slightly hemolyzed. Analyzer ").i("device_id", "SN-" + g.letters(2) + g.digits(6))
        b.t(". Results released to patient portal; login from ").i("ip_address", g.ip()).t(".\nLab director license ")
        b.i("license_number", "CLD-" + g.digits(5)).t(".\n")
        if k in (1, 4):
            b.t("Copy to patient at ").i("geographic", g.street()).t(", ").i("geographic", g.pick(CITIES)).t(" ").i("geographic", g.zip()).t(".\n")
        if k == 0:
            b.t("Facial photograph ").i("photo_reference", "front_facing_photo_" + g.digits(3) + ".jpg")
            b.t(" used for the ID badge. Unique tattoo on left forearm noted as identifying characteristic, ref ").i("other_unique_id", "TAT-" + g.digits(4)).t(".\n")
        if k == 2:
            b.t("Patient DOB ").i("date", g.date("dot")).t("; age ").i("age_over_89", str(r.randint(90, 98))).t(".\n")
        if k == 4:
            b.t("Patient uploaded a selfie (full-face photo) to ").i("url", g.url()).t("; image file ").i("photo_reference", "selfie_front_" + g.digits(3) + ".heic").t(".\n")
        add("lab_report", b)

    # ---------- Insurance claim letters (6) ----------
    for k in range(6):
        f, l = g.person(k in (2, 4))
        b = B()
        b.t(g.pick(PLANS) + "\nClaims Department\n\n").i("date", g.date("long")).t("\n\n")
        b.i("name", f + " " + l).t("\n").i("geographic", g.street()).t("\n").i("geographic", g.pick(CITIES))
        b.t(", " + g.pick(STATES) + " ").i("geographic", g.zip()).t("\n\n")
        b.t("Member ID: ").i("health_plan_id", g.letters(1) + g.digits(10)).t("\nGroup number: ").i("health_plan_id", "GRP-" + g.digits(6))
        b.t("\nClaim number: ").i("account_number", "CLM" + g.digits(9)).t("\nDate of service: ").i("date", g.date()).t("\n\n")
        b.t("Dear ").i("name", f).t(",\n\nWe received a claim for services on the date above. The claim was ")
        b.t(g.pick(["processed", "partially approved", "denied pending additional information"]) + ". Amount billed: $%d.%s.\n" % (r.randint(100, 4000), g.digits(2)))
        if k in (0, 3):
            b.t("Please verify your Social Security number, ").i("ssn", g.ssn()).t(", on file with our office.\n")
        if k in (1, 4):
            b.t("Payment will be deposited to account number ").i("account_number", g.digits(11)).t(" at your bank.\n")
        if k == 1:
            b.t("Voice print ID ").i("biometric_id", "VOICE-" + g.digits(5)).t(" on file. Study participant code ").i("other_unique_id", "SUBJ-" + g.digits(4)).t(".\n")
        if k == 2:
            b.t("The ambulance transport (vehicle unit ").i("vehicle_id", "AMB-" + g.digits(3)).t(", VIN ").i("vehicle_id", g.vin()).t(") was reviewed under your policy.\n")
        if k == 4:
            b.t("Professional certificate ").i("license_number", "CERT-" + g.letters(2) + g.digits(5)).t("; medical device implant serial ")
            b.i("device_id", "IMP" + g.digits(9)).t("; pacemaker remote monitor ID ").i("device_id", "PM-" + g.letters(4) + g.digits(4)).t(".\n")
        if k == 5:
            b.t("Our records list you as ").i("age_over_89", str(r.randint(90, 102))).t(" years old and eligible for the senior plan. Subscriber SSN: ").i("ssn", g.ssn()).t(".\n")
        b.t("\nIf you have questions, call member services at ").i("telephone", g.phone()).t(", fax documents to ").i("fax", g.phone())
        b.t(", or visit ").i("url", g.url()).t(". You may also email ").i("email", "claims" + g.digits(2) + "@example.com").t(".\n\nSincerely,\n")
        b.i("name", g.person()[0] + " " + g.person()[1]).t("\nClaims Examiner\n")
        add("insurance_claim_letter", b)

    # ---------- Therapy notes (5) ----------
    for k in range(5):
        f, l = g.person(k in (0, 2, 4))
        tf, tl = g.person(False)
        b = B()
        b.t("PSYCHOTHERAPY PROGRESS NOTE (session %d)\nClient: " % r.randint(3, 30)).i("name", f + " " + l)
        b.t("    Date: ").i("date", g.date()).t("    Therapist: ").i("name", tf + " " + tl + ", LCSW").t("\n\n")
        b.i("name", f).t(" arrived on time and appeared " + g.pick(["anxious", "calm", "tearful", "tired"]) + ". Discussed conflict with ")
        b.i("name", g.person(k == 1)[0]).t(", a sibling, and stress related to caregiving for an aging parent. ").i("name", f)
        b.t(" described feeling ").n("hope").t("ful about returning to work. Practiced grounding techniques.\n")
        if k == 0:
            b.t("Client said, \"").n("Will").t(" I ever feel normal again?\" and later noted that her brother ").i("name", "Will").t(" had called twice.\n")
        if k == 1:
            b.t("Client brought a ").n("rose").t(" from her garden and spoke about her late grandmother ").i("name", "Rose").t(".\n")
            b.t("Client's vehicle license plate ").i("vehicle_id", g.plate()).t(" registered for the parking permit.\n")
        if k == 2:
            b.t("Client works as a ").n("baker").t(" and mentioned her supervisor, ").i("name", "Mr. Baker").t(", has been supportive. Mood improved since ").n("May").t(".\n")
        if k == 3:
            b.t("Session conducted by telehealth; client connected from IP ").i("ip_address", g.ip()).t(". Client's license photo ID number ")
            b.i("license_number", g.letters(1) + g.digits(8)).t(" verified at intake.\n")
        if k == 4:
            b.t("Client is ").i("age_over_89", str(r.randint(90, 97))).t(" years old and lives alone at ").i("geographic", g.street())
            b.t(" in ").i("geographic", g.pick(CITIES)).t(". Voiceprint authentication ID ").i("biometric_id", "VP-" + g.digits(6)).t(" used for phone check-ins.\n")
        b.t("Plan: weekly sessions; next appointment ").i("date", g.date("mon_d")).t(". Contact: ").i("telephone", g.phone()).t(".\n")
        add("therapy_note", b)

    # ---------- Messy OCR-like (4) ----------
    f, l = g.person(True)
    b = B()
    b.t("5T BR1GID MED1CAL CENTER - DlSCHARGE 5UMMARY\nPatlent: ").i("name", f + " " + l).t("    MRN: ").i("mrn", g.mrn())
    b.t("\nD0B: ").i("date", g.date("mdy_slash")).t("     Adm1t: ").i("date", g.date("mdy_slash"))
    b.t("\nAddr: ").i("geographic", g.street()).t("  ").i("geographic", g.pick(CITIES)).t(" ").i("geographic", g.zip())
    b.t("\nTe1: ").i("telephone", g.phone()).t("   Fax; ").i("fax", g.phone()).t("\nDx: ").n("Parkinson's disease")
    b.t(", CHF. Meds: ").n("furosemide").t(", ").n("metoprolol").t(".\nPt is ").i("age_over_89", str(r.randint(90, 99)))
    b.t(" y/o, d1scharged ").i("date", g.date("mdy_slash")).t(" to home w1th daughter ").i("name", g.person(True)[0])
    b.t(".\nF/u w1th ").i("name", "Dr. " + g.person()[0] + " " + g.person()[1]).t(" . Emaii: ").i("email", g.email(f, l)).t("\n")
    add("ocr_messy", b, messy=True)

    f, l = g.person(False)
    b = B()
    b.t("LAB  REP0RT   |  " + g.pick(HOSPITALS) + "\nNAME ").i("name", l.upper() + " " + f.upper()).t("   REC0RD ").i("mrn", g.mrn())
    b.t("\nC0LLECTED ").i("date", g.date("mdy_dash")).t("    D0B ").i("date", g.date("mdy_dash"))
    b.t("\nGLUC0SE   1 4 2   mg/dL      CREAT 1.1\nANALYZER SER1AL ").i("device_id", g.letters(3) + g.digits(7))
    b.t("\nP H 0 T 0   0 N   F 1 L E :  ").i("photo_reference", "full-face photo IMG_" + g.digits(4) + ".jpg").t("\n")
    add("ocr_messy", b, messy=True)

    f, l = g.person(True)
    b = B()
    b.t("Referral  -  " + g.pick(CLINICS) + "\n").i("date", g.date("long")).t("\nRe : ").i("name", f + " " + l)
    b.t(" , born ").i("date", g.date("dmony")).t("\nSSN ").i("ssn", g.ssn()).t("    Member ").i("health_plan_id", g.letters(2) + g.digits(8))
    b.t("\nPlease  evaluate  for  ").n("Crohn's disease").t("  vs  IBS .  Pt  takes  ").n("omeprazole").t(" .\nReach  pt  at  ")
    b.i("telephone", g.phone()).t("  or  ").i("email", g.email(f, l)).t("\nFingerprint  template  ref  ")
    b.i("biometric_id", "FP-" + g.letters(2) + g.digits(5)).t("  on  file  for  identity  check .\n")
    add("ocr_messy", b, messy=True)

    f, l = g.person(False)
    b = B()
    b.t("INSURANCE CLAIM  ~  " + g.pick(PLANS) + "\nClaimant : ").i("name", f + " " + l).t("\nAddress : ")
    b.i("geographic", g.street()).t(" , ").i("geographic", g.pick(CITIES)).t(" , ").i("geographic", g.zip())
    b.t("\nAccident date : ").i("date", g.date()).t("   Vehicle plate : ").i("vehicle_id", g.plate())
    b.t("\nPhoto of claimant's face attached : ").i("photo_reference", "face_photo_" + g.digits(3) + ".png")
    b.t("\nAccount no . ").i("account_number", g.digits(9)).t("   Claim submitted from ").i("ip_address", g.ip())
    b.t("\nAdjuster : ").i("name", g.person()[0] + " " + g.person()[1]).t("   Tel ").i("telephone", g.phone()).t("\n")
    add("ocr_messy", b, messy=True)
    return docs


def ocr_noise(text, ids, negs, rng):
    """Insert OCR artifacts (double spaces, line breaks) in plain regions only."""
    spans = [(s["start"], s["end"]) for s in ids + negs]

    def inside(i):
        return any(a <= i < b for a, b in spans)

    out, mapping = [], []
    for i, ch in enumerate(text):
        mapping.append(len(out))
        out.append(ch)
        if ch == " " and not inside(i) and not inside(i + 1) and rng.random() < 0.12:
            out.append(" ")
        if ch == " " and not inside(i) and rng.random() < 0.04:
            out.append("\n")
    mapping.append(len(out))
    new_text = "".join(out)

    def fix(lst):
        res = []
        for s in lst:
            ns = dict(s)
            ns["start"] = mapping[s["start"]]
            ns["end"] = mapping[s["end"]]
            res.append(ns)
        return res
    return new_text, fix(ids), fix(negs)


def main():
    rng = random.Random(SEED)
    g = Gen(rng)
    docs = build_docs(g)
    docs_dir = os.path.join(DATA, "docs")
    truth_dir = os.path.join(DATA, "truth")
    os.makedirs(docs_dir, exist_ok=True)
    os.makedirs(truth_dir, exist_ok=True)
    manifest = []
    cat_counts = dict((c, 0) for c in CATEGORIES)
    neg_total = 0
    for n, d in enumerate(docs, 1):
        doc_id = "doc_%02d" % n
        text, ids, negs = render(d["template"])
        if d["messy"]:
            text, ids, negs = ocr_noise(text, ids, negs, rng)
        for s in ids + negs:
            assert text[s["start"]:s["end"]] == s["text"], (doc_id, s)
        for ng in negs:
            for s in ids:
                assert ng["end"] <= s["start"] or ng["start"] >= s["end"], (doc_id, ng, s)
        for s in ids:
            cat_counts[s["category"]] += 1
        # Label every occurrence of each negative term (whole-word, not overlapping an identifier
        # or another negative), so repeated drug names etc. are all counted.
        taken = [(s["start"], s["end"]) for s in ids + negs]
        for term in sorted(set(n["text"] for n in negs)):
            for m in re.finditer(r"(?<!\w)" + re.escape(term) + r"(?!\w)", text):
                a, b = m.start(), m.end()
                if any(not (b <= x or a >= y) for x, y in taken):
                    continue
                negs.append({"text": term, "start": a, "end": b})
                taken.append((a, b))
        negs.sort(key=lambda n: n["start"])
        neg_total += len(negs)
        with open(os.path.join(docs_dir, doc_id + ".txt"), "w", encoding="utf-8") as fh:
            fh.write(text)
        truth = {"doc_id": doc_id, "type": d["type"], "synthetic": True,
                 "identifiers": ids, "negatives_not_phi": negs}
        with open(os.path.join(truth_dir, doc_id + ".json"), "w", encoding="utf-8") as fh:
            json.dump(truth, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        manifest.append({"doc_id": doc_id, "type": d["type"], "identifiers": len(ids), "negatives": len(negs)})
    summary = {"synthetic": True, "seed": SEED, "documents": len(docs),
               "identifiers_total": sum(cat_counts.values()),
               "identifiers_per_category": cat_counts, "negatives_total": neg_total,
               "safe_harbor_mapping": SAFE_HARBOR, "docs": manifest}
    with open(os.path.join(DATA, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    print(json.dumps(dict((k, summary[k]) for k in ["documents", "identifiers_total", "identifiers_per_category", "negatives_total"]), indent=2))


if __name__ == "__main__":
    main()
