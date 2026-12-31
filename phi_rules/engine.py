"""Deterministic PHI rules engine for HIPAA Safe Harbor identifiers.

Python standard library only. Same input always gives the same output.

    from phi_rules import find_phi
    spans = find_phi(text)   # [{"start", "end", "text", "category", "rule"}, ...]

Each recognizer is a small function that returns candidate spans. Context words
("MRN:", "Serial #", "DOB", "Dr.", "Patient:") are used both to find identifiers
and to decide what is NOT an identifier. Keywords are OCR-tolerant (0/o, 1/l/i, 5/s).

Name lists: US Census 1990 first names, US Census 2010 surnames (top 50,000),
and SCOWL common English words (size 35) to tell names from ordinary words.
"""
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    with open(os.path.join(HERE, "lists", name), encoding="utf-8") as fh:
        return frozenset(line.strip() for line in fh if line.strip())


FIRST_NAMES = _load("first_names.txt")
SURNAMES = _load("surnames.txt")
COMMON_WORDS = _load("common_words.txt")

# Category priority when overlapping spans are merged (lower wins).
PRIORITY = [
    "ssn", "email", "url", "ip_address", "photo_reference", "biometric_id", "mrn", "health_plan_id",
    "account_number", "license_number", "vehicle_id", "device_id", "fax", "telephone",
    "age_over_89", "date", "geographic", "name", "other_unique_id",
]
_PRI = {c: i for i, c in enumerate(PRIORITY)}

_OCR = {"o": "[o0]", "i": "[il1|]", "l": "[l1i|]", "s": "[s5]", "b": "[b8]"}


def ocr(word):
    """Regex for a keyword that tolerates common OCR swaps and extra spaces."""
    out = []
    for ch in word:
        lc = ch.lower()
        if lc in _OCR:
            out.append(_OCR[lc])
        elif ch == " ":
            out.append(r"[\s_-]*")
        elif ch == "-":
            out.append(r"[\s-]?")
        elif ch.isalpha():
            out.append(re.escape(ch))
        else:
            out.append(re.escape(ch))
    return "".join(out)


def _span(text, s, e, category, rule):
    return {"start": s, "end": e, "text": text[s:e], "category": category, "rule": rule}


# ------------------------------------------------------------------ simple patterns

EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
TLDS = r"(?:com|org|net|edu|gov|io|us|info|health|biz|co|me|app|care|med)"
URL_RE = re.compile(
    r"(?:\b(?:https?|ftp)://|\bwww\.)[^\s<>\"'()\[\]]+"
    r"|(?<![@\w.-])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\." + TLDS + r"(?:/[^\s<>\"'()\[\]]*)?(?![\w@])"
)
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.]*\d)")
IPV6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")


def _trim_trailing_punct(text, s, e):
    while e > s and text[e - 1] in ".,;:!?)]}'\"":
        e -= 1
    return e


def find_emails(text):
    return [_span(text, m.start(), m.end(), "email", "email") for m in EMAIL_RE.finditer(text)]


def find_urls(text):
    out = []
    for m in URL_RE.finditer(text):
        e = _trim_trailing_punct(text, m.start(), m.end())
        frag = text[m.start():e]
        if "@" in frag or re.fullmatch(r"[\d.]+", frag):
            continue
        # bare domains need a path or a www/known-site shape to avoid "Dr.Smith" style tokens
        if not re.match(r"(?i)(https?|ftp)://|www\.", frag) and "/" not in frag and frag.count(".") < 1:
            continue
        out.append(_span(text, m.start(), e, "url", "url"))
    return out


def find_ips(text):
    out = [_span(text, m.start(), m.end(), "ip_address", "ipv4") for m in IPV4_RE.finditer(text)]
    for m in IPV6_RE.finditer(text):
        frag = m.group(0)
        if frag.count(":") < 3 and "::" not in frag:  # times like 10:45:30
            continue
        if len(re.sub(r"[^0-9A-Fa-f]", "", frag)) < 4 or ":::" in frag:
            continue
        out.append(_span(text, m.start(), m.end(), "ip_address", "ipv6"))
    return out


SSN_RE = re.compile(r"(?<![\w-])(?!000|666|9\d\d-?00)\d{3}([- ])\d{2}\1\d{4}(?![\w-])")
SSN_CTX_RE = re.compile(r"(?i)\b(?:" + ocr("ssn") + r"|" + ocr("ss#") + r"|" + ocr("social security") +
                        r")(?:[\s.]*(?:n[o0]\.?|number|num|#))?[\s:#.;,=-]{0,8}(\d{3}[- ]?\d{2}[- ]?\d{4})(?![\w-])")


def find_ssns(text):
    out = [_span(text, m.start(), m.end(), "ssn", "ssn") for m in SSN_RE.finditer(text)]
    out += [_span(text, m.start(1), m.end(1), "ssn", "ssn_ctx") for m in SSN_CTX_RE.finditer(text)]
    return out


# ------------------------------------------------------------------ phones

PHONE_RE = re.compile(
    r"(?<![\w+/.-])(?:\+?1[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-]?)\d{3}[\s.-]?\d{4}"
    r"(?:\s*(?:x|ext\.?|extension)\s*\d{1,5})?(?![\w/-]|\.\d)"
)
INTL_PHONE_RE = re.compile(r"(?<![\w+])\+(?!1[\s.(-]?\d{3}[\s.)-]*\d{3}[\s.-]?\d{4}\b)[2-9]\d{0,2}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?![\w-])")
LOCAL_PHONE_RE = re.compile(r"(?i)\b(?:phone|tel|telephone|cell|mobile|call|fax|pager|ext)\b[\s:.#]{0,4}(\d{3}[-.]\d{4})(?![\w-])")
FAX_WORD_RE = re.compile(r"(?i)\bf[a@]x\b|\bfacsimile\b")
PHONE_WORD_RE = re.compile(r"(?i)\b(?:ph(?:one)?|t[e3][l1i]|telephone|cell|mobile|call|reached|contact|pager|home|work)\b")


def _phone_category(text, start):
    line_start = text.rfind("\n", 0, start) + 1
    window = text[max(line_start, start - 40):start]
    fax = [m.end() for m in FAX_WORD_RE.finditer(window)]
    ph = [m.end() for m in PHONE_WORD_RE.finditer(window)]
    if fax and (not ph or max(fax) > max(ph)):
        return "fax"
    return "telephone"


def find_phones(text):
    out = []
    for rx, rule in ((PHONE_RE, "phone_nanp"), (INTL_PHONE_RE, "phone_intl")):
        for m in rx.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if len(digits) < 10:
                continue
            out.append(_span(text, m.start(), m.end(), _phone_category(text, m.start()), rule))
    for m in LOCAL_PHONE_RE.finditer(text):
        out.append(_span(text, m.start(1), m.end(1), _phone_category(text, m.start(1)), "phone_local"))
    return out


# ------------------------------------------------------------------ dates

MONTH = (r"(?:January|February|March|April|May|June|July|August|September|October|November|December|"
         r"Sept\.?|Jan\.?|Feb\.?|Mar\.?|Apr\.?|Jun\.?|Jul\.?|Aug\.?|Sep\.?|Oct\.?|Nov\.?|Dec\.?)(?![a-z])")
DAYN = r"(?:3[01]|[12]\d|0?[1-9])"
ORD = r"(?:st|nd|rd|th)?"
YEAR = r"(?:\d{4}|'\d{2})"
DATE_PATTERNS = [
    ("month_day_year", re.compile(r"(?i)\b" + MONTH + r"\s+" + DAYN + ORD + r"(?:,?\s+" + YEAR + r")?(?![\d:])")),
    ("day_month_year", re.compile(r"(?i)\b(?:the\s+)?" + DAYN + ORD + r"(?:\s+of)?\s+" + MONTH + r"(?:,?\s+" + YEAR + r")?(?!\w)")),
    ("month_year", re.compile(r"(?i)\b" + MONTH + r",?\s+\d{4}\b")),
    ("numeric_dmy", re.compile(r"(?<![\d./-])(\d{1,2})([/.-])(\d{1,2})\2(\d{4}|\d{2})(?![\d/-]|\.\d)")),
    ("iso", re.compile(r"(?<![\d./-])(\d{4})([/.-])(\d{1,2})\2(\d{1,2})(?![\d/-]|\.\d)")),
    ("numeric_md_ctx", re.compile(r"(?i)(?:\b(?:on|dob|d[o0]b|date|dated|seen|visit|admit\w*|discharg\w*|since|until|from|to)\b[\s:]{0,3})(\d{1,2})/(\d{1,2})(?![\d/])")),
]
_MONTH_WORD = re.compile(r"(?i)" + MONTH)


def _month_ok(s):
    m = _MONTH_WORD.search(s)
    if not m:
        return True
    w = m.group(0).rstrip(".")
    return w[0].isupper()  # "may"/"march" in lower case are verbs


def find_dates(text):
    out = []
    for rule, rx in DATE_PATTERNS:
        for m in rx.finditer(text):
            s, e = m.start(), m.end()
            frag = m.group(0)
            if rule in ("month_day_year", "day_month_year", "month_year"):
                if not _month_ok(frag):
                    continue
                if rule == "day_month_year" and re.match(r"(?i)the\s", frag) is None and re.match(r"\d", frag):
                    pass
            elif rule == "numeric_dmy":
                a, b = int(m.group(1)), int(m.group(3))
                if not (1 <= a <= 31 and 1 <= b <= 31 and (a <= 12 or b <= 12)):
                    continue
                if m.group(2) == "." and len(m.group(4)) == 2 and a > 12 and b > 12:
                    continue
            elif rule == "iso":
                if not (1 <= int(m.group(3)) <= 12 and 1 <= int(m.group(4)) <= 31):
                    continue
            elif rule == "numeric_md_ctx":
                a, b = int(m.group(1)), int(m.group(2))
                if not (1 <= a <= 12 and 1 <= b <= 31):
                    continue
                s, e = m.start(1), m.end(2)
            out.append(_span(text, s, e, "date", rule))
    return out


# ------------------------------------------------------------------ ages over 89

AGE_PATTERNS = [
    re.compile(r"(?i)\b(?:age[d]?|a[g9]e)\b\s*[:=]?\s*(\d{2,3})\b"),
    re.compile(r"(?i)\b(\d{2,3})\s*-?\s*(?:years?|yrs?|y/o|y\.o\.?|yo)(?!\w)(?:[\s-]*old)?"),
    re.compile(r"(?i)\b(\d{2,3})\s*-\s*year\s*-\s*old\b"),
    re.compile(r"(?i)\b(?:in\s+(?:his|her|their)\s+(?:early\s+|mid\s+|late\s+)?)((?:9\d|1[01]\d)'?s)\b"),
]


def find_ages(text):
    out = []
    for rx in AGE_PATTERNS:
        for m in rx.finditer(text):
            n = int(re.sub(r"\D", "", m.group(1)))
            if 90 <= n <= 125:
                out.append(_span(text, m.start(1), m.end(1), "age_over_89", "age"))
    return out


# ------------------------------------------------------------------ geography

STATES = ("AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY "
          "NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY PR GU VI").split()
STATE_NAMES = ("Alabama|Alaska|Arizona|Arkansas|California|Colorado|Connecticut|Delaware|Florida|Georgia|Hawaii|"
               "Idaho|Illinois|Indiana|Iowa|Kansas|Kentucky|Louisiana|Maine|Maryland|Massachusetts|Michigan|"
               "Minnesota|Mississippi|Missouri|Montana|Nebraska|Nevada|New Hampshire|New Jersey|New Mexico|"
               "New York|North Carolina|North Dakota|Ohio|Oklahoma|Oregon|Pennsylvania|Rhode Island|"
               "South Carolina|South Dakota|Tennessee|Texas|Utah|Vermont|Virginia|Washington|West Virginia|"
               "Wisconsin|Wyoming")
STATE_RE = r"(?:" + "|".join(STATES) + r")"
SUFFIX = (r"(?:Street|St|Road|Rd|Avenue|Ave|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Terrace|Ter|Place|Pl|"
          r"Circle|Cir|Parkway|Pkwy|Highway|Hwy|Trail|Trl|Square|Sq|Loop|Row|Run|Path|Pike|Alley|Crescent|"
          r"Close|Plaza|Point|Pt|Ridge|Heights|Hts|Crossing|Xing|Bend|Cove|Glen|Grove|Hollow|Landing|Manor|"
          r"Meadow|Meadows|Park|Pass|Spur|Station|Turnpike|View|Village|Walk|Expressway|Fwy|Freeway)")
STREET_WORD = r"(?:[A-Z][a-zA-Z'-]+|\d+(?:st|nd|rd|th))"
ADDRESS_RE = re.compile(
    r"\b\d{1,6}[A-Za-z]?[ \t]+(?:(?:N|S|E|W|NE|NW|SE|SW|North|South|East|West)\.?[ \t]+)?"
    r"(?:" + STREET_WORD + r"[ \t]+){0,3}" + STREET_WORD + r"[ \t]+" + SUFFIX + r"\b\.?"
    r"(?:\s+(?:N|S|E|W|NE|NW|SE|SW)\b\.?)?"
    r"(?:,?\s+(?:Apt|Apartment|Suite|Ste|Unit|Rm|Room|Bldg|Fl|Floor|#)\.?\s*#?[\w-]+)?"
)
POBOX_RE = re.compile(r"(?i)\bP\.?\s?O\.?\s*Box\s+\d+\b")
COUNTY_RE = re.compile(r"\b(?:[A-Z][a-z]+\s){1,2}(?:County|Parish|Borough)\b")
_STATE_NOCRED = r"(?:" + "|".join(s for s in STATES if s not in ("MD", "PA")) + r")"
CITY_STATE_RE = re.compile(r"\b([A-Z][a-z]+(?:[ ][A-Z][a-z]+){0,2}),?[ \t]+(?:" + STATE_RE + r"(?=[ \t]+\d{5}\b)|"
                           + _STATE_NOCRED + r"(?=[ \t]*$|[ \t]*[.;,])|(?:" + STATE_NAMES + r")\b)", re.M)
ZIP_STATE_RE = re.compile(r"\b" + STATE_RE + r"\.?,?\s+(\d{5}(?:-\d{4})?)(?![\d-])")
ZIP4_RE = re.compile(r"(?<![\d-])\d{5}-\d{4}(?![\d-])")
ZIP_CTX_RE = re.compile(r"(?i)\b(?:zip|postal)(?:\s*code)?[\s:#]{0,4}(\d{5}(?:-\d{4})?)\b")
CITY_AFTER_ADDR_RE = re.compile(r"(?:[ \t]*,[ \t]*|[ \t]+in[ \t]+|[ \t]+)((?!(?:Apt|Suite|Unit)\b)[A-Z][a-z]+(?:[ ][A-Z][a-z]+){0,2})(?=[ \t]*,|[ \t]+" + STATE_RE + r"\b|[ \t]+\d{5}\b|[ \t]*[.;]|[ \t]*$)")
PLACE_CTX_RE = re.compile(r"\b(?:lives in|living in|resides in|resident of|moved to|moved from|relocated to|born in|town of|city of|village of|hometown of|from)\s+((?:[A-Z][a-z]+)(?:[ ][A-Z][a-z]+){0,2})")
PLACE_IN_RE = re.compile(r"\b(?:in|at|near|outside|around)[ ]((?:[A-Z][a-z]{2,})(?:[ ][A-Z][a-z]+)?)(?=[ ]*[.;,\n]|$)")
_GEO_STOP = {"County", "Hospital", "Medical", "Center", "Clinic", "General", "Regional", "Health", "Department",
             "University", "Street", "Road", "The", "Dr", "Patient", "Phone", "Fax", "Tel"}


PLACE_SUFFIX = {"Falls", "Springs", "Heights", "Hills", "City", "Beach", "Valley", "Creek", "Harbor", "Harbour",
                "Point", "Grove", "Lake", "Lakes", "Ridge", "Bay", "Island", "Junction", "Crossing", "Rapids",
                "Bluffs", "Gardens", "Village", "Township", "Port", "Mills", "Station", "Landing", "Woods"}
_NOT_PLACE = {"English", "Spanish", "French", "German", "Chinese", "Mandarin", "Cantonese", "Arabic", "Russian",
              "Portuguese", "Vietnamese", "Korean", "Japanese", "Hindi", "Tagalog", "Italian", "Polish",
              "Cardiology", "Neurology", "Oncology", "Radiology", "Pediatrics", "Psychiatry", "Urology",
              "Dermatology", "Orthopedics", "Nephrology", "Pulmonology", "Rheumatology", "Endocrinology",
              "Gastroenterology", "Hematology", "Obstetrics", "Gynecology", "Surgery", "Medicine", "Triage",
              "Telemetry", "Rehab", "Hospice", "America", "Christmas", "Easter", "Thanksgiving"}


def find_geographic(text):
    out = []
    addrs = []
    for m in ADDRESS_RE.finditer(text):
        out.append(_span(text, m.start(), m.end(), "geographic", "street_address"))
        addrs.append(m)
    for m in POBOX_RE.finditer(text):
        out.append(_span(text, m.start(), m.end(), "geographic", "po_box"))
        addrs.append(m)
    for m in addrs:
        line_end = text.find("\n", m.end())
        line_end = len(text) if line_end == -1 else line_end
        rest = text[m.end():line_end]
        c = CITY_AFTER_ADDR_RE.match(rest)
        if c and c.group(1).split()[-1] not in _GEO_STOP:
            out.append(_span(text, m.end() + c.start(1), m.end() + c.end(1), "geographic", "city_after_address"))
        z = re.search(r"(?<![\d-])\d{5}(?:-\d{4})?(?![\d-])", rest[:80])
        if z:
            out.append(_span(text, m.end() + z.start(), m.end() + z.end(), "geographic", "zip_after_address"))
    for m in COUNTY_RE.finditer(text):
        out.append(_span(text, m.start(), m.end(), "geographic", "county"))
    for m in CITY_STATE_RE.finditer(text):
        words = m.group(1).split()
        while words and (words[0] in _GEO_STOP or words[0] in NOT_NAME or words[0] in ORG_WORDS):
            words = words[1:]
        if not words or words[-1] in _GEO_STOP or words[-1] in ("County",):
            continue
        s = m.end(1) - len(" ".join(words))
        out.append(_span(text, s, m.end(1), "geographic", "city_state"))
    for rx, rule in ((ZIP_STATE_RE, "zip_state"), (ZIP_CTX_RE, "zip_ctx")):
        for m in rx.finditer(text):
            out.append(_span(text, m.start(1), m.end(1), "geographic", rule))
    for m in ZIP4_RE.finditer(text):
        out.append(_span(text, m.start(), m.end(), "geographic", "zip4"))
    for m in PLACE_IN_RE.finditer(text):
        words = m.group(1).split()
        if len(words) == 2 and words[1] in PLACE_SUFFIX and words[0] not in NOT_NAME:
            out.append(_span(text, m.start(1), m.end(1), "geographic", "place_in"))
            continue
        if any(w.lower() in COMMON_WORDS or w in _GEO_STOP or w in NOT_NAME or w in MONTH_WORDS
               or w in FIRST_NAMES or w in _NOT_PLACE for w in words):
            continue
        out.append(_span(text, m.start(1), m.end(1), "geographic", "place_in"))
    for m in PLACE_CTX_RE.finditer(text):
        words = m.group(1).split()
        if m.group(1) in STATE_NAMES.split("|") or m.group(1) in _NOT_PLACE:
            continue
        if words[0].lower() in COMMON_WORDS or words[-1] in _GEO_STOP:
            continue
        out.append(_span(text, m.start(1), m.end(1), "geographic", "place_context"))
    return out


# ------------------------------------------------------------------ context-word identifiers

ID_TOKEN = r"(?=[A-Za-z0-9-]*\d)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
FILLER = r"(?:n[o0]|num|number|nbr|id|i\.d\.|#|ref|reference|code|template|scan|authentication|serial|unit|value|is|was)"
CONTEXT_IDS = [
    ("ssn", ["ssn", "ss#", "social security"]),
    ("mrn", ["mrn", "medical record", "med rec", "record", "chart", "hospital number", "patient id", "pt id", "mr#"]),
    ("health_plan_id", ["health plan id", "health plan", "plan id", "member id", "member", "subscriber id",
                        "subscriber", "policy", "group", "beneficiary", "medicaid", "medicare", "insurance id",
                        "insurance", "hicn", "mbi"]),
    ("account_number", ["account", "acct", "claim", "invoice", "billing id", "billing number", "encounter"]),
    ("license_number", ["license", "licence", "lic", "certificate", "cert", "dea", "registration", "permit"]),
    ("vehicle_id", ["vin", "license plate", "plate", "vehicle", "tag number"]),
    ("device_id", ["serial", "s/n", "device id", "device", "monitor id", "imei", "udi", "implant", "pacemaker id",
                   "pump id", "model/serial", "asset tag"]),
    ("biometric_id", ["fingerprint", "finger print", "palm-vein", "palm vein", "palmprint", "retinal", "retina",
                      "iris", "voice print", "voiceprint", "biometric", "face template", "facial template", "dna"]),
    ("other_unique_id", ["npi", "accession", "interpreter id", "interpreter", "username", "user name", "user id",
                         "login", "study id", "study code", "subject id", "case number", "case", "ref", "reference",
                         "specimen id", "badge", "employee id", "id", "identifier", "code"]),
]
_SEP = r"(?:[\s.]{0,3}" + FILLER + r"\b\.?){0,3}[\s:#.;,=]{0,8}"
PLATE_TOKEN = r"(?=[A-Z0-9 -]*\d)[A-Z0-9]{1,5}[ -]?[A-Z0-9]{1,5}(?![\w-])"
USER_TOKEN = r"[A-Za-z][\w.-]*[A-Za-z0-9]"
SSN_TOKEN = r"\d{3}[- ]?\d{2}[- ]?\d{4}"


def _ctx_regex(keywords, token):
    kws = sorted(keywords, key=len, reverse=True)
    kw = "|".join(ocr(k) for k in kws)
    return re.compile(r"(?i)(?<![A-Za-z])(?:" + kw + r")(?![a-z])" + _SEP + r"(" + token + r")(?![\w-])")


_CTX_RX = []
for _cat, _kws in CONTEXT_IDS:
    if _cat == "ssn":
        _CTX_RX.append((_cat, _ctx_regex(_kws, SSN_TOKEN)))
        continue
    if _cat == "vehicle_id":
        _CTX_RX.append((_cat, re.compile(_ctx_regex(["license plate", "plate", "tag"], PLATE_TOKEN).pattern.replace("(?i)", "(?i:", 1) + ")") if False else _ctx_regex(["license plate", "plate", "tag"], PLATE_TOKEN)))
    if _cat == "other_unique_id":
        _CTX_RX.append((_cat, _ctx_regex(["username", "user name", "user id", "login", "handle"], USER_TOKEN)))
    _CTX_RX.append((_cat, _ctx_regex(_kws, ID_TOKEN)))

SN_RE = re.compile(r"\b(?:S/?N|SER)[-:#]?\s?(?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{3,}\b")
VIN_RE = re.compile(r"\b(?=[A-HJ-NPR-Z0-9]*\d[A-HJ-NPR-Z0-9]*\d)(?=[A-HJ-NPR-Z0-9]*[A-HJ-NPR-Z][A-HJ-NPR-Z0-9]*[A-HJ-NPR-Z])[A-HJ-NPR-Z0-9]{17}\b")
GENERIC_ALNUM_RE = re.compile(r"(?<![\w-])(?=[A-Z0-9-]*[A-Z])(?:[A-Z0-9]+-)*[A-Z0-9]*\d[A-Z0-9]*(?:-[A-Z0-9]+)*(?![\w-])")
LONG_DIGITS_RE = re.compile(r"(?<![\w.,-])\d(?:[ -]?\d){6,}(?![\w.,-]|,\d)")
PHOTO_RE = re.compile(
    r"(?i)(?:\b(?:full[\s-]*face|facial|face|frontal|front[\s-]*facing|profile)\s+(?:photo(?:graph)?|image|picture|pic)s?\s*[:,]?\s*)?"
    r"(?<![\w.-])[\w-][\w.-]*\.(?:jpe?g|png|heic|heif|gif|tiff?|bmp|webp|dcm|raw)\b"
)


def find_context_ids(text):
    out = []
    for cat, rx in _CTX_RX:
        for m in rx.finditer(text):
            tok = m.group(1)
            if len(re.sub(r"[^A-Za-z0-9]", "", tok)) < 4:
                continue
            if cat != "other_unique_id" or "user" not in rx.pattern:
                digits = sum(ch.isdigit() for ch in tok)
                if digits < 2 and cat != "vehicle_id":
                    continue
            out.append(_span(text, m.start(1), m.end(1), cat, "ctx_" + cat))
    for m in SN_RE.finditer(text):
        out.append(_span(text, m.start(), m.end(), "device_id", "serial_prefix"))
    for m in VIN_RE.finditer(text):
        out.append(_span(text, m.start(), m.end(), "vehicle_id", "vin"))
    for m in PHOTO_RE.finditer(text):
        out.append(_span(text, m.start(), m.end(), "photo_reference", "image_file"))
    return out


def find_generic_ids(text):
    """Catch-all for code-shaped tokens: uppercase letters mixed with 4+ digits, or 7+ digit runs."""
    out = []
    for m in GENERIC_ALNUM_RE.finditer(text):
        tok = m.group(0)
        if sum(ch.isdigit() for ch in tok) >= 4 and len(tok) >= 6:
            out.append(_span(text, m.start(), m.end(), "other_unique_id", "generic_code"))
    for m in LONG_DIGITS_RE.finditer(text):
        out.append(_span(text, m.start(), m.end(), "other_unique_id", "long_number"))
    return out


# ------------------------------------------------------------------ names

NAMETOK = r"(?:Mc|Mac|O'|D')?[A-Z][a-z]+(?:-[A-Z][a-z]+)?"
UPPERTOK = r"[A-Z][A-Z'-]+"
INITIAL = r"[A-Z]\."
NAME_SEQ = r"(?:" + NAMETOK + r"|" + INITIAL + r")(?:[ ](?:" + NAMETOK + r"|" + INITIAL + r")){0,3}"
LAST_FIRST = NAMETOK + r",[ ]" + NAMETOK + r"(?:[ ]" + INITIAL + r")?"
UPPER_PAIR = UPPERTOK + r",?[ ]+" + UPPERTOK + r"(?:[ ]" + UPPERTOK + r")?"
TITLES = r"(?:Dr|Mr|Mrs|Ms|Miss|Mx|Prof|Doctor|Nurse|Rev|Sr|Fr)"
CREDS = (r"(?:MD|M\.D\.|DO|D\.O\.|RN|NP|PA-C|PA|LCSW|LICSW|LMFT|LPC|LMHC|PhD|Ph\.D\.|PsyD|DDS|DMD|PharmD|MSW|"
         r"LPN|FNP|FNP-C|CNM|CRNA|DNP|OD|DPM|APRN|BSN|MSN|RD|PT|DPT|OT|OTR|CNA|MA)")
LABELS = [
    "patient", "pt", "client", "name", "patient name", "therapist", "provider", "ordering provider",
    "attending", "attending physician", "physician", "pcp", "referring", "referring physician", "clinician",
    "dictated by", "signed by", "signed electronically by", "electronically signed by", "reviewed by",
    "transcribed by", "cc", "re", "dear", "sincerely", "regards", "respectfully", "emergency contact",
    "next of kin", "guarantor", "subscriber", "insured", "policyholder", "claimant", "contact", "spouse",
    "parent", "guardian", "mother", "father", "caregiver", "resident", "member name", "seen by", "nurse",
    "witness", "interpreter", "pharmacist", "surgeon", "author", "from", "to", "attn", "attention",
]
# Labels that only count when followed by ":" or a line break (they are ordinary words in prose).
COLON_ONLY = {"from", "to", "contact", "re", "cc", "attn", "attention", "author", "nurse", "witness",
              "interpreter", "pharmacist", "surgeon", "resident", "mother", "father", "parent", "spouse",
              "guardian", "caregiver", "provider", "physician", "member name",
              "subscriber", "insured", "claimant", "guarantor", "policyholder", "clinician", "therapist",
              "attending", "referring"}


def _label_rx(labels, sep):
    return re.compile(
        r"(?im)(?:^|(?<=[\s(]))(?:" + "|".join(ocr(l) for l in sorted(labels, key=len, reverse=True)) + r")"
        + sep + r"(?-i:(" + LAST_FIRST + r"|" + UPPER_PAIR + r"|" + NAME_SEQ + r"))")


_LABEL_RXS = [
    _label_rx([l for l in LABELS if l in COLON_ONLY], r"(?:[ \t]*[:;][ \t]*(?:\n[ \t]*)?|[ \t]*\n[ \t]*)"),
    _label_rx([l for l in LABELS if l not in COLON_ONLY],
              r"(?:[ \t]*[:;,][ \t]*(?:\n[ \t]*)?|[ \t]*\n[ \t]*|[ \t]+)"),
]
_TITLE_RX = re.compile(r"\b" + TITLES + r"\.?[ ]+(?:" + NAMETOK + r"|" + INITIAL + r")(?:[ ](?:" + NAMETOK + r"|" + INITIAL + r")){0,2}")
_CRED_RX = re.compile(r"(" + NAME_SEQ + r"),?[ ]" + CREDS + r"\b\.?")
RELATIONS = (r"(?:daughter|son|wife|husband|spouse|partner|mother|father|mom|dad|brother|sister|sibling|"
             r"grandmother|grandfather|grandson|granddaughter|grandchild|aunt|uncle|niece|nephew|cousin|friend|"
             r"neighbor|neighbour|caregiver|fianc[eé]e?|boyfriend|girlfriend|child|guardian|stepmother|"
             r"stepfather|stepson|stepdaughter|roommate|coworker|co-worker|boss|sponsor)")
_REL_RX = re.compile(r"(?i:\b" + RELATIONS + r")(?:,)?[ ](?:named[ ]|called[ ])?(" + NAMETOK + r"(?:[ ]" + NAMETOK + r")?)")
_REL_REV_RX = re.compile(r"\b(" + NAMETOK + r"(?:[ ]" + NAMETOK + r")?),[ ](?:a|an|her|his|their|the|my|our)[ ](?:\w+[ ]){0,2}?" + RELATIONS + r"\b")
_PAIR_RX = re.compile(r"\b(" + NAMETOK + r")[ ](?:" + INITIAL + r"[ ])?(" + NAMETOK + r")\b")
EPONYM_AFTER = re.compile(r"(?i)^(?:'s|s'|')?\s*(?:disease|syndrome|lymphoma|palsy|scale|score|esophagus|"
                          r"thyroiditis|sign|test|reflex|procedure|maneuver|criteria|classification|disorder|"
                          r"phenomenon|law|rule|method|technique|operation|fracture|tumor|tumour|ulcer|"
                          r"anomaly|cyst|node|hernia|cell|cells|duct|block|index|rating|examination|exam|"
                          r"virus|catheter|equation|formula|staging|grade|questionnaire|inventory)\b")
NOT_NAME = {
    "The", "This", "That", "These", "Patient", "Client", "Name", "Date", "Time", "Phone", "Fax", "Tel", "Email",
    "Address", "Age", "Sex", "Male", "Female", "Admission", "Discharge", "Diagnosis", "History", "Plan",
    "Assessment", "Hospital", "Medical", "Center", "Clinic", "General", "Regional", "Memorial", "Health",
    "Department", "Unit", "Room", "Ward", "Lab", "Report", "Summary", "Note", "Notes", "Letter", "Re", "Dear",
    "Sincerely", "Regards", "Thank", "Thanks", "Please", "Records", "Record", "Member", "Group", "Claim",
    "Account", "Policy", "Insurance", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun", "Monday", "Tuesday",
    "Wednesday", "Thursday", "Friday", "Saturday", "Sunday", "Today", "Tomorrow", "Yesterday", "Street",
    "Road", "Avenue", "Drive", "County", "City", "State", "Mrs", "Mr", "Ms", "Dr", "Doctor", "Nurse",
    "Specimen", "Denies", "Collected", "Received", "Result", "Results", "Reference", "Range", "Signed",
    "Electronically", "Dictated", "Transcribed", "Attending", "Provider", "Ordering", "Therapist", "Session",
    "Contact", "Emergency", "Follow", "Chief", "Complaint", "Course", "Medications", "Allergies", "Vitals",
    "Exam", "Impression", "Subjective", "Objective", "Social", "Family", "Past", "Surgical", "Review",
    "Systems", "Office", "Visit", "Floor", "Bed", "Inc", "LLC", "Group", "Partners", "Services", "Associates",
}
ORG_AFTER = re.compile(r"^[ ]+(?:[A-Z][a-z]+[ ]+)?(?:Medical|Hospital|Hospitals|Center|Centre|Clinic|Clinics|Health|"
                       r"Healthcare|Insurance|Mutual|Plan|University|College|School|Group|Associates|Partners|"
                       r"Pharmacy|Laboratory|Laboratories|Labs|Foundation|Institute|Company|Corporation|Inc|LLC|"
                       r"Bank|Church|Library|Hall|Building|Tower|Plaza|Mall|Park|Street|Road|Avenue|Drive|Lane|"
                       r"Boulevard|Way|Terrace|Court|County|Township|Valley|Heights|Hills|Beach|Lake|River)\b")
ORG_WORDS = {"Medical", "Hospital", "Center", "Centre", "Clinic", "Health", "Healthcare", "Insurance", "Mutual",
             "University", "College", "Group", "Associates", "Partners", "Pharmacy", "Laboratory", "Labs",
             "Foundation", "Institute", "Practice", "Care", "Services", "Department", "Claims", "Family"}
PRONOUN_AFTER = re.compile(r"^[ ]+(?:I|you|he|she|we|they|it|the|a|an|this|that|there|be|not|your|my|our|their|"
                           r"his|her|its|any|all|some|no)\b")
MONTH_WORDS = {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
               "November", "December"}


def _is_common(tok):
    return tok.lower() in COMMON_WORDS


def _name_like(tok):
    t = tok.capitalize() if tok.isupper() else tok
    return t in FIRST_NAMES or t in SURNAMES


def _clean_name_span(text, s, e, strict):
    """Trim non-name tokens from both ends of a candidate. Returns (s, e) or None."""
    toks = [(m.start() + s, m.end() + s, m.group(0)) for m in re.finditer(r"[A-Za-z][A-Za-z'.-]*", text[s:e])]
    def bad(tok):
        t = tok.rstrip(".,")
        if t.capitalize() in NOT_NAME or t in NOT_NAME:
            return True
        if strict and _is_common(t) and not _name_like(t):
            return True
        return False
    while toks and bad(toks[-1][2]):
        toks.pop()
    while toks and bad(toks[0][2]):
        toks.pop(0)
    if not toks:
        return None
    s2, e2 = toks[0][0], toks[-1][1]
    if text[e2 - 1] == "." and not re.search(r"(?:^|\s)[A-Z]\.$", text[s2:e2]):
        e2 -= 1
    if EPONYM_AFTER.match(text[e2:e2 + 40]):
        return None
    if ORG_AFTER.match(text[e2:e2 + 40]):
        return None
    if any(t[2].rstrip(".,") in ORG_WORDS or t[2].rstrip(".,") in _NOT_PLACE for t in toks):
        return None
    if " ".join(t[2] for t in toks) in STATE_NAMES.split("|"):
        return None
    if all(t[2].rstrip(".") in MONTH_WORDS for t in toks) and re.match(r"\s*\d", text[e2:e2 + 3]):
        return None
    return s2, e2


def _sentence_start(text, s):
    j = s - 1
    if j >= 0 and text[j] in "\"“‘(":
        return True
    while j >= 0 and text[j] in " \t\"'(“‘":
        j -= 1
    return j < 0 or text[j] in ".!?\n:;"


def find_names(text):
    cands = []
    for rx in _LABEL_RXS:
        for m in rx.finditer(text):
            cands.append((m.start(1), m.end(1), "label", True))
    for m in _TITLE_RX.finditer(text):
        cands.append((m.start(), m.end(), "title", False))
    for m in _CRED_RX.finditer(text):
        cands.append((m.start(1), m.end(), "credential", True))
    for m in _REL_RX.finditer(text):
        cands.append((m.start(1), m.end(1), "relation", True))
    for m in _REL_REV_RX.finditer(text):
        cands.append((m.start(1), m.end(1), "relation_rev", True))
    for m in _PAIR_RX.finditer(text):
        a, b = m.group(1), m.group(2)
        if a in FIRST_NAMES and b in SURNAMES and not (_is_common(a) and _is_common(b)) \
                and a not in NOT_NAME and b not in NOT_NAME:
            cands.append((m.start(), m.end(), "first_last_list", True))
    for m in re.finditer(r"(?m)^[ \t]*(" + LAST_FIRST + r"|" + NAME_SEQ + r"|" + UPPER_PAIR + r")[ \t]*\n[ \t]*(?=\d{1,6}[A-Za-z]?[ \t]+\S)", text):
        line_end = text.find("\n", m.end())
        nxt = text[m.end():len(text) if line_end == -1 else line_end]
        if ADDRESS_RE.match(nxt) or POBOX_RE.match(nxt):
            cands.append((m.start(1), m.end(1), "mailing_block", False))
    out = []
    seeds = set()
    for s, e, rule, strict in cands:
        keep_title = rule in ("title", "credential")
        if keep_title:
            # strip only trailing non-names; keep the title / credential inside the span
            r = _clean_name_span(text, s, e, strict=False)
            if r is None:
                continue
            core = re.sub(r"^" + TITLES + r"\.?\s+", "", text[s:e])
            if rule == "title" and not re.search(r"[A-Za-z]{2}", core):
                continue
            s2, e2 = s, (r[1] if rule == "title" else e)
            if text[e2 - 1] == "." and rule == "title":
                e2 -= 1
        else:
            r = _clean_name_span(text, s, e, strict)
            if r is None:
                continue
            s2, e2 = r
        out.append(_span(text, s2, e2, "name", "name_" + rule))
        for tm in re.finditer(r"[A-Za-z][A-Za-z'-]+", text[s2:e2]):
            tok = tm.group(0)
            if tok.upper() == tok and len(tok) <= 5 and re.fullmatch(CREDS, tok):
                continue
            if re.fullmatch(TITLES, tok) or tok in NOT_NAME or len(tok) < 2:
                continue
            seeds.add(tok.capitalize() if tok.isupper() else tok)
    # propagate: other mentions of the same first or last names
    for tok in sorted(seeds):
        ambiguous = _is_common(tok) or tok in MONTH_WORDS
        for form in {tok, tok.upper()}:
            for m in re.finditer(r"(?<![A-Za-z'-])" + re.escape(form) + r"(?![A-Za-z-])", text):
                s, e = m.start(), m.end()
                if EPONYM_AFTER.match(text[e:e + 40]):
                    continue
                if ORG_AFTER.match(text[e:e + 40]):
                    continue
                if ambiguous:
                    if _sentence_start(text, s) and PRONOUN_AFTER.match(text[e:e + 12]):
                        continue
                    if tok in MONTH_WORDS and re.match(r"\s*\d", text[e:e + 3]):
                        continue
                out.append(_span(text, s, e, "name", "name_propagated"))
    return out


# ------------------------------------------------------------------ engine

RECOGNIZERS = [
    find_emails, find_urls, find_ips, find_ssns, find_phones, find_dates, find_ages,
    find_geographic, find_context_ids, find_generic_ids, find_names,
]


def merge_spans(spans):
    """Merge overlapping spans; the merged span keeps the highest-priority category."""
    spans = sorted(spans, key=lambda x: (x["start"], -x["end"]))
    merged = []
    for sp in spans:
        if merged and sp["start"] < merged[-1]["end"]:
            last = merged[-1]
            if sp["end"] > last["end"]:
                last["end"] = sp["end"]
            if _PRI.get(sp["category"], 99) < _PRI.get(last["category"], 99):
                last["category"], last["rule"] = sp["category"], sp["rule"]
        else:
            merged.append(dict(sp))
    return merged


def find_phi(text, merge=True, extra=None):
    """Run every recognizer. extra: optional list of additional span lists (for example from Presidio)."""
    spans = []
    for rec in RECOGNIZERS:
        spans.extend(rec(text))
    for more in extra or []:
        spans.extend(more)
    spans = [s for s in spans if s["end"] > s["start"]]
    if merge:
        spans = merge_spans(spans)
    for s in spans:
        s["text"] = text[s["start"]:s["end"]]
    return spans


def redact(text, spans, style="block"):
    """Return text with spans replaced. style: 'block' (█ per character) or 'tag' ([CATEGORY])."""
    out, pos = [], 0
    for s in merge_spans(spans):
        out.append(text[pos:s["start"]])
        if style == "tag":
            out.append("[" + s["category"].upper() + "]")
        else:
            out.append("".join(ch if ch.isspace() else "\u2588" for ch in text[s["start"]:s["end"]]))
        pos = s["end"]
    out.append(text[pos:])
    return "".join(out)
