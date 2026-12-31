"""Optional Presidio layer: Microsoft Presidio (MIT license) + spaCy NER, with our rules added
as a custom Presidio recognizer.

Needs: pip install presidio-analyzer spacy, plus a spaCy English model (en_core_web_lg by default,
override with PHI_SPACY_MODEL=en_core_web_sm). The plain rules engine does not need any of this.

    from phi_rules.presidio_layer import find_phi_with_presidio
    spans = find_phi_with_presidio(text)
"""
import os

from .engine import find_phi, merge_spans

ENTITY_MAP = {
    "PERSON": "name", "LOCATION": "geographic", "DATE_TIME": "date", "PHONE_NUMBER": "telephone",
    "EMAIL_ADDRESS": "email", "US_SSN": "ssn", "URL": "url", "IP_ADDRESS": "ip_address",
    "US_DRIVER_LICENSE": "license_number", "MEDICAL_LICENSE": "license_number", "US_BANK_NUMBER": "account_number",
    "CREDIT_CARD": "account_number", "IBAN_CODE": "account_number", "US_PASSPORT": "other_unique_id",
    "US_ITIN": "other_unique_id", "PHI_RULES": None,
}
# Presidio entities we accept from its own recognizers. DATE_TIME is left to our date rules because
# spaCy tags durations ("5 days") and bare years, which are not identifiers.
PRESIDIO_ENTITIES = ["PERSON", "LOCATION", "PHONE_NUMBER", "EMAIL_ADDRESS", "US_SSN", "URL", "IP_ADDRESS",
                     "US_DRIVER_LICENSE", "MEDICAL_LICENSE", "US_BANK_NUMBER", "CREDIT_CARD", "IBAN_CODE",
                     "US_PASSPORT", "US_ITIN"]
MIN_SCORE = float(os.environ.get("PHI_PRESIDIO_MIN_SCORE", "0.5"))

_ENGINE = None


def _build():
    from presidio_analyzer import AnalyzerEngine, EntityRecognizer, RecognizerResult
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    class PhiRulesRecognizer(EntityRecognizer):
        """Our deterministic rules, registered inside Presidio."""
        def __init__(self):
            super().__init__(supported_entities=["PHI_RULES"], name="PhiRulesRecognizer")

        def load(self):
            pass

        def analyze(self, text, entities, nlp_artifacts=None):
            return [RecognizerResult("PHI_RULES", s["start"], s["end"], 1.0,
                                     analysis_explanation=None, recognition_metadata={"category": s["category"]})
                    for s in find_phi(text)]

    model = os.environ.get("PHI_SPACY_MODEL", "en_core_web_lg")
    nlp = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": model}]}).create_engine()
    engine = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
    engine.registry.add_recognizer(PhiRulesRecognizer())
    return engine


def presidio_spans(text, include_rules=False):
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = _build()
    ents = PRESIDIO_ENTITIES + (["PHI_RULES"] if include_rules else [])
    out = []
    for r in _ENGINE.analyze(text=text, language="en", entities=ents):
        if r.entity_type == "PHI_RULES":
            cat = (r.recognition_metadata or {}).get("category", "other_unique_id")
        else:
            if r.score < MIN_SCORE:
                continue
            cat = ENTITY_MAP.get(r.entity_type, "other_unique_id")
        frag = text[r.start:r.end]
        if cat == "name" and not _plausible_person(text, r.start, r.end):
            continue
        if cat == "geographic" and not _plausible_place(frag):
            continue
        out.append({"start": r.start, "end": r.end, "text": frag, "category": cat,
                    "rule": "presidio_" + r.entity_type.lower()})
    return out


def _plausible_person(text, s, e):
    from .engine import EPONYM_AFTER, ORG_AFTER, ORG_WORDS, NOT_NAME
    frag = text[s:e]
    if "\n" in frag or not any(ch.isupper() for ch in frag[:1]):
        return False
    if EPONYM_AFTER.match(text[e:e + 40]) or ORG_AFTER.match(text[e:e + 40]):
        return False
    toks = frag.replace(",", " ").split()
    return not any(t in ORG_WORDS or t in NOT_NAME for t in toks)


def _plausible_place(frag):
    from .engine import STATES, STATE_NAMES
    f = frag.strip()
    if "\n" in f or not f[:1].isupper():
        return False
    # Safe Harbor allows states and countries; keep only places smaller than a state.
    return f not in STATES and f not in STATE_NAMES.split("|") and f not in ("US", "USA", "United States", "America")


def find_phi_with_presidio(text):
    return merge_spans(find_phi(text, merge=False) + presidio_spans(text))
