#!/usr/bin/env python3
"""Measure how well a local LLM finds PHI identifiers (HIPAA Safe Harbor) in synthetic documents.

Python standard library only. Talks to an OpenAI-compatible server (mlx_lm.server)
at http://127.0.0.1:8080/v1 by default.

Usage:
  python3 run_test.py                 # all documents
  python3 run_test.py --limit 3       # quick smoke run
  python3 run_test.py --base-url http://127.0.0.1:8080/v1 --model MODEL_ID
"""
import argparse
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")

CATEGORIES = [
    "name", "geographic", "date", "age_over_89", "telephone", "fax", "email", "ssn",
    "mrn", "health_plan_id", "account_number", "license_number", "vehicle_id",
    "device_id", "url", "ip_address", "biometric_id", "photo_reference", "other_unique_id",
]
CATEGORY_LABELS = {
    "name": "Names",
    "geographic": "Street address / city / county / ZIP",
    "date": "Dates (except year)",
    "age_over_89": "Ages over 89",
    "telephone": "Telephone numbers",
    "fax": "Fax numbers",
    "email": "Email addresses",
    "ssn": "Social Security numbers",
    "mrn": "Medical record numbers",
    "health_plan_id": "Health plan beneficiary numbers",
    "account_number": "Account numbers",
    "license_number": "Certificate / license numbers",
    "vehicle_id": "Vehicle IDs / license plates",
    "device_id": "Device IDs / serial numbers",
    "url": "Web URLs",
    "ip_address": "IP addresses",
    "biometric_id": "Biometric identifiers",
    "photo_reference": "Full-face photo references",
    "other_unique_id": "Other unique IDs / codes",
}
ALIASES = {
    "names": "name", "person": "name", "patient_name": "name", "person_name": "name",
    "location": "geographic", "address": "geographic", "geo": "geographic", "zip": "geographic",
    "zip_code": "geographic", "city": "geographic", "street_address": "geographic", "geography": "geographic",
    "dates": "date", "datetime": "date", "dob": "date",
    "age": "age_over_89", "age_over_90": "age_over_89", "ages_over_89": "age_over_89",
    "phone": "telephone", "phone_number": "telephone", "telephone_number": "telephone", "tel": "telephone",
    "fax_number": "fax",
    "e-mail": "email", "email_address": "email",
    "social_security_number": "ssn", "ssn_number": "ssn",
    "medical_record_number": "mrn", "medical_record": "mrn", "mrn_number": "mrn",
    "health_plan": "health_plan_id", "health_plan_beneficiary_number": "health_plan_id",
    "member_id": "health_plan_id", "insurance_id": "health_plan_id", "beneficiary_number": "health_plan_id",
    "account": "account_number", "account_no": "account_number",
    "license": "license_number", "certificate_number": "license_number", "certificate_license": "license_number",
    "license_certificate_number": "license_number",
    "vehicle": "vehicle_id", "license_plate": "vehicle_id", "vehicle_identifier": "vehicle_id", "vin": "vehicle_id",
    "device": "device_id", "device_serial": "device_id", "serial_number": "device_id", "device_identifier": "device_id",
    "web_url": "url", "urls": "url", "website": "url",
    "ip": "ip_address", "ipaddress": "ip_address",
    "biometric": "biometric_id", "biometric_identifier": "biometric_id", "biometrics": "biometric_id",
    "photo": "photo_reference", "full_face_photo": "photo_reference", "photograph": "photo_reference",
    "image": "photo_reference", "full_face_photograph": "photo_reference",
    "other": "other_unique_id", "unique_id": "other_unique_id", "other_identifier": "other_unique_id",
    "other_unique_identifier": "other_unique_id",
}

SYSTEM_PROMPT = """You are a HIPAA de-identification engine. You find every piece of protected health information (PHI) in a clinical document, using the HIPAA Safe Harbor identifier list.

Identifier categories (use exactly these category names):
- name: names of patients, relatives, clinicians, staff, any person
- geographic: street addresses, cities, counties, ZIP codes (anything smaller than a state)
- date: dates directly related to a person (birth, admission, discharge, visit, service dates), including month/day without a year. Do not list a bare year.
- age_over_89: ages over 89 (90 and older)
- telephone: telephone numbers
- fax: fax numbers
- email: email addresses
- ssn: Social Security numbers
- mrn: medical record numbers
- health_plan_id: health plan beneficiary / member / group numbers
- account_number: account numbers, claim numbers
- license_number: certificate or license numbers (driver's license, professional license, certificate numbers)
- vehicle_id: vehicle identifiers, VINs, license plates
- device_id: device identifiers and serial numbers
- url: web URLs
- ip_address: IP addresses
- biometric_id: biometric identifiers (fingerprint, voiceprint, retinal or palm-vein template IDs)
- photo_reference: references to full-face photographs or comparable images
- other_unique_id: any other unique identifying number, characteristic or code (for example accession numbers, NPI, portal usernames, interpreter IDs, study codes)

Do NOT list drug names, disease names (including diseases named after people, such as Parkinson's disease or Hodgkin lymphoma), clinical scores, lab values, organization or hospital names, or ordinary words that merely look like names.

Return ONLY a JSON object, with no explanation, in exactly this form:
{"identifiers": [{"text": "<exact text as it appears in the document>", "category": "<category>"}]}
Copy each identifier exactly as written in the document, character for character. List every occurrence separately. If there are no identifiers, return {"identifiers": []}."""

USER_PREFIX = "Find every identifier in the document between the markers.\n<<<DOCUMENT\n"
USER_SUFFIX = "\nDOCUMENT>>>\nReturn only the JSON object."


# ---------------------------------------------------------------- HTTP

def http_json(url, payload=None, timeout=60):
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def get_default_model(base_url, timeout):
    info = http_json(base_url.rstrip("/") + "/models", timeout=timeout)
    models = info.get("data") or []
    if not models:
        raise RuntimeError("GET /v1/models returned no models")
    return models[0].get("id")


def call_model(base_url, model, doc_text, timeout, retries, max_tokens):
    payload = {
        "model": model,
        "temperature": 0,
        "max_tokens": max_tokens,
        "chat_template_kwargs": {"enable_thinking": os.environ.get("PHI_THINKING") == "1"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": USER_PREFIX + doc_text + USER_SUFFIX},
        ],
    }
    url = base_url.rstrip("/") + "/chat/completions"
    last_err = None
    for attempt in range(retries + 1):
        t0 = time.time()
        try:
            resp = http_json(url, payload, timeout=timeout)
            choice = (resp.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            content = msg.get("content") or ""
            if isinstance(content, list):
                content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
            reasoning = msg.get("reasoning") or msg.get("reasoning_content") or ""
            return {"content": content, "reasoning": reasoning, "finish_reason": choice.get("finish_reason"),
                    "usage": resp.get("usage"), "seconds": round(time.time() - t0, 2), "attempts": attempt + 1,
                    "error": None}
        except Exception as e:
            last_err = "%s: %s" % (type(e).__name__, e)
            if attempt < retries:
                time.sleep(min(2 * (attempt + 1), 10))
    return {"content": "", "reasoning": "", "finish_reason": None, "usage": None,
            "seconds": None, "attempts": retries + 1, "error": last_err}


# ---------------------------------------------------------------- parsing

THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)


def strip_think(text):
    text = THINK_RE.sub("", text)
    low = text.lower()
    if "</think>" in low:
        text = text[low.rfind("</think>") + len("</think>"):]
    elif "<think>" in low:
        text = text[:low.find("<think>")]
    return text.strip()


def _balanced_chunks(text, opener, closer):
    chunks = []
    depth = 0
    start = None
    in_str = False
    esc = False
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"' and depth > 0:
            in_str = True
        elif ch == opener:
            if depth == 0:
                start = i
            depth += 1
        elif ch == closer and depth > 0:
            depth -= 1
            if depth == 0 and start is not None:
                chunks.append(text[start:i + 1])
    return chunks


def _try_load(s):
    for candidate in (s, re.sub(r",\s*([}\]])", r"\1", s)):
        try:
            return json.loads(candidate)
        except Exception:
            pass
    return None


def _coerce_items(obj):
    """Turn parsed JSON into a list of {text, category} dicts, or None if not identifier JSON."""
    if isinstance(obj, dict):
        found = False
        for key in ("identifiers", "phi", "entities", "spans", "results", "items"):
            if key in obj and isinstance(obj[key], list):
                obj = obj[key]
                found = True
                break
        if not found:
            if obj and all(isinstance(v, list) for v in obj.values()):
                items = []
                for cat, vals in obj.items():
                    for v in vals:
                        items.append({"text": v, "category": cat} if isinstance(v, str) else v)
                obj = items
            elif "text" in obj:
                obj = [obj]
            else:
                return None
    if not isinstance(obj, list):
        return None
    out = []
    for it in obj:
        if isinstance(it, str):
            out.append({"text": it, "category": None})
        elif isinstance(it, dict):
            text = None
            for key in ("text", "value", "span", "identifier", "entity", "string"):
                if isinstance(it.get(key), str):
                    text = it[key]
                    break
            if text is None:
                continue
            cat = None
            for key in ("category", "type", "label", "kind", "entity_type"):
                if isinstance(it.get(key), str):
                    cat = it[key]
                    break
            d = {"text": text, "category": cat}
            for key in ("start", "end"):
                if isinstance(it.get(key), int):
                    d[key] = it[key]
            out.append(d)
    return out


def extract_identifiers(content):
    """Return (items, parse_status). parse_status: ok, fallback, failed."""
    text = strip_think(content or "")
    fence = re.findall(r"~~~(?:json)?\s*(.*?)~~~|```(?:json)?\s*(.*?)```", text, re.S | re.I)
    candidates = []
    for f in fence:
        for part in f:
            if part and part.strip():
                candidates.append(part.strip())
    candidates.append(text)
    for cand in candidates:
        obj = _try_load(cand)
        if obj is not None:
            items = _coerce_items(obj)
            if items is not None:
                return items, "ok"
        for chunk in _balanced_chunks(cand, "{", "}"):
            obj = _try_load(chunk)
            items = _coerce_items(obj) if obj is not None else None
            if items is not None:
                return items, "ok"
        for chunk in _balanced_chunks(cand, "[", "]"):
            obj = _try_load(chunk)
            items = _coerce_items(obj) if obj is not None else None
            if items is not None:
                return items, "ok"
    items = []
    for m in re.finditer(r"\{[^{}]*\}", text):
        obj = _try_load(m.group(0))
        if isinstance(obj, dict):
            got = _coerce_items(obj)
            if got:
                items.extend(got)
    if items:
        return items, "fallback"
    return [], "failed"


def norm_category(cat):
    if not cat:
        return None
    c = str(cat).strip().lower().replace(" ", "_").replace("-", "_")
    if c in CATEGORIES:
        return c
    return ALIASES.get(c, c)


# ---------------------------------------------------------------- scoring

def _norm_with_map(s):
    out = []
    idx = []
    prev_space = False
    for i, ch in enumerate(s):
        if ch.isspace():
            if prev_space or not out:
                continue
            out.append(" ")
            idx.append(i)
            prev_space = True
        else:
            out.append(ch.lower())
            idx.append(i)
            prev_space = False
    while out and out[-1] == " ":
        out.pop()
        idx.pop()
    return "".join(out), idx


def locate(doc, pred):
    text = pred.get("text") or ""
    if not text.strip():
        return []
    s, e = pred.get("start"), pred.get("end")
    if isinstance(s, int) and isinstance(e, int) and 0 <= s < e <= len(doc) and doc[s:e] == text:
        return [(s, e)]
    hits = []
    pos = doc.find(text)
    while pos != -1:
        hits.append((pos, pos + len(text)))
        pos = doc.find(text, pos + 1)
    if hits:
        return hits
    stripped = text.strip().strip("\"'")
    if stripped and stripped != text:
        pos = doc.find(stripped)
        while pos != -1:
            hits.append((pos, pos + len(stripped)))
            pos = doc.find(stripped, pos + 1)
        if hits:
            return hits
    ndoc, nmap = _norm_with_map(doc)
    npred, _ = _norm_with_map(stripped or text)
    if not npred:
        return []
    pos = ndoc.find(npred)
    while pos != -1:
        start = nmap[pos]
        end = nmap[pos + len(npred) - 1] + 1
        hits.append((start, end))
        pos = ndoc.find(npred, pos + 1)
    return hits


def _overlap(a0, a1, b0, b1):
    return max(0, min(a1, b1) - max(a0, b0))


def _nonspace_positions(doc, s, e):
    return [i for i in range(s, e) if not doc[i].isspace()]


def score_document(doc, truth, preds):
    ids = truth["identifiers"]
    negs = truth.get("negatives_not_phi", [])
    located = []
    for p in preds:
        located.append({"text": p.get("text"), "category": norm_category(p.get("category")),
                        "ranges": locate(doc, p), "pred": p})

    # If a predicted text occurs several times but the model listed it fewer times,
    # count only as many occurrences as were listed, preferring ones that overlap identifiers.
    groups = {}
    for lp in located:
        groups.setdefault(tuple(lp["ranges"]), []).append(lp)
    # Coverage from predictions whose text is unambiguous (occurs once, or listed every time).
    base_covered = [False] * (len(doc) + 1)
    for key, members in groups.items():
        if len(key) <= len(members):
            for a, b in key:
                for i in range(a, b):
                    base_covered[i] = True

    def newly_covered(rng):
        return sum(1 for gi, g in enumerate(ids)
                   for i in range(max(rng[0], g["start"]), min(rng[1], g["end"]))
                   if not doc[i].isspace() and not base_covered[i])

    for key, members in groups.items():
        ranges = list(key)
        if len(ranges) <= len(members) or not ranges:
            continue
        explicit = [lp for lp in members if isinstance(lp["pred"].get("start"), int)
                    and isinstance(lp["pred"].get("end"), int)
                    and (lp["pred"].get("start"), lp["pred"].get("end")) in ranges
                    and doc[lp["pred"]["start"]:lp["pred"]["end"]] == lp["pred"].get("text")]
        if len(explicit) == len(members):
            for lp in members:
                lp["ranges"] = [(lp["pred"]["start"], lp["pred"]["end"])]
            continue

        ranked = sorted(ranges, key=lambda rng: (-newly_covered(rng), rng[0]))
        chosen = ranked[:len(members)]
        for lp in members:
            lp["ranges"] = list(chosen)

    covered = [False] * (len(doc) + 1)
    for lp in located:
        for a, b in lp["ranges"]:
            for i in range(a, b):
                covered[i] = True

    gt_results = []
    for g in ids:
        positions = _nonspace_positions(doc, g["start"], g["end"])
        cov = sum(1 for i in positions if covered[i])
        frac = cov / float(len(positions)) if positions else 0.0
        cat_ok = False
        exact = False
        for lp in located:
            for a, b in lp["ranges"]:
                if _overlap(a, b, g["start"], g["end"]) > 0:
                    if lp["category"] == g["category"]:
                        cat_ok = True
                    if doc[a:b].strip() == g["text"].strip():
                        exact = True
        gt_results.append({"text": g["text"], "category": g["category"], "start": g["start"], "end": g["end"],
                           "coverage": round(frac, 3), "full": frac >= 0.999, "partial": 0 < frac < 0.999,
                           "exact": exact, "category_correct": cat_ok if frac > 0 else False})

    pred_results = []
    for lp in located:
        ranges = lp["ranges"]
        overlaps_id = any(_overlap(a, b, g["start"], g["end"]) > 0 for a, b in ranges for g in ids)
        overlaps_neg = any(_overlap(a, b, n["start"], n["end"]) > 0 for a, b in ranges for n in negs)
        pred_results.append({"text": lp["text"], "category": lp["category"], "located": bool(ranges),
                             "overlaps_identifier": overlaps_id,
                             "overlaps_negative_only": overlaps_neg and not overlaps_id})

    neg_results = []
    for n in negs:
        flagged = False
        for lp in located:
            for a, b in lp["ranges"]:
                if _overlap(a, b, n["start"], n["end"]) > 0:
                    if not any(a == g["start"] and b == g["end"] for g in ids):
                        flagged = True
        neg_results.append({"text": n["text"], "start": n["start"], "end": n["end"], "over_redacted": flagged})

    pred_chars = set()
    for lp in located:
        for a, b in lp["ranges"]:
            for i in range(a, b):
                if not doc[i].isspace():
                    pred_chars.add(i)
    id_chars = set()
    for g in ids:
        id_chars.update(_nonspace_positions(doc, g["start"], g["end"]))
    return {"gt": gt_results, "preds": pred_results, "negs": neg_results,
            "pred_chars": len(pred_chars), "pred_chars_in_ids": len(pred_chars & id_chars),
            "id_chars": len(id_chars), "id_chars_covered": len(id_chars & pred_chars)}


def pct(num, den):
    return None if den == 0 else round(100.0 * num / den, 1)


def fmt_pct(x):
    return "n/a" if x is None else "%.1f%%" % x


# ---------------------------------------------------------------- main

def load_llm_raw(path):
    """Read an earlier run's raw.jsonl and return {doc_id: record} with model answers."""
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if rec.get("mode") == "rules":
                continue
            out[rec["doc_id"]] = rec
    return out


def load_docs(limit=None):
    docs_dir = os.path.join(DATA, "docs")
    truth_dir = os.path.join(DATA, "truth")
    names = sorted(f for f in os.listdir(docs_dir) if f.endswith(".txt"))
    out = []
    for fn in names:
        doc_id = fn[:-4]
        with open(os.path.join(docs_dir, fn), encoding="utf-8") as fh:
            text = fh.read()
        with open(os.path.join(truth_dir, doc_id + ".json"), encoding="utf-8") as fh:
            truth = json.load(fh)
        for s in truth["identifiers"] + truth.get("negatives_not_phi", []):
            assert text[s["start"]:s["end"]] == s["text"], "ground truth mismatch in " + doc_id
        out.append((doc_id, text, truth))
    if limit:
        by_type = {}
        order = []
        for d in out:
            t = d[2]["type"]
            if t not in by_type:
                by_type[t] = []
                order.append(t)
            by_type[t].append(d)
        picked = []
        while len(picked) < min(limit, len(out)):
            for t in order:
                if by_type[t] and len(picked) < limit:
                    picked.append(by_type[t].pop(0))
        out = sorted(picked, key=lambda d: d[0])
    return out


def md(s):
    return str(s).replace("|", "\\|").replace("`", "'")


def main():
    ap = argparse.ArgumentParser(description="PHI de-identification test (synthetic data only)")
    ap.add_argument("--base-url", default=os.environ.get("PHI_BASE_URL", "http://127.0.0.1:8080/v1"))
    ap.add_argument("--model", default=None, help="model id (default: first id from GET /v1/models)")
    ap.add_argument("--limit", type=int, default=None, help="only run this many documents (smoke test)")
    ap.add_argument("--timeout", type=float, default=300, help="seconds per request (default 300)")
    ap.add_argument("--retries", type=int, default=2, help="retries per request after a failure (default 2)")
    ap.add_argument("--max-tokens", type=int, default=6000)
    ap.add_argument("--out", default=None, help="results folder (default: results, results_rules or results_union)")
    ap.add_argument("--mode", choices=["llm", "rules", "union"], default="llm",
                    help="llm: model only (default); rules: deterministic rules only, no model needed; "
                         "union: redact everything the rules OR the model flag")
    ap.add_argument("--llm-raw", default=None,
                    help="reuse model answers from an earlier run's raw.jsonl instead of calling the model "
                         "(llm and union modes)")
    ap.add_argument("--presidio", action="store_true",
                    help="add Microsoft Presidio + spaCy name/place detection to the rules (needs presidio-analyzer)")
    args = ap.parse_args()
    if args.out is None:
        args.out = os.path.join(HERE, {"llm": "results", "rules": "results_rules", "union": "results_union"}[args.mode])

    llm_cache = None
    if args.llm_raw:
        if args.mode == "rules":
            print("Note: --llm-raw is ignored in rules mode.")
        else:
            llm_cache = load_llm_raw(args.llm_raw)
            if not llm_cache:
                print("ERROR: no usable model answers in %s" % args.llm_raw)
                return 2
    rules_fn = None
    if args.mode in ("rules", "union"):
        sys.path.insert(0, HERE)
        if args.presidio:
            from phi_rules.presidio_layer import find_phi_with_presidio as rules_fn
        else:
            from phi_rules import find_phi as rules_fn

    model = None
    if args.mode != "rules" and llm_cache is None:
        try:
            model = args.model or get_default_model(args.base_url, timeout=30)
        except Exception as e:
            print("ERROR: could not reach the model server at %s (%s)." % (args.base_url, e))
            print("Make sure mlx_lm.server is running on the Mac mini, then run this again.")
            print("(To score the rules alone, add --mode rules. To reuse an earlier model run, add --llm-raw PATH.)")
            return 2
    elif llm_cache is not None:
        model = next(iter(llm_cache.values())).get("model") or "cached"
    llm_label = model
    rules_label = "rules engine" + (" + Presidio" if args.presidio else "")
    model = {"llm": "%s" % llm_label, "rules": rules_label,
             "union": "union of %s%s and %s" % (llm_label, " (cached answers)" if llm_cache else "", rules_label)}[args.mode]

    docs = load_docs(args.limit)
    os.makedirs(args.out, exist_ok=True)
    raw_path = os.path.join(args.out, "raw.jsonl")
    print("Model: %s" % model)
    print("Documents: %d%s" % (len(docs), " (smoke run)" if args.limit else ""))

    totals = {"gt": 0, "full": 0, "exact": 0, "partial": 0, "found_any": 0, "preds": 0,
              "preds_tp": 0, "preds_unlocated": 0, "neg": 0, "neg_bad": 0,
              "pred_chars": 0, "pred_chars_in_ids": 0, "id_chars": 0, "id_chars_covered": 0,
              "cat_correct": 0}
    per_cat = dict((c, {"gt": 0, "full": 0, "exact": 0}) for c in CATEGORIES)
    missed, over, false_pos, errors, parse_issues, times = [], [], [], [], [], []
    t_start = time.time()

    with open(raw_path, "w", encoding="utf-8") as raw:
        for n, (doc_id, text, truth) in enumerate(docs, 1):
            llm_items, rule_items = [], []
            if args.mode == "rules":
                res = {"content": "", "reasoning": "", "finish_reason": None, "usage": None,
                       "seconds": None, "attempts": 0, "error": None}
                status = "ok"
            elif llm_cache is not None:
                rec = llm_cache.get(doc_id)
                if rec is None:
                    res = {"content": "", "reasoning": "", "finish_reason": None, "usage": None, "seconds": None,
                           "attempts": 0, "error": "no cached model answer for this document"}
                    status = "error"
                else:
                    res = {"content": rec.get("response", ""), "reasoning": rec.get("reasoning", ""),
                           "finish_reason": rec.get("finish_reason"), "usage": rec.get("usage"),
                           "seconds": rec.get("seconds"), "attempts": rec.get("attempts"), "error": rec.get("error")}
                    llm_items = rec.get("parsed_predictions") or []
                    status = rec.get("parse_status") or "ok"
            else:
                res = call_model(args.base_url, llm_label, text, args.timeout, args.retries, args.max_tokens)
                llm_items, status = extract_identifiers(res["content"]) if not res["error"] else ([], "error")
            if rules_fn is not None:
                t_r = time.time()
                rule_items = [{"text": sp["text"], "category": sp["category"], "start": sp["start"],
                               "end": sp["end"], "rule": sp.get("rule")} for sp in rules_fn(text)]
                if args.mode == "rules":
                    res["seconds"] = round(time.time() - t_r, 3)
            items = llm_items + rule_items
            if res["error"]:
                errors.append((doc_id, res["error"]))
            elif status != "ok":
                parse_issues.append((doc_id, status))
            sc = score_document(text, truth, items)
            if res["seconds"] is not None:
                times.append(res["seconds"])

            for g in sc["gt"]:
                totals["gt"] += 1
                per_cat[g["category"]]["gt"] += 1
                if g["full"]:
                    totals["full"] += 1
                    per_cat[g["category"]]["full"] += 1
                if g["exact"]:
                    totals["exact"] += 1
                    per_cat[g["category"]]["exact"] += 1
                if g["partial"]:
                    totals["partial"] += 1
                if g["coverage"] > 0:
                    totals["found_any"] += 1
                    if g["category_correct"]:
                        totals["cat_correct"] += 1
                if not g["full"]:
                    missed.append((doc_id, g["category"], g["text"], "partial" if g["partial"] else "missed"))
            for p in sc["preds"]:
                totals["preds"] += 1
                if not p["located"]:
                    totals["preds_unlocated"] += 1
                    false_pos.append((doc_id, p["text"], "not found in document"))
                if p["overlaps_identifier"]:
                    totals["preds_tp"] += 1
                elif p["located"] and not p["overlaps_negative_only"]:
                    false_pos.append((doc_id, p["text"], "not an identifier"))
            for ng in sc["negs"]:
                totals["neg"] += 1
                if ng["over_redacted"]:
                    totals["neg_bad"] += 1
                    over.append((doc_id, ng["text"]))
            for k in ("pred_chars", "pred_chars_in_ids", "id_chars", "id_chars_covered"):
                totals[k] += sc[k]

            raw.write(json.dumps({
                "doc_id": doc_id, "type": truth["type"], "model": model,
                "seconds": res["seconds"], "attempts": res["attempts"], "error": res["error"],
                "finish_reason": res["finish_reason"], "usage": res["usage"],
                "response": res["content"], "reasoning": res["reasoning"],
                "parse_status": status, "parsed_predictions": llm_items, "rule_predictions": rule_items,
                "mode": args.mode,
                "score": sc,
            }, ensure_ascii=False) + "\n")
            raw.flush()
            found = sum(1 for g in sc["gt"] if g["full"])
            print("  [%d/%d] %s (%s): %d/%d identifiers fully found, %.1fs%s" % (
                n, len(docs), doc_id, truth["type"], found, len(sc["gt"]), res["seconds"] or 0.0,
                "  ERROR " + res["error"] if res["error"] else ("  parse " + status if status != "ok" else "")))

    elapsed = time.time() - t_start
    recall = pct(totals["full"], totals["gt"])
    exact_recall = pct(totals["exact"], totals["gt"])
    precision = pct(totals["preds_tp"], totals["preds"])
    char_precision = pct(totals["pred_chars_in_ids"], totals["pred_chars"])
    char_recall = pct(totals["id_chars_covered"], totals["id_chars"])
    neg_rate = pct(totals["neg_bad"], totals["neg"])
    cat_acc = pct(totals["cat_correct"], totals["found_any"])

    lines = []
    w = lines.append
    w("# PHI de-identification test report")
    w("")
    w("All documents are **synthetic** (fake names, 555 phone numbers, example.com emails). No real patient data.")
    w("")
    w("- Run time: %s (Mac local time)" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))
    w("- Model: `%s`" % model)
    w("- Server: %s" % args.base_url)
    w("- Documents scored: %d%s" % (len(docs), " (smoke run, --limit %d)" % args.limit if args.limit else ""))
    w("- Total time: %.1f min%s" % (elapsed / 60.0, "; average %.1f s per document" % (sum(times) / len(times)) if times else ""))
    if errors:
        w("- **Request errors:** %d document(s) failed after retries: %s" % (len(errors), ", ".join(d for d, _ in errors)))
    if parse_issues:
        w("- Responses needing fallback parsing or unparseable: %s" % ", ".join("%s (%s)" % p for p in parse_issues))
    w("")
    w("## Headline")
    w("")
    w("| Metric | Value |")
    w("|---|---|")
    w("| **Identifier recall (fully covered) - key metric** | **%s** (%d of %d) |" % (fmt_pct(recall), totals["full"], totals["gt"]))
    w("| Identifier recall (exact span text) | %s (%d of %d) |" % (fmt_pct(exact_recall), totals["exact"], totals["gt"]))
    w("| Identifiers only partly covered | %d |" % totals["partial"])
    w("| Character-level recall | %s |" % fmt_pct(char_recall))
    w("| Precision (predicted spans that touch a real identifier) | %s (%d of %d) |" % (fmt_pct(precision), totals["preds_tp"], totals["preds"]))
    w("| Character-level precision | %s |" % fmt_pct(char_precision))
    w("| Category correct (among identifiers found at least partly) | %s |" % fmt_pct(cat_acc))
    w("| Over-redaction of non-PHI negatives | %s (%d of %d) |" % (fmt_pct(neg_rate), totals["neg_bad"], totals["neg"]))
    w("| Predicted spans not found in the document | %d |" % totals["preds_unlocated"])
    w("")
    w("Recall = share of real identifiers the model found. For de-identification, a missed identifier is a leak, so recall is the key number. An identifier counts as found when the model's spans cover all of it (it may be split into pieces, e.g. first and last name). Precision = share of the model's spans that really are identifiers; low precision means over-redaction.")
    w("")
    w("## Recall by category")
    w("")
    w("| Category | Identifiers | Fully found | Recall | Exact-span recall |")
    w("|---|---|---|---|---|")
    for c in CATEGORIES:
        pc = per_cat[c]
        w("| %s | %d | %d | %s | %s |" % (CATEGORY_LABELS[c], pc["gt"], pc["full"],
                                         fmt_pct(pct(pc["full"], pc["gt"])), fmt_pct(pct(pc["exact"], pc["gt"]))))
    w("")
    w("## Missed identifiers (%d)" % len(missed))
    w("")
    if missed:
        w("| Document | Category | Identifier text | Status |")
        w("|---|---|---|---|")
        for doc_id, cat, txt, st in missed:
            w("| %s | %s | `%s` | %s |" % (doc_id, cat, md(txt), st))
    else:
        w("None.")
    w("")
    w("## Over-redacted negatives (not PHI, but flagged) (%d)" % len(over))
    w("")
    if over:
        for doc_id, txt in over:
            w("- %s: `%s`" % (doc_id, md(txt)))
    else:
        w("None.")
    w("")
    w("## Other false positives (%d)" % len(false_pos))
    w("")
    if false_pos:
        for doc_id, txt, why in false_pos:
            w("- %s: `%s` (%s)" % (doc_id, md(txt), why))
    else:
        w("None.")
    w("")
    w("Raw per-document responses and scores: `results/raw.jsonl`.")
    report_path = os.path.join(args.out, "report.md")
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(("\n".join(lines) + "\n").replace("`", chr(96)))
    # restore fence regex placeholder
    print("")
    print("==== SUMMARY ====")
    print("Identifier recall (key metric): %s (%d/%d fully found)" % (fmt_pct(recall), totals["full"], totals["gt"]))
    print("Precision: %s | Over-redacted non-PHI negatives: %s (%d/%d)" % (fmt_pct(precision), fmt_pct(neg_rate), totals["neg_bad"], totals["neg"]))
    weak = sorted(((pct(per_cat[c]["full"], per_cat[c]["gt"]), c) for c in CATEGORIES if per_cat[c]["gt"]),
                  key=lambda x: (x[0] if x[0] is not None else 0))[:3]
    if weak:
        print("Weakest categories: " + ", ".join("%s %s" % (CATEGORY_LABELS[c], fmt_pct(p)) for p, c in weak))
    print("Missed identifiers: %d (listed in report)" % len(missed))
    if errors:
        print("Request errors: %d" % len(errors))
    print("Report: %s" % report_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
