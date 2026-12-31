# PHI de-identification test kit (synthetic data only)

This kit measures how well a local language model finds HIPAA Safe Harbor identifiers in clinical documents. **Every document is synthetic.** Names, addresses and numbers are invented; phone and fax numbers use the fictional 555-01xx range, SSNs use the never-issued 900-999 area, emails and URLs use example.com/.org/.net, and IP addresses use the documentation ranges. No real patient records are included.

## Run it (Mac mini)

The model server (`mlx_lm.server`) must be running on port 8080. Then paste the one-line command from the chat. It downloads this kit into `~/phi-deid-test` and runs the full test. Results are written to `~/phi-deid-test/results/report.md`.

Manual run, from inside the folder:

    python3 run_test.py              # all documents
    python3 run_test.py --limit 3    # quick smoke run

Options: `--base-url` (default http://127.0.0.1:8080/v1), `--model` (default: first id from GET /v1/models), `--timeout` seconds per request (default 300), `--retries` (default 2), `--max-tokens` (default 6000).

Only Python 3 standard library is used. No pip installs.

## What it does

For each document, the model is asked (temperature 0) to return a JSON list of identifier spans with categories. `<think>` reasoning, markdown fences, surrounding prose and trailing commas are handled. Each span is located in the document and compared with the ground truth.

- **Recall (key metric):** share of real identifiers fully covered by the model's spans. A miss is a leak.
- **Precision:** share of the model's spans that touch a real identifier.
- **Over-redaction:** share of non-PHI negatives (drug names, eponymous diseases, ordinary words like "Will") that the model flagged.
- Every missed identifier is listed with its document and category.

## Files

- `data/docs/doc_XX.txt`: synthetic documents
- `data/truth/doc_XX.json`: ground truth spans (text, category, start, end) and negatives
- `data/manifest.json`: counts
- `generate_data.py`: regenerates the data deterministically (seed 20261231)
- `run_test.py`: runs and scores the test
- `selftest/`: mock servers used to verify scoring without the real model


## Rules layer (branch `rules-layer`)

A deterministic rules engine in `phi_rules/` finds the HIPAA Safe Harbor identifiers that have a recognisable shape or context: SSNs, phone and fax numbers, emails, URLs, IPv4/IPv6, MRN / health plan / account / license / certificate numbers, device serials, VINs and plates, biometric template IDs, photo file names, dates in many formats (the whole date is redacted, year included, as the ground truth expects), ZIP codes, street addresses, cities and counties, ages 90 and over, and names. Names use context (`Patient:`, `Dr.`, `Dear`, `, MD`, "her son ..."), US Census first-name and surname lists, and propagation (once "Leonard Gundersen" is found, every later "Leonard" is too). Ordinary words that are also names (Will, May, Rose, Hope) are only redacted when the context says they are names, and eponyms ("Parkinson's disease", "Hodgkin lymphoma") never are.

Standard library only. The same text always gives the same result. Keywords tolerate OCR errors (`D0B`, `Te1`, `SER1AL`).

### Run it on the Mac mini (union of rules + the model's last run)

One command. It downloads this branch next to your existing kit and scores the union of the rules and the answers your model already gave in `~/phi-deid-test/results/raw.jsonl` (no model server needed, takes seconds):

    cd ~ && curl -sL https://github.com/Dyltron1980/phi-deid-test/archive/refs/heads/rules-layer.tar.gz | tar xz && cd phi-deid-test-rules-layer && python3 run_test.py --mode union --llm-raw ~/phi-deid-test/results/raw.jsonl

The report is written to `~/phi-deid-test-rules-layer/results_union/report.md`. If you work from a git clone instead: `git fetch && git checkout rules-layer && python3 run_test.py --mode union --llm-raw results/raw.jsonl`.

### Modes

    python3 run_test.py --mode rules                       # rules only, no model needed
    python3 run_test.py --mode llm                         # model only (the original test, default)
    python3 run_test.py --mode union                       # call the model now and redact rules OR model spans
    python3 run_test.py --mode union --llm-raw PATH        # reuse an earlier model run's raw.jsonl
    python3 run_test.py --mode rules --presidio            # add Microsoft Presidio + spaCy (optional, needs pip)

Results go to `results/`, `results_rules/` or `results_union/` so an earlier model run is never overwritten.

To redact a single file: `python3 redact_file.py note.txt` (black bars) or `--style tag` (`[NAME]`, `[DATE]` ...).

### Tests

    python3 -m unittest discover -s tests -v

`tests/test_rules.py` has tests for each recognizer, written for general formats rather than the strings in the test set, including things that must NOT be flagged (blood pressure 120/80, "you may go", lab values, eponyms). `tests/test_handwritten.py` runs four hand-written notes in styles the generator does not produce.

### Results on this box (Dec 31, 2026)

| | Model only (Mac mini run) | Rules only | Rules + Presidio |
|---|---|---|---|
| Recall (fully covered) | 81.6% (473/580) | 100.0% (580/580) | 100.0% |
| Precision | 90.6% | 98.0% | 97.5% |
| Over-redacted negatives | 17.9% (22/123) | 0.0% (0/123) | 0.8% (1/123) |

Held-out check: the 41 documents come from one generator, so the rules were checked on three fresh sets made with other seeds (7, 424242, 99). Seeds 7 and 424242 first scored 99.3% and 99.7%; their misses (a 5-character plate, a surname that is also a street word, a two-word town in free text) were fixed with general rules. Seed 99 was never looked at and scored 100.0%. All of these sets share the generator's templates, so they are **not** a real-world test: real clinical notes will score lower until the rules are run on a real de-identification corpus (for example the n2c2/i2b2 2014 set, which needs a data use agreement).

The 12 remaining false positives are the clinic's own letterhead address, which the ground truth does not count as patient PHI.

Presidio (MIT license) is wired in as an optional layer (`phi_rules/presidio_layer.py`, our rules registered as a custom Presidio recognizer). On these documents it found nothing the rules missed and added over-redaction, so it is off by default.

### Licenses of bundled lists

- `phi_rules/lists/first_names.txt`: US Census Bureau 1990 first names (public domain, US government work).
- `phi_rules/lists/surnames.txt`: US Census Bureau 2010 surnames, top 50,000 (public domain).
- `phi_rules/lists/common_words.txt`: SCOWL size 35 English words (permissive license, see `phi_rules/lists/SCOWL-Copyright.txt`).

