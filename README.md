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
