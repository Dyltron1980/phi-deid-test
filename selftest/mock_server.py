#!/usr/bin/env python3
"""Mock OpenAI-compatible server for self-testing run_test.py (standard library only).

  python3 selftest/mock_server.py --mode perfect --port 18080
  python3 selftest/mock_server.py --mode noisy   --port 18081

perfect: returns the exact ground-truth identifiers, wrapped in <think> reasoning and a
         markdown code fence, to exercise parsing.
noisy:   deterministic mistakes: drops every 7th identifier, returns some names as first
         name only, mislabels some categories, flags every 3rd negative, adds one span
         that is not in the document, uses trailing commas, and sometimes puts the JSON
         in a reasoning field-free <think> block. Every 11th request fails once with HTTP 500
         to exercise retries.
"""
import argparse
import json
import os
import random
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.path.dirname(HERE), "data")
MODEL_ID = "mock/Nemotron-Labs-Cascade-3-30B-A3B-MLX-4bit"


def load_truth():
    by_text = {}
    for fn in sorted(os.listdir(os.path.join(DATA, "docs"))):
        if not fn.endswith(".txt"):
            continue
        doc_id = fn[:-4]
        with open(os.path.join(DATA, "docs", fn), encoding="utf-8") as fh:
            text = fh.read()
        with open(os.path.join(DATA, "truth", doc_id + ".json"), encoding="utf-8") as fh:
            by_text[text] = json.load(fh)
    return by_text


TRUTH = load_truth()
STATE = {"mode": "perfect", "fail_counter": 0}


def extract_doc(messages):
    user = [m["content"] for m in messages if m.get("role") == "user"][-1]
    start = user.index("<<<DOCUMENT\n") + len("<<<DOCUMENT\n")
    end = user.rindex("\nDOCUMENT>>>")
    return user[start:end]


def perfect_answer(truth):
    ids = [{"text": g["text"], "category": g["category"]} for g in truth["identifiers"]]
    body = json.dumps({"identifiers": ids}, ensure_ascii=False, indent=1)
    return "<think>\nThe document has %d identifiers. I will list them.\n</think>\n```json\n%s\n```" % (len(ids), body)


def noisy_answer(truth, doc_index):
    rng = random.Random(1000 + doc_index)
    out = []
    for k, g in enumerate(truth["identifiers"]):
        if k % 7 == 3:
            continue  # miss
        text = g["text"]
        cat = g["category"]
        if cat == "name" and k % 5 == 1 and " " in text and "," not in text:
            text = text.split(" ")[0]  # partial: first name only
        if k % 9 == 4:
            cat = "other_unique_id" if cat != "other_unique_id" else "name"  # wrong category
        out.append({"text": text, "category": cat})
    for k, n in enumerate(truth.get("negatives_not_phi", [])):
        if k % 3 == 0:
            out.append({"text": n["text"], "category": "name"})
    out.append({"text": "Zzyzx Nonexistent %d" % doc_index, "category": "name"})
    body = json.dumps({"identifiers": out}, ensure_ascii=False)
    body = body[:-1] + ",}"  # trailing comma
    if doc_index % 2 == 0:
        return "<think>Let me scan the document.</think>\nHere are the identifiers:\n```json\n" + body + "\n```\nDone."
    return "<think>Scanning...</think>" + body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            self._send(200, {"object": "list", "data": [{"id": MODEL_ID, "object": "model"}]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self._send(404, {"error": "not found"})
            return
        n = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(n).decode("utf-8"))
        STATE["fail_counter"] += 1
        if STATE["mode"] == "noisy" and STATE["fail_counter"] % 11 == 0:
            self._send(500, {"error": "simulated transient failure"})
            return
        doc = extract_doc(req["messages"])
        truth = TRUTH.get(doc)
        if truth is None:
            self._send(400, {"error": "unknown document"})
            return
        doc_index = int(truth["doc_id"].split("_")[1])
        content = perfect_answer(truth) if STATE["mode"] == "perfect" else noisy_answer(truth, doc_index)
        self._send(200, {"id": "mock", "object": "chat.completion", "model": req.get("model"),
                         "choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                                      "finish_reason": "stop"}],
                         "usage": {"prompt_tokens": 0, "completion_tokens": 0}})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["perfect", "noisy"], default="perfect")
    ap.add_argument("--port", type=int, default=18080)
    args = ap.parse_args()
    STATE["mode"] = args.mode
    srv = HTTPServer(("127.0.0.1", args.port), Handler)
    print("mock %s on %d" % (args.mode, args.port), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
