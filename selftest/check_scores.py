import json, os, random, sys
sys.path.insert(0, '.')
from run_test import extract_identifiers

def check(mode):
    rows = [json.loads(l) for l in open('results_selftest_%s/raw.jsonl' % mode)]
    gt_total = full = 0
    pred_total = pred_tp = 0
    neg_total = neg_bad = 0
    retried = 0
    parse = {}
    for row in rows:
        doc = open('data/docs/%s.txt' % row['doc_id']).read()
        truth = json.load(open('data/truth/%s.json' % row['doc_id']))
        ids, negs = truth['identifiers'], truth['negatives_not_phi']
        items, st = extract_identifiers(row['response'])
        parse[st] = parse.get(st, 0) + 1
        if row['attempts'] > 1:
            retried += 1
        # expected predictions from the mock's own rules
        if mode == 'noisy':
            idx = int(row['doc_id'].split('_')[1])
            exp = []
            for k, g in enumerate(ids):
                if k % 7 == 3:
                    continue
                t = g['text']
                if g['category'] == 'name' and k % 5 == 1 and ' ' in t and ',' not in t:
                    t = t.split(' ')[0]
                exp.append(t)
            exp += [n['text'] for k, n in enumerate(negs) if k % 3 == 0]
            exp.append('Zzyzx Nonexistent %d' % idx)
            got = [p['text'] for p in items]
            assert sorted(exp) == sorted(got), (row['doc_id'], sorted(exp), sorted(got))
        else:
            assert sorted(g['text'] for g in ids) == sorted(p['text'] for p in items), row['doc_id']
        # independent coverage: for each predicted text, find occurrences; if listed fewer times than it occurs,
        # we cannot simply mark all. Use exact-occurrence counting by matching counts.
        from collections import Counter
        counts = Counter(p['text'] for p in items)
        covered = [False] * len(doc)
        for t, c in counts.items():
            occ = []
            pos = doc.find(t)
            while pos != -1:
                occ.append((pos, pos + len(t)))
                pos = doc.find(t, pos + 1)
            if not occ:
                continue
            if len(occ) > c:
                # choose occurrences overlapping identifiers not covered by other predictions: approximate by
                # preferring occurrences that coincide with an identifier span or lie inside one, in order of
                # identifier coverage not otherwise covered. Compute later iteratively.
                pass
            for a, b in occ[:c] if len(occ) > c else occ:
                for i in range(a, b):
                    covered[i] = True
        # NOTE: occurrence choice above is naive; compare only when no predicted text is ambiguous
        ambiguous = False
        for t, c in counts.items():
            n_occ = 0
            pos = doc.find(t)
            while pos != -1:
                n_occ += 1
                pos = doc.find(t, pos + 1)
            if n_occ > c:
                ambiguous = True
        for g in ids:
            gt_total += 1
            chars = [i for i in range(g['start'], g['end']) if not doc[i].isspace()]
            if all(covered[i] for i in chars):
                full += 1
        for p in items:
            pred_total += 1
            if p['text'] in doc:
                for g in ids:
                    if p['text'] in doc[g['start']:g['end']] or doc[g['start']:g['end']] in p['text']:
                        pred_tp += 1
                        break
        for n in negs:
            neg_total += 1
        row['_amb'] = ambiguous
    print(mode, 'docs', len(rows), 'parse', parse, 'retried', retried)
    print('  independent naive recall %.1f%% (%d/%d)' % (100.0 * full / gt_total, full, gt_total))
    print('  ambiguous docs', sum(1 for r in rows if r['_amb']))
    # runner numbers
    rep = open('results_selftest_%s/report.md' % mode).read()
    for line in rep.splitlines():
        if 'key metric' in line or 'Precision (' in line or 'Over-redaction' in line or 'Category correct' in line:
            print('  runner:', line)

check('perfect')
check('noisy')
