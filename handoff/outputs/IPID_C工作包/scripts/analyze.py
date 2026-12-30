#!/usr/bin/env python3
"""Offline descriptive IPID and connection-detection metrics. No network access."""
import argparse
from collections import defaultdict
import csv
import json
import math
import pathlib
import statistics


def number(value):
    text = str(value).strip()
    if text.lower() in ('true', 'set'):
        return 1
    if text.lower() in ('false', 'not set', ''):
        return 0
    return int(text, 16) if text.lower().startswith('0x') else int(text)


def ratio(a, b):
    return a / b if b else None


def wilson(success, total):
    if not total:
        return None
    z = 1.959963984540054
    p = success / total
    d = 1 + z * z / total
    center = (p + z * z / (2 * total)) / d
    width = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d
    return [max(0, center - width), min(1, center + width)]


def ipid_summary(rows):
    groups = defaultdict(list)
    excluded = 0
    for row in rows:
        if number(row.get('mf') or 0) or number(row.get('frag_offset') or 0):
            excluded += 1
            continue
        proto = str(row['proto'])
        prefix = 'tcp' if proto == '6' else 'udp'
        key = (row['src'], row['dst'], proto, row['df'], row.get(prefix+'_sport', ''),
               row.get(prefix+'_dport', ''), row.get('tcp_flags', '') if proto == '6' else '')
        groups[key].append((float(row['timestamp']), number(row['ipid'])))
    result = []
    for key, samples in sorted(groups.items()):
        ids = [x[1] for x in sorted(samples)]
        deltas = [(b - a) % 65536 for a, b in zip(ids, ids[1:])]
        result.append(dict(zip(['src', 'dst', 'proto', 'df', 'sport', 'dport', 'tcp_flags'], key),
                           n=len(ids), zero_ratio=ratio(ids.count(0), len(ids)), unique_count=len(set(ids)),
                           delta_plus1_ratio=ratio(deltas.count(1), len(deltas)),
                           median_delta=statistics.median(deltas) if deltas else None))
    return {'input_n': len(rows), 'excluded_fragment_packets': excluded, 'groups': result,
            'interpretation': 'Descriptive evidence only. Random-looking values do not prove cryptographic randomness. Groups with n < 30 are preliminary.'}


def trial_summary(rows):
    result = []
    groups = defaultdict(list)
    for row in rows:
        if row['truth'] not in ['present', 'absent'] or row['prediction'] not in ['present', 'absent', 'unknown']:
            raise ValueError('Invalid truth or prediction')
        groups[(row['run_id'], row['condition'])].append(row)
    for (run, condition), block in sorted(groups.items()):
        tp = sum(x['truth'] == 'present' and x['prediction'] == 'present' for x in block)
        tn = sum(x['truth'] == 'absent' and x['prediction'] == 'absent' for x in block)
        fp = sum(x['truth'] == 'absent' and x['prediction'] == 'present' for x in block)
        fn = sum(x['truth'] == 'present' and x['prediction'] == 'absent' for x in block)
        up = sum(x['truth'] == 'present' and x['prediction'] == 'unknown' for x in block)
        un = sum(x['truth'] == 'absent' and x['prediction'] == 'unknown' for x in block)
        n = len(block)
        times = sorted(float(x['elapsed_ms']) for x in block)
        result.append({'run_id': run, 'condition': condition, 'n': n,
                       'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn, 'unknown_positive': up, 'unknown_negative': un,
                       'coverage': ratio(n-up-un, n), 'accuracy_resolved': ratio(tp+tn, tp+tn+fp+fn),
                       'correct_per_all_trials': ratio(tp+tn, n), 'correct_wilson95': wilson(tp+tn, n),
                       'recall_resolved': ratio(tp, tp+fn), 'recall_per_all_positive': ratio(tp, tp+fn+up),
                       'FPR_resolved': ratio(fp, fp+tn), 'FP_per_all_negative': ratio(fp, fp+tn+un),
                       'unknown_rate': ratio(up+un, n), 'latency_median_ms': statistics.median(times),
                       'latency_p95_ms': times[max(0, math.ceil(.95*n)-1)],
                       'total_probes': sum(int(x['probes_sent']) for x in block)})
    return {'groups': result, 'note': 'Each row must be one independently established trial, not one probe. Wilson intervals assume independent trials. Do not pool sessions without discussing dependence.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('kind', choices=['ipid', 'trials'])
    p.add_argument('csv')
    p.add_argument('--out', required=True)
    a = p.parse_args()
    with open(a.csv, newline='', encoding='utf-8-sig') as f:
        rows = list(csv.DictReader(f))
    result = ipid_summary(rows) if a.kind == 'ipid' else trial_summary(rows)
    path = pathlib.Path(a.out); path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(path)


if __name__ == '__main__':
    main()
