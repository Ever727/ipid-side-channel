#!/usr/bin/env python3
"""Export the macOS runs into the shared templates/ schema for group merge.

Reads derived/packets_*.csv and data/*/events.json, writes handoff/ only.
No third-party dependency; safe to run with the system python3.
"""
import csv
import datetime
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKAGE = ROOT.parent / 'IPID_C_本机成果_20261201'
HANDOFF = ROOT / 'handoff'

RUNS = [
    ('mechanism', 'macos15_mechanism_20261201'),
    ('tcp_final', 'macos15_tcp_20261201'),
    ('crossflow_final', 'macos15_crossflow_20261201'),
    ('reassembly', 'macos15_reassembly_20261201'),
    ('fragmentation', 'macos15_fragmentation_20261201'),
]

ENV_FIELDS = ['run_id', 'date', 'os', 'os_build', 'kernel', 'architecture', 'vm_platform',
              'network_mode', 'server_ip', 'client_ip', 'observer_ip', 'rfc6864',
              'patch_evidence', 'pcap_file', 'notes']
PKT_FIELDS = ['frame', 'timestamp', 'src', 'dst', 'proto', 'ipid', 'df', 'mf', 'frag_offset',
              'tcp_sport', 'tcp_dport', 'tcp_flags', 'udp_sport', 'udp_dport']
TRIAL_FIELDS = ['run_id', 'condition', 'truth', 'prediction', 'elapsed_ms', 'probes_sent', 'status', 'notes']

NOTES = {
    'mechanism': ('atomic=0 / non-atomic=random; DF=0 4096 pkts, DF=1 1000 pkts; '
                  'udp_other_destination failed (errno 49, 127.0.0.2 not assigned); '
                  'large DF=0 sub-batch failed EMSGSIZE (sent=0)'),
    'tcp_final': ('20 present / 20 absent; observer IPID delta all 0; '
                  'server uses challenge ACK when present, RST when absent; '
                  'all responses atomic (DF=1, IPID=0); 20/20 connections survived'),
    'crossflow_final': ('observer flow A vs target flow B burst 0/16; '
                        'global-counter prediction matched 0/60; independent random per packet'),
    'reassembly_final': ('manual fragments with chosen IDs; same ID reassembles in both orders, '
                         'mismatched ID always dropped'),
    'fragmentation': ('DF=0 32KB: 5/5 delivered but captured as single 32028B frames (MF=0) '
                      '-> no fragmentation actually occurred on lo0; DF=1 32KB: 5/5 EMSGSIZE'),
}


def read_rows(path):
    with path.open(newline='') as handle:
        return list(csv.DictReader(handle))


def bit(value):
    return '1' if value == 'True' else '0'


def packet_rows(rows):
    out = []
    for frame, row in enumerate(rows, 1):
        proto = row['protocol']
        sport = dport = ''
        if proto in ('6', '17') and row['source_port']:
            sport, dport = row['source_port'], row['destination_port']
        flags = ''
        if proto == '6' and row['tcp_flags']:
            flags = '0x%02X' % int(row['tcp_flags'])
        out.append({
            'frame': frame, 'timestamp': row['time'], 'src': row['source_ip'],
            'dst': row['destination_ip'], 'proto': proto, 'ipid': row['ip_id'],
            'df': bit(row['df']), 'mf': bit(row['mf']), 'frag_offset': row['frag_offset'],
            'tcp_sport': sport if proto == '6' else '',
            'tcp_dport': dport if proto == '6' else '',
            'tcp_flags': flags,
            'udp_sport': sport if proto == '17' else '',
            'udp_dport': dport if proto == '17' else '',
        })
    return out


def environment_rows():
    rows = []
    for suite, run_id in RUNS:
        data = PACKAGE / 'data' / suite
        env = json.loads((data / 'environment.json').read_text())
        date = datetime.datetime.fromtimestamp(env['started']).strftime('%Y-%m-%d')
        build = ''
        for line in env['sw_vers'].splitlines():
            if line.startswith('ProductVersion'):
                build = line.split(':')[1].strip()
            elif line.startswith('BuildVersion'):
                build += ' (%s)' % line.split(':')[1].strip()
        rows.append({
            'run_id': run_id, 'date': date, 'os': 'macOS', 'os_build': build,
            'kernel': 'Darwin 24.6.0 / XNU 11417.140.69~1', 'architecture': 'arm64',
            'vm_platform': 'physical host', 'network_mode': 'loopback (lo0)',
            'server_ip': '127.0.0.1', 'client_ip': '127.0.0.1', 'observer_ip': '127.0.0.1',
            'rfc6864': '1',
            'patch_evidence': 'kernel 24.6.0 maps to XNU 11417.140.69; ip_id.c has no 4096-entry reserve queue',
            'pcap_file': 'outputs/IPID_C_本机成果_20261201/data/%s/capture.pcap' % suite,
            'notes': NOTES.get(suite, ''),
        })
    return rows


def tcp_trials():
    events = json.loads((PACKAGE / 'data' / 'tcp_final' / 'events.json').read_text())
    rows = []
    for event in events:
        if event.get('status') != 'valid':
            rows.append({'run_id': 'macos15_tcp_20261201', 'condition': 'tcp_state_probe',
                         'truth': event.get('truth', ''), 'prediction': 'invalid',
                         'elapsed_ms': '', 'probes_sent': '', 'status': event.get('status', ''),
                         'notes': event.get('error', '')})
            continue
        span = sum(r['end'] - r['start'] for r in event['rounds']) * 1000
        deltas = []
        for event_row in read_rows(PACKAGE / 'derived' / 'tcp_rounds.csv'):
            if event_row['trial'] == str(event['trial']):
                deltas.append(event_row['observer_delta'])
        # 判定规则：观察者 IPID 增量 > 0 才判为"连接存在"；全为 0 则无法判定。
        prediction = 'present' if any(d not in ('', '0') for d in deltas) else 'undetermined'
        rows.append({
            'run_id': 'macos15_tcp_20261201', 'condition': 'tcp_state_probe',
            'truth': event['truth'], 'prediction': prediction,
            'elapsed_ms': '%.1f' % span, 'probes_sent': '6',
            'status': 'valid',
            'notes': 'observer_delta=%s; rule=delta>0 means present' % '/'.join(deltas),
        })
    return rows


def crossflow_trials():
    events = json.loads((PACKAGE / 'data' / 'crossflow_final' / 'events.json').read_text())
    seen = {row['trial']: row for row in read_rows(PACKAGE / 'derived' / 'crossflow_trials.csv')}
    rows = []
    for event in events:
        row = seen[str(event['trial'])]
        matched = row['global_counter_match'] == 'True'
        rows.append({
            'run_id': 'macos15_crossflow_20261201',
            'condition': 'target_burst_%d' % event['burst'],
            'truth': 'independent',
            'prediction': 'shared_counter' if matched else 'independent',
            'elapsed_ms': '%.1f' % ((event['end'] - event['start']) * 1000),
            'probes_sent': '2', 'status': 'valid',
            'notes': 'delta=%s; global_counter_prediction=%s' % (row['delta_mod_65536'], row['global_counter_prediction']),
        })
    return rows


def reassembly_trials():
    events = json.loads((PACKAGE / 'data' / 'reassembly' / 'events.json').read_text())
    truth = {'in_order': 'reassemble', 'reverse_order': 'reassemble', 'mismatched_id': 'drop'}
    rows = []
    for event in events:
        delivered = bool(event['payload_matches'])
        rows.append({
            'run_id': 'macos15_reassembly_20261201',
            'condition': event['condition'],
            'truth': truth[event['condition']],
            'prediction': 'reassemble' if delivered else 'drop',
            'elapsed_ms': '%.1f' % ((event['end'] - event['start']) * 1000),
            'probes_sent': '2', 'status': 'valid',
            'notes': 'chosen_id=0x%04X; received_bytes=%d' % (event['chosen_id'], event['received_bytes']),
        })
    return rows


def write_csv(path, fields, rows):
    with path.open('w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    print('%s: %d 行' % (path.relative_to(ROOT), len(rows)))


def main():
    HANDOFF.mkdir(exist_ok=True)
    write_csv(HANDOFF / 'environment.csv', ENV_FIELDS, environment_rows())
    total = 0
    for suite, _ in RUNS:
        derived = PACKAGE / 'derived' / ('packets_%s.csv' % suite)
        rows = packet_rows(read_rows(derived))
        total += len(rows)
        write_csv(HANDOFF / ('packets_%s.csv' % suite), PKT_FIELDS, rows)
    write_csv(HANDOFF / 'trials.csv', TRIAL_FIELDS,
              tcp_trials() + crossflow_trials() + reassembly_trials())
    print('报文合计: %d' % total)


if __name__ == '__main__':
    main()
