#!/usr/bin/env python3
"""Parse the fixed local PCAPs and regenerate tables, statistics and figures."""
import csv
import json
import math
import pathlib
import re
import struct
from collections import Counter, defaultdict

ROOT = pathlib.Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
DERIVED = ROOT / 'derived'
FIGURES = ROOT / 'figures'


def read_pcap(path):
    raw = path.read_bytes()
    magic = raw[:4]
    if magic == b'\xd4\xc3\xb2\xa1':
        order = '<'
    elif magic == b'\xa1\xb2\xc3\xd4':
        order = '>'
    else:
        raise ValueError(f'Unsupported PCAP magic: {path}')
    if struct.unpack_from(order + 'I', raw, 20)[0] != 0:
        raise ValueError(f'Expected DLT_NULL loopback capture: {path}')
    position = 24
    rows = []
    while position + 16 <= len(raw):
        sec, micro, captured, original = struct.unpack_from(order + 'IIII', raw, position)
        position += 16
        frame = raw[position:position + captured]
        position += captured
        if len(frame) != captured or len(frame) < 24 or frame[4] >> 4 != 4:
            continue
        ip = frame[4:]
        ihl = (ip[0] & 15) * 4
        if len(ip) < ihl or ihl < 20:
            continue
        flags = struct.unpack_from('!H', ip, 6)[0]
        source = '.'.join(map(str, ip[12:16]))
        destination = '.'.join(map(str, ip[16:20]))
        row = {'time': sec + micro / 1000000, 'ip_id': struct.unpack_from('!H', ip, 4)[0],
               'ip_len': struct.unpack_from('!H', ip, 2)[0], 'df': bool(flags & 0x4000),
               'mf': bool(flags & 0x2000), 'frag_offset': flags & 0x1fff,
               'protocol': ip[9], 'source_ip': source, 'destination_ip': destination,
               'source_port': '', 'destination_port': '', 'tcp_flags': '', 'tcp_seq': '',
               'tcp_ack': '', 'udp_payload': ''}
        if row['frag_offset'] == 0 and ip[9] == 6 and len(ip) >= ihl + 20:
            row['source_port'], row['destination_port'] = struct.unpack_from('!HH', ip, ihl)
            row['tcp_seq'], row['tcp_ack'] = struct.unpack_from('!II', ip, ihl + 4)
            row['tcp_flags'] = ip[ihl + 13]
        elif row['frag_offset'] == 0 and ip[9] == 17 and len(ip) >= ihl + 8:
            row['source_port'], row['destination_port'] = struct.unpack_from('!HH', ip, ihl)
            payload = ip[ihl + 8:]
            row['udp_payload'] = payload.decode('ascii', errors='replace')
        rows.append(row)
    return rows


def summarize_ids(ids, random_nonzero=True):
    n = len(ids)
    expected_pairs = n * (n - 1) / (2 * 65535)
    counts = Counter(ids)
    pairs = sum(c * (c - 1) // 2 for c in counts.values())
    plus_one = sum((b - a) % 65536 == 1 for a, b in zip(ids, ids[1:]))
    corr = None
    if n > 2:
        x, y = ids[:-1], ids[1:]
        mx, my = sum(x)/len(x), sum(y)/len(y)
        sx = sum((v-mx)**2 for v in x)
        sy = sum((v-my)**2 for v in y)
        corr = sum((a-mx)*(b-my) for a,b in zip(x,y))/math.sqrt(sx*sy) if sx and sy else None
    bins = [sum(4096*i <= v < 4096*(i+1) for v in ids) for i in range(16)]
    result = {'n': n, 'zero_count': counts[0], 'distinct': len(counts), 'collision_pairs': pairs,
              'adjacent_plus_one': plus_one, 'lag1_pearson': corr, 'bins_16': bins}
    if random_nonzero:
        result['expected_collision_pairs_uniform_nonzero'] = expected_pairs
        result['adjacent_plus_one_expected'] = (n - 1)/65535
    if n > 0 and random_nonzero:
        result['max_frequency'] = max(counts.values())
        try:
            from scipy.stats import chisquare
            expected = [(4095 if i == 0 else 4096)/65535*n for i in range(16)]
            stat, p = chisquare(bins, expected)
            result.update(chi_square_16=float(stat), chi_square_p=float(p))
            for label, shift in (('high', 8), ('low', 0)):
                byte_bins = [0]*256
                for value in ids:
                    byte_bins[(value >> shift) & 0xFF] += 1
                stat, p = chisquare(byte_bins, [n/256.0]*256)
                result['chi_square_256_%s' % label] = float(stat)
                result['chi_square_256_%s_p' % label] = float(p)
        except ImportError:
            pass
    return result


def write_csv(path, rows):
    if not rows:
        return
    with path.open('w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def build():
    DERIVED.mkdir(exist_ok=True)
    FIGURES.mkdir(exist_ok=True)
    packets = {}
    for name in ['mechanism', 'fragmentation', 'crossflow_final', 'tcp_final', 'reassembly']:
        packets[name] = read_pcap(DATA / name / 'capture.pcap')
        write_csv(DERIVED / f'packets_{name}.csv', packets[name])
    mechanism = packets['mechanism']
    df0 = [p['ip_id'] for p in mechanism if p['protocol'] == 17 and p['source_port'] == 43399 and p['destination_port'] == 43300]
    df1 = [p['ip_id'] for p in mechanism if p['protocol'] == 17 and p['source_port'] == 43399 and p['destination_port'] == 43301]
    flow = packets['crossflow_final']
    observer = defaultdict(dict)
    target_count = Counter()
    for p in flow:
        payload = p['udp_payload']
        match = re.match(r'(before|after|target)-(\d{3})', payload)
        if not match:
            continue
        label, trial = match.group(1), int(match.group(2))
        if label == 'target':
            target_count[trial] += 1
        else:
            observer[trial][label] = p['ip_id']
    flow_events = json.loads((DATA / 'crossflow_final' / 'events.json').read_text())
    flow_rows = []
    for event in flow_events:
        trial = event['trial']
        before, after = observer[trial].get('before'), observer[trial].get('after')
        flow_rows.append({'trial': trial, 'burst': event['burst'], 'captured_targets': target_count[trial],
                          'observer_before_id': before if before is not None else '',
                          'observer_after_id': after if after is not None else '',
                          'delta_mod_65536': (after-before)%65536 if before is not None and after is not None else '',
                          'global_counter_prediction': event['burst']+1,
                          'global_counter_match': (after-before)%65536 == event['burst']+1 if before is not None and after is not None else ''})
    write_csv(DERIVED/'crossflow_trials.csv', flow_rows)
    pairs = [row for row in flow_rows if row['delta_mod_65536'] != '' and row['captured_targets'] == row['burst']]
    group0 = [r['delta_mod_65536'] for r in pairs if r['burst'] == 0]
    group16 = [r['delta_mod_65536'] for r in pairs if r['burst'] == 16]
    tcp = packets['tcp_final']
    tcp_events = json.loads((DATA / 'tcp_final'/'events.json').read_text())
    tcp_rows = []
    tcp_round_rows = []
    for event in tcp_events:
        port = event['client_port']
        response = [p for p in tcp if p['protocol'] == 6 and p['source_port'] == 43200 and p['destination_port'] == port]
        obs = [p for p in tcp if p['protocol'] == 6 and p['source_port'] == 43200 and p['destination_port'] == 43201 and any(p['tcp_seq'] in (r['before_nonce'],r['after_nonce']) for r in event['rounds'])]
        target_range = lambda p: any(r['target_start'] <= p['time'] <= r['target_end'] for r in event['rounds'])
        during = [p for p in response if target_range(p)]
        for round_index, round_event in enumerate(event['rounds'], 1):
            before = next((p for p in obs if p['tcp_seq'] == round_event['before_nonce']), None)
            after = next((p for p in obs if p['tcp_seq'] == round_event['after_nonce']), None)
            target = [p for p in response if round_event['target_start'] <= p['time'] <= round_event['target_end']]
            tcp_round_rows.append({'trial':event['trial'], 'round':round_index, 'truth':event['truth'],
                                   'observer_before_ipid':before['ip_id'] if before else '',
                                   'observer_after_ipid':after['ip_id'] if after else '',
                                   'observer_delta':(after['ip_id']-before['ip_id'])%65536 if before and after else '',
                                   'target_ack_count':sum(p['tcp_flags']==16 for p in target),
                                   'target_rst_count':sum(p['tcp_flags']==4 for p in target)})
        tcp_rows.append({'trial': event['trial'], 'truth': event['truth'], 'status': event['status'],
                         'target_port': port, 'target_responses_in_probe_window': len(during),
                         'target_acks_in_probe_window': sum(p['tcp_flags'] == 16 for p in during),
                         'target_rsts_in_probe_window': sum(p['tcp_flags'] == 4 for p in during),
                         'observer_rsts': len(obs), 'observer_ipids': ','.join(str(p['ip_id']) for p in obs),
                         'all_target_ipid_zero': all(p['ip_id'] == 0 for p in during),
                         'connection_survived': event.get('connection_survived', '')})
    write_csv(DERIVED/'tcp_trials.csv', tcp_rows)
    write_csv(DERIVED/'tcp_rounds.csv', tcp_round_rows)
    tcp_server = [p for p in tcp if p['protocol']==6 and p['source_port']==43200]
    tcp_obs = [p for p in tcp_server if p['destination_port']==43201 and p['tcp_flags']==4]
    tcp_targets = [p for p in tcp_server if 43210 <= p['destination_port'] <= 43249]
    reassembly = json.loads((DATA/'reassembly'/'events.json').read_text())
    frag_events = json.loads((DATA/'fragmentation'/'events.json').read_text())
    frag_captured = packets['fragmentation']
    result = {
        'environment': json.loads((DATA/'tcp_final'/'environment.json').read_text()),
        'captures': {name:len(rows) for name,rows in packets.items()},
        'udp_df0': summarize_ids(df0), 'udp_df1':summarize_ids(df1, False),
        'crossflow': {'trials':len(flow_rows),'complete_trials':len(pairs),
                      'captured_observer_packets':sum(1 for p in flow if p['destination_port']==43310),
                      'captured_target_packets':sum(1 for p in flow if p['destination_port']==43311),
                      'group0_n':len(group0),'group16_n':len(group16),
                      'global_counter_matches':sum(r['global_counter_match'] for r in pairs),
                      'group0_median': sorted(group0)[len(group0)//2] if group0 else None,
                      'group16_median': sorted(group16)[len(group16)//2] if group16 else None},
        'tcp': {'trials':len(tcp_rows),'valid_trials':sum(r['status']=='valid' for r in tcp_rows),
                'present':sum(r['truth']=='present' for r in tcp_rows),
                'absent':sum(r['truth']=='absent' for r in tcp_rows),
                'observer_rsts':len(tcp_obs), 'observer_rsts_all_id_zero':all(p['ip_id']==0 for p in tcp_obs),
                'server_packets':len(tcp_server),'server_packets_all_id_zero':all(p['ip_id']==0 for p in tcp_server),
                'target_response_packets':len(tcp_targets),
                'complete_observer_trials':sum(r['observer_rsts']==6 for r in tcp_rows),
                'complete_observer_rounds':sum(r['observer_delta']!='' for r in tcp_round_rows),
                'target_response_counts_by_truth':{truth:sum(r['target_responses_in_probe_window'] for r in tcp_rows if r['truth']==truth) for truth in ['present','absent']},
                'target_acks_by_truth':{truth:sum(r['target_acks_in_probe_window'] for r in tcp_rows if r['truth']==truth) for truth in ['present','absent']},
                'target_rsts_by_truth':{truth:sum(r['target_rsts_in_probe_window'] for r in tcp_rows if r['truth']==truth) for truth in ['present','absent']},
                'connection_survived_present':sum(r['connection_survived'] is True for r in tcp_rows if r['truth']=='present')},
        'fragmentation': {'df0':frag_events[0], 'df1':frag_events[1],
                          'pcap_large_packets':len(frag_captured),
                          'pcap_fragment_flags':sum(p['mf'] or p['frag_offset']!=0 for p in frag_captured)},
        'reassembly': {condition:{'trials':sum(r['condition']==condition for r in reassembly),
                                  'delivered':sum(r['condition']==condition and r['payload_matches'] for r in reassembly)}
                       for condition in ['in_order','reverse_order','mismatched_id']}
    }
    if len(group0)>=2 and len(group16)>=2:
        try:
            from scipy.stats import ks_2samp
            stat,p = ks_2samp(group0,group16)
            result['crossflow']['ks_statistic'] = float(stat)
            result['crossflow']['ks_p'] = float(p)
        except ImportError:
            pass
    (DERIVED/'summary.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        from matplotlib import font_manager
        font_manager.fontManager.addfont('/System/Library/Fonts/STHeiti Medium.ttc')
        plt.rcParams['font.family'] = ['Heiti TC','DejaVu Sans']
        plt.rcParams['axes.unicode_minus'] = False
        fig,axes=plt.subplots(1,2,figsize=(11,3.5),layout='constrained')
        axes[0].plot(range(1,121), df0[:120],'.',ms=3,color='#285b83')
        axes[0].set(title='DF=0 UDP: 前120个IPID',xlabel='报文序号',ylabel='IPID')
        axes[1].bar(range(16),result['udp_df0']['bins_16'],color='#4b789a')
        axes[1].axhline(len(df0)/16,color='#cc6a4d',ls='--',lw=1,label='均匀参考线')
        axes[1].set(title='DF=0 UDP: 16组频数',xlabel='IPID区间',ylabel='频数')
        axes[1].legend(frameon=False)
        fig.savefig(FIGURES/'udp_ipid.png',dpi=180)
        plt.close(fig)
        fig,ax=plt.subplots(figsize=(6.8,3.6),layout='constrained')
        ax.scatter([r['trial'] for r in pairs if r['burst']==0],group0,s=20,label='目标报文0个',alpha=.8)
        ax.scatter([r['trial'] for r in pairs if r['burst']==16],group16,s=20,label='目标报文16个',alpha=.8)
        ax.set(title='两条UDP流的观察者IPID差值',xlabel='试验轮次',ylabel='模65536差值')
        ax.legend(frameon=False)
        fig.savefig(FIGURES/'crossflow_delta.png',dpi=180)
        plt.close(fig)
        fig,ax=plt.subplots(figsize=(6.8,3.5),layout='constrained')
        labels=['存在连接\nACK','存在连接\nRST','不存在连接\nACK','不存在连接\nRST']
        values=[result['tcp']['target_acks_by_truth']['present'],result['tcp']['target_rsts_by_truth']['present'],
                result['tcp']['target_acks_by_truth']['absent'],result['tcp']['target_rsts_by_truth']['absent']]
        ax.bar(labels,values,color=['#447a9b','#b0b9c1','#b0b9c1','#b56d62'])
        ax.set(title='TCP目标端实际响应类型',ylabel='报文数')
        for i,v in enumerate(values): ax.text(i,v+3,str(v),ha='center',fontsize=9)
        fig.savefig(FIGURES/'tcp_responses.png',dpi=180)
        plt.close(fig)
    except ImportError:
        pass
    return result


if __name__=='__main__':
    print(json.dumps(build(),ensure_ascii=False,indent=2))
