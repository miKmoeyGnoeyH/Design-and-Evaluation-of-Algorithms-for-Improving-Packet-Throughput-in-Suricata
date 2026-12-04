"""Summarize the archived, paired replay intervals and event comparisons."""
import csv
from collections import defaultdict
from pathlib import Path
from statistics import median

import argparse
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--measurements', type=Path, default=Path(__file__).resolve().parent.parent / 'measurements')
root = parser.parse_args().measurements
def records(filename):
    with (root / filename).open() as stream:
        return list(csv.DictReader(stream, delimiter='\t'))

conditions = defaultdict(list)
for row in records('pairs.tsv'):
    key = (row['phase'], row['file'], row['rules'])
    change = 100 * (float(row['stock_replay_s']) / float(row['combined_replay_s']) - 1)
    assert abs(change - float(row['change_pct'])) < 1e-7
    conditions[key].append(change)
assert len(conditions) == 48 and all(len(v) == 6 for v in conditions.values())
gains = [median(v) for v in conditions.values()]
print(f'{len(gains)} conditions, positive pairs: {sum(x>0 for v in conditions.values() for x in v)}/288')
print(f'Range of paired medians: {min(gains):+.2f}% to {max(gains):+.2f}%')
events = records('event-comparisons.tsv')
for name in ['stock-stock', 'combined-combined', 'stock-combined']:
    subset = [r for r in events if r['comparison'] == name]
    print(name, 'pairs:', len(subset), 'different alert records:',
          sum(int(r['alerts_only_first']) > 0 or int(r['alerts_only_second']) > 0 for r in subset),
          'different HTTP counts:', sum(int(r['http_difference']) != 0 for r in subset))
