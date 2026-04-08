import csv
from statistics import mean, median

rows = list(csv.DictReader(open('stress_metrics.csv')))
if not rows:
    print('No data')
    raise SystemExit(1)

targets = [int(r['target_rate']) for r in rows]
achieved = [int(r['achieved_rate']) for r in rows]
cpu = [float(r['cpu_percent']) for r in rows]
mem = [float(r['mem_percent']) for r in rows]

print('Samples:', len(rows))
print('Target rate: min=%d max=%d avg=%.1f median=%d' % (min(targets), max(targets), mean(targets), median(targets)))
print('Achieved rate: min=%d max=%d avg=%.1f' % (min(achieved), max(achieved), mean(achieved)))
print('CPU percent: avg=%.1f median=%.1f max=%.1f' % (mean(cpu), median(cpu), max(cpu)))
print('Mem percent: avg=%.1f median=%.1f max=%.1f' % (mean(mem), median(mem), max(mem)))

# simple alert checks
if mean(cpu) > 80:
    print('\nAlert: average CPU > 80%')
if max(mem) > 90:
    print('\nAlert: memory spiked above 90%')

# write a small summary file
with open('stress_summary.txt','w') as fh:
    fh.write('Samples: %d\n' % len(rows))
    fh.write('Target avg: %.1f\n' % mean(targets))
    fh.write('Achieved avg: %.1f\n' % mean(achieved))
    fh.write('CPU avg: %.1f\n' % mean(cpu))
    fh.write('Mem avg: %.1f\n' % mean(mem))

print('\nWrote stress_summary.txt')
