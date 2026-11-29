#!/usr/bin/env python3
"""
bench_dispersion.py - turn a captured benchmark serial log into a dispersion
table for the paper's appendix.

WHAT IT READS
The two line types added to the harnesses by server/common/bench_dispersion.h:

  BENCHSAMPLES v=1 label="FS-UP seal" mode="online valid" size=8 n=100
               unit=cycles data=1234,1240,...
  BENCHSTATS   v=1 label="FS-UP seal" mode="online valid" size=8 n=100
               min=.. q1=.. median=.. q3=.. iqr=.. max=.. mean=.. gap=..
               gap_pct100=.. min_ns=.. median_ns=.. mean_ns=.. max_ns=..

Everything else in the log (the old human-readable lines, self-check lines,
call counters) is ignored, so you can feed it the whole capture.

WHAT IT WRITES
  --csv  FILE   one row per benchmark, every figure in cycles AND nanoseconds
  --tex  FILE   the BODY of a LaTeX longtable, ready to \\input into an appendix
  --xlsx FILE   optional, needs openpyxl; same rows as the CSV

The authoritative numbers are recomputed here from the raw samples.  The
device's own BENCHSTATS line is used as a CROSS-CHECK (and as a fallback if the
raw line is missing or was truncated by the console).  Any disagreement is
reported: it would mean the on-device statistics are wrong.

CONTAMINATION FLAG
A benchmark is flagged when max exceeds min by more than --threshold percent
(default 5).  On a bare-metal Cortex-M33 running one operation in a loop the
only things that can lengthen a run are interrupts, a flash cache miss storm or
a clock change, so a wide spread means the row is not a clean measurement of
the primitive and should be re-taken with interrupts masked.

CLOCK
Cycles are converted at --clock-hz, default 64000000 (nRF5340 application core),
i.e. exactly 15.625 ns per cycle.  The conversion is done in exact rational
arithmetic (x 125/8), never in floating point, so the nanosecond column is
reproducible to the digit.

SELF-TEST
  python3 tools/bench_dispersion.py --selftest
builds a synthetic log with known answers, runs the whole pipeline over it and
checks every statistic, the truncation fallback, the device cross-check and the
contamination flag.  No device and no third-party module needed.

Python 3 standard library only (openpyxl is imported lazily, and only when
--xlsx is used).
"""

import argparse
import csv
import io
import math
import os
import re
import sys
from fractions import Fraction

DEFAULT_CLOCK_HZ = 64_000_000          # nRF5340 application core
DEFAULT_THRESHOLD_PCT = 5.0

SAMPLES_RE = re.compile(
    r'^\s*BENCHSAMPLES\s+(?P<fields>.*?)\bdata=(?P<data>.*)$')
STATS_RE = re.compile(r'^\s*BENCHSTATS\s+(?P<fields>.*)$')
# key=value where value is either "quoted text" or a bare token
KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')

# parsing
def _kv(text):
    """key=value pairs, where a value may be "quoted text with spaces"."""
    out = {}
    for key, quoted, bare in KV_RE.findall(text):
        out[key] = bare if bare else quoted
    return out

def _int(fields, key, default=None):
    raw = fields.get(key)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default

def parse_log(text):
    """Return (records, problems).

    records: list of dicts keyed (label, mode, size) in first-seen order, each
             holding 'samples' (list of ints, possibly short) and/or 'device'
             (the device's own statistics).
    problems: list of human-readable strings about malformed input.
    """
    order = []
    recs = {}
    problems = []

    def slot(fields, lineno):
        label = fields.get('label', '?')
        mode = fields.get('mode', '')
        size = _int(fields, 'size', -1)
        key = (label, mode, size)
        if key not in recs:
            recs[key] = {'label': label, 'mode': mode, 'size': size,
                         'samples': None, 'declared_n': None, 'device': None,
                         'first_line': lineno, 'repeats': 0}
            order.append(key)
        return recs[key]

    for lineno, line in enumerate(text.splitlines(), 1):
        if 'BENCHSAMPLES' in line:
            m = SAMPLES_RE.match(line)
            if not m:
                problems.append('line %d: BENCHSAMPLES not parsable' % lineno)
                continue
            fields = _kv(m.group('fields'))
            rec = slot(fields, lineno)
            values = []
            bad = 0
            for tok in m.group('data').strip().split(','):
                tok = tok.strip()
                if not tok:
                    continue
                if tok.isdigit():
                    values.append(int(tok))
                else:
                    bad += 1
            if bad:
                problems.append('line %d: %d non-numeric sample token(s), '
                                'line probably truncated or interleaved'
                                % (lineno, bad))
            if rec['samples'] is not None:
                rec['repeats'] += 1
                problems.append('line %d: duplicate BENCHSAMPLES for %s / %s / '
                                '%s B; keeping the FIRST'
                                % (lineno, rec['label'], rec['mode'],
                                   rec['size']))
                continue
            rec['samples'] = values
            rec['declared_n'] = _int(fields, 'n', len(values))

        elif 'BENCHSTATS' in line:
            m = STATS_RE.match(line)
            if not m:
                problems.append('line %d: BENCHSTATS not parsable' % lineno)
                continue
            fields = _kv(m.group('fields'))
            rec = slot(fields, lineno)
            dev = {}
            for k in ('n', 'min', 'q1', 'median', 'q3', 'iqr', 'max', 'mean',
                      'gap', 'gap_pct100', 'min_ns', 'median_ns', 'mean_ns',
                      'max_ns'):
                v = _int(fields, k)
                if v is not None:
                    dev[k] = v
            if rec['device'] is None:
                rec['device'] = dev

    return [recs[k] for k in order], problems

# statistics.  Integer definitions identical to bench_dispersion.h so that the
# device and this script can be compared field by field.
def int_median(sorted_vals):
    n = len(sorted_vals)
    if n % 2:
        return sorted_vals[n // 2]
    return (sorted_vals[n // 2 - 1] + sorted_vals[n // 2]) // 2

def int_q1(sorted_vals):
    return sorted_vals[len(sorted_vals) // 4]

def int_q3(sorted_vals):
    return sorted_vals[(3 * len(sorted_vals)) // 4]

def stdev_sample(vals, mean_exact):
    """Sample standard deviation (n-1 denominator), as a float."""
    n = len(vals)
    if n < 2:
        return 0.0
    acc = Fraction(0)
    for v in vals:
        d = Fraction(v) - mean_exact
        acc += d * d
    return math.sqrt(float(acc / (n - 1)))

def cycles_to_ns(cycles, clock_hz):
    """Exact rational conversion; 64 MHz gives exactly 15.625 ns per cycle."""
    return Fraction(int(cycles) * 1_000_000_000, int(clock_hz))

def analyse(rec, clock_hz, threshold_pct):
    """Compute one output row from one parsed record."""
    row = {
        'label': rec['label'],
        'mode': rec['mode'],
        'size_bytes': rec['size'],
        'notes': [],
    }
    samples = rec['samples']
    dev = rec['device']
    declared = rec['declared_n']

    truncated = False
    if samples is not None and declared is not None and len(samples) != declared:
        truncated = True
        row['notes'].append('raw line held %d of %d samples (console truncation)'
                            % (len(samples), declared))

    usable = samples is not None and len(samples) >= 4 and not truncated

    if usable:
        row['source'] = 'samples'
        s = sorted(samples)
        n = len(s)
        total = sum(s)
        mean_exact = Fraction(total, n)
        mn, mx = s[0], s[-1]
        med, q1, q3 = int_median(s), int_q1(s), int_q3(s)
        row.update({
            'n': n,
            'min_cyc': mn,
            'q1_cyc': q1,
            'median_cyc': med,
            'q3_cyc': q3,
            'iqr_cyc': q3 - q1,
            'max_cyc': mx,
            'mean_cyc_exact': mean_exact,
            'mean_cyc': float(mean_exact),
            'sd_cyc': stdev_sample(s, mean_exact),
            'gap_cyc_exact': mean_exact - mn,
        })
    else:
        # fall back on the device's own summary
        if dev is None or 'min' not in dev:
            row['source'] = 'unusable'
            row['notes'].append('neither a usable raw line nor a stats line')
            return row
        row['source'] = 'device-stats'
        if truncated:
            row['notes'].append('fell back to the on-device summary')
        elif samples is None:
            row['notes'].append('no raw line (BENCH_EMIT_SAMPLES=0?), used the '
                                'on-device summary')
        n = dev.get('n', 0)
        mean_exact = Fraction(dev['mean'])
        row.update({
            'n': n,
            'min_cyc': dev['min'],
            'q1_cyc': dev.get('q1', ''),
            'median_cyc': dev.get('median', ''),
            'q3_cyc': dev.get('q3', ''),
            'iqr_cyc': dev.get('iqr', ''),
            'max_cyc': dev['max'],
            'mean_cyc_exact': mean_exact,
            'mean_cyc': float(mean_exact),
            'sd_cyc': '',          # cannot be recovered from a summary
            'gap_cyc_exact': mean_exact - dev['min'],
        })
        row['notes'].append('standard deviation unavailable from a summary line')

    mn = row['min_cyc']
    mx = row['max_cyc']
    gap = row['gap_cyc_exact']
    row['gap_cyc'] = float(gap)
    row['gap_pct'] = float(gap * 100 / mn) if mn else 0.0
    row['spread_pct'] = float(Fraction(mx - mn, mn) * 100) if mn else 0.0
    row['flagged'] = row['spread_pct'] > threshold_pct
    if row['flagged']:
        row['notes'].append('max exceeds min by %.2f %% (> %.2f %% threshold): '
                            'likely interrupt contamination'
                            % (row['spread_pct'], threshold_pct))

    # nanoseconds, exact rational then rounded for display
    for name in ('min', 'q1', 'median', 'q3', 'iqr', 'max'):
        v = row[name + '_cyc']
        row[name + '_ns'] = (float(cycles_to_ns(v, clock_hz))
                             if v != '' else '')
    row['mean_ns'] = float(cycles_to_ns(1, clock_hz) * row['mean_cyc_exact'])
    row['gap_ns'] = float(cycles_to_ns(1, clock_hz) * gap)
    row['sd_ns'] = (row['sd_cyc'] * float(cycles_to_ns(1, clock_hz))
                    if row['sd_cyc'] != '' else '')

    # cross-check the device's arithmetic against ours
    row['device_check'] = 'no stats line'
    if dev is not None and usable:
        mismatches = []
        expect = {
            'n': row['n'],
            'min': row['min_cyc'],
            'q1': row['q1_cyc'],
            'median': row['median_cyc'],
            'q3': row['q3_cyc'],
            'iqr': row['iqr_cyc'],
            'max': row['max_cyc'],
            'mean': int(row['mean_cyc_exact']),          # device truncates
            'gap': max(0, int(row['mean_cyc_exact']) - row['min_cyc']),
        }
        for k, want in expect.items():
            if k in dev and dev[k] != want:
                mismatches.append('%s device=%d script=%d' % (k, dev[k], want))
        row['device_check'] = 'ok' if not mismatches else '; '.join(mismatches)
        if mismatches:
            row['notes'].append('DEVICE STATS DISAGREE: ' + row['device_check'])
    return row

# output
CSV_COLUMNS = [
    ('label', 'construction/label'),
    ('mode', 'operation/mode'),
    ('size_bytes', 'payload_bytes'),
    ('n', 'n'),
    ('source', 'source'),
    ('min_cyc', 'min_cycles'),
    ('q1_cyc', 'q1_cycles'),
    ('median_cyc', 'median_cycles'),
    ('mean_cyc', 'mean_cycles'),
    ('q3_cyc', 'q3_cycles'),
    ('iqr_cyc', 'iqr_cycles'),
    ('max_cyc', 'max_cycles'),
    ('sd_cyc', 'sd_cycles'),
    ('gap_cyc', 'mean_minus_min_cycles'),
    ('gap_pct', 'mean_minus_min_pct'),
    ('spread_pct', 'max_minus_min_pct'),
    ('min_ns', 'min_ns'),
    ('median_ns', 'median_ns'),
    ('mean_ns', 'mean_ns'),
    ('iqr_ns', 'iqr_ns'),
    ('max_ns', 'max_ns'),
    ('sd_ns', 'sd_ns'),
    ('gap_ns', 'mean_minus_min_ns'),
    ('flagged', 'flagged_wide_spread'),
    ('device_check', 'device_stats_crosscheck'),
]

def _fmt(value):
    if isinstance(value, bool):
        return 'yes' if value else ''
    if isinstance(value, float):
        return ('%.3f' % value).rstrip('0').rstrip('.')
    return '' if value is None else str(value)

def write_csv(rows, stream, clock_hz):
    w = csv.writer(stream)
    w.writerow(['# cycles converted at %d Hz (%s ns per cycle)'
                % (clock_hz, _fmt(float(cycles_to_ns(1, clock_hz))))])
    w.writerow([h for _, h in CSV_COLUMNS] + ['notes'])
    for r in rows:
        w.writerow([_fmt(r.get(k, '')) for k, _ in CSV_COLUMNS]
                   + ['; '.join(r.get('notes', []))])

def tex_escape(text):
    out = []
    for ch in str(text):
        if ch in '_&%$#{}':
            out.append('\\' + ch)
        elif ch == '~':
            out.append('\\textasciitilde{}')
        elif ch == '^':
            out.append('\\textasciicircum{}')
        elif ch == '\\':
            out.append('\\textbackslash{}')
        else:
            out.append(ch)
    return ''.join(out)

def _group_digits(s):
    parts = []
    while len(s) > 3:
        parts.insert(0, s[-3:])
        s = s[:-3]
    parts.insert(0, s)
    return '\\,'.join(parts)

def _grp(value):
    """12345 -> 12\\,345 (LaTeX thin space), for readable big integers."""
    if value == '' or value is None:
        return '--'
    return _group_digits(str(int(round(float(value)))))

def _grp1(value):
    """Same, keeping one decimal: the mean and the mean-minus-min gap can be a
    fraction of a cycle, and rounding that to an integer would hide exactly the
    quantity the table exists to show."""
    if value == '' or value is None:
        return '--'
    whole = int(abs(float(value)))
    frac = ('%.1f' % (abs(float(value)) - whole))[1:]
    sign = '-' if float(value) < 0 else ''
    return sign + _group_digits(str(whole)) + frac

def write_tex(rows, stream, clock_hz, threshold_pct):
    stream.write('% Generated by tools/bench_dispersion.py -- do not edit by hand.\n')
    stream.write('% Body rows only.  Expected preamble (see dispersion-appendix.tex):\n'
                 '%   \\begin{longtable}{llrrrrrrrrr}\n'
                 '%   Construction & Operation & Size & $n$ & Min & Median & Mean &\n'
                 '%   IQR & Max & Gap & Gap\\,\\% \\\\\n')
    stream.write('%% All figures in CYCLES; nanoseconds follow at %s ns per cycle\n'
                 '%% (%d Hz).  "Gap" is mean minus min.  A dagger marks rows whose\n'
                 '%% max exceeds min by more than %.2f %%.\n'
                 % (_fmt(float(cycles_to_ns(1, clock_hz))), clock_hz,
                    threshold_pct))
    for r in rows:
        flag = '$^{\\dagger}$' if r.get('flagged') else ''
        stream.write('%s & %s & %s & %s & %s & %s & %s & %s & %s & %s & %s \\\\\n' % (
            tex_escape(r['label']),
            tex_escape(r['mode']),
            _grp(r['size_bytes']),
            r.get('n', '--'),
            _grp(r.get('min_cyc')),
            _grp(r.get('median_cyc')),
            _grp1(r.get('mean_cyc')),
            _grp(r.get('iqr_cyc')),
            _grp(r.get('max_cyc')) + flag,
            _grp1(r.get('gap_cyc')),
            ('%.2f' % r['gap_pct']) if r.get('gap_pct') is not None else '--',
        ))

def write_xlsx(rows, path, clock_hz):
    try:
        from openpyxl import Workbook
    except ImportError:
        sys.stderr.write('openpyxl is not installed; skipping %s\n' % path)
        return False
    wb = Workbook()
    ws = wb.active
    ws.title = 'dispersion'
    ws.append([h for _, h in CSV_COLUMNS] + ['notes'])
    for r in rows:
        ws.append([r.get(k, '') if not isinstance(r.get(k), bool)
                   else ('yes' if r.get(k) else '')
                   for k, _ in CSV_COLUMNS] + ['; '.join(r.get('notes', []))])
    ws.append([])
    ws.append(['cycles converted at %d Hz' % clock_hz])
    wb.save(path)
    return True

# self-test
def _synthetic_log():
    """A log with three benchmarks whose answers are known exactly by hand."""
    # 1. eight samples, deliberately unsorted, tight spread.
    #    sorted: 997 998 999 1000 1000 1001 1002 1003
    #    min 997, max 1003 -> spread 6/997 = 0.602 % (below the 5 % threshold)
    #    median (1000+1000)/2 = 1000, q1 = s[2] = 999, q3 = s[6] = 1002, IQR 3
    #    sum 8000 -> mean exactly 1000.0, mean - min = 3 cycles = 0.3009 %
    #    deviations -3 -2 -1 0 0 1 2 3 -> sum of squares 28, /7 = 4,
    #    so the sample standard deviation is exactly 2 cycles
    clean = [1000, 997, 999, 1003, 998, 1002, 1000, 1001]
    # 2. seven identical samples and one 4x outlier -> must be flagged.
    #    min 1000, max 4000 -> spread 300 %; median 1000, IQR 0;
    #    sum 11000 -> mean exactly 1375.0, mean - min = 375 = 37.5 %
    noisy = [1000, 1000, 1000, 1000, 1000, 1000, 1000, 4000]
    # 3. a truncated raw line: n=8 declared, only 3 values survived, so the
    #    script must notice and fall back to the on-device summary.
    lines = [
        '=== [M33 FS V8] uplink seal; AD=0; iters=100 ===',
        '  FS-UP seal size=8     online valid          :        997 cycles |      15578 ns',
        'BENCHSAMPLES v=1 label="FS-UP seal" mode="online valid" size=8 n=8 '
        'unit=cycles data=' + ','.join(str(v) for v in clean),
        'BENCHSTATS v=1 label="FS-UP seal" mode="online valid" size=8 n=8 '
        'min=997 q1=999 median=1000 q3=1002 iqr=3 max=1003 mean=1000 gap=3 '
        'gap_pct100=30 min_ns=15578 median_ns=15625 mean_ns=15625 max_ns=15671',
        '    [calls/op] forkskinny_256=3  skinny=1',
        'BENCHSAMPLES v=1 label="FS-DN open" mode="bad tag" size=100 n=8 '
        'unit=cycles data=' + ','.join(str(v) for v in noisy),
        'BENCHSTATS v=1 label="FS-DN open" mode="bad tag" size=100 n=8 '
        'min=1000 q1=1000 median=1000 q3=1000 iqr=0 max=4000 mean=1375 gap=375 '
        'gap_pct100=3750 min_ns=15625 median_ns=15625 mean_ns=21484 '
        'max_ns=62500',
        'BENCHSAMPLES v=1 label="BK-UP seal" mode="online valid" size=4096 n=8 '
        'unit=cycles data=2000,2004,20',
        'BENCHSTATS v=1 label="BK-UP seal" mode="online valid" size=4096 n=8 '
        'min=2000 q1=2002 median=2003 q3=2006 iqr=4 max=2008 mean=2003 gap=3 '
        'gap_pct100=15 min_ns=31250 median_ns=31296 mean_ns=31296 '
        'max_ns=31375',
        '=== done (sink=0) ===',
    ]
    return '\n'.join(lines) + '\n'

def selftest():
    ok = [True]

    def check(cond, what):
        print('  [%s] %s' % ('PASS' if cond else 'FAIL', what))
        if not cond:
            ok[0] = False

    print('bench_dispersion.py self-test (synthetic log, no device needed)')
    recs, problems = parse_log(_synthetic_log())
    check(len(recs) == 3, 'parsed 3 benchmarks from the synthetic log')
    check(recs[2]['declared_n'] == 8 and len(recs[2]['samples']) == 3,
          'third raw line seen as 3 of 8 declared samples')

    rows = [analyse(r, DEFAULT_CLOCK_HZ, DEFAULT_THRESHOLD_PCT) for r in recs]
    a, b, c = rows

    print(' benchmark 1: clean 8-sample record')
    check(a['source'] == 'samples', 'statistics recomputed from raw samples')
    check(a['n'] == 8, 'n = 8')
    check(a['min_cyc'] == 997, 'min = 997 cycles')
    check(a['max_cyc'] == 1003, 'max = 1003 cycles')
    check(a['median_cyc'] == 1000, 'median = 1000 cycles')
    check(a['q1_cyc'] == 999 and a['q3_cyc'] == 1002, 'q1 = 999, q3 = 1002')
    check(a['iqr_cyc'] == 3, 'IQR = 3 cycles')
    check(a['mean_cyc'] == 1000.0, 'mean = 1000 cycles')
    check(a['gap_cyc'] == 3.0, 'mean - min = 3 cycles')
    check(abs(a['gap_pct'] - 0.30090270812437313) < 1e-12,
          'mean - min = 0.3009 % of min')
    check(abs(a['sd_cyc'] - 2.0) < 1e-12,
          'sample standard deviation = 2 cycles')
    check(abs(a['min_ns'] - 15578.125) < 1e-9,
          'min = 15578.125 ns at 64 MHz (15.625 ns per cycle)')
    check(abs(a['mean_ns'] - 15625.0) < 1e-9, 'mean = 15625 ns')
    check(abs(a['iqr_ns'] - 46.875) < 1e-9, 'IQR = 46.875 ns')
    check(abs(a['spread_pct'] - 0.6018054162487462) < 1e-12,
          'max - min = 0.6018 % of min')
    check(a['flagged'] is False, 'not flagged: spread is below 5 %')
    check(a['device_check'] == 'ok',
          'on-device statistics agree with the recomputation')

    print(' benchmark 2: one injected outlier')
    check(b['flagged'] is True, 'flagged as contaminated')
    check(abs(b['spread_pct'] - 300.0) < 1e-12, 'spread = 300 %')
    check(b['iqr_cyc'] == 0, 'IQR = 0 while max is 4x the min')
    check(b['mean_cyc'] == 1375.0, 'mean = 1375 cycles')
    check(b['gap_pct'] == 37.5, 'mean - min = 37.5 % of min')
    check(any('contamination' in n for n in b['notes']),
          'contamination note attached')
    check(b['device_check'] == 'ok',
          'on-device statistics agree on the contaminated row too')

    print(' benchmark 3: truncated raw line')
    check(c['source'] == 'device-stats', 'fell back to the on-device summary')
    check(c['min_cyc'] == 2000 and c['max_cyc'] == 2008,
          'min/max taken from the summary')
    check(c['sd_cyc'] == '', 'standard deviation correctly reported as absent')
    check(any('truncation' in n for n in c['notes']), 'truncation note attached')

    print(' a wrong on-device statistic must be caught')
    bad = _synthetic_log().replace('median=1000 q3=1002', 'median=1001 q3=1002')
    brecs, _ = parse_log(bad)
    brow = analyse(brecs[0], DEFAULT_CLOCK_HZ, DEFAULT_THRESHOLD_PCT)
    check('median device=1001 script=1000' in brow['device_check'],
          'a corrupted device median is reported as a disagreement')

    print(' outputs')
    sio = io.StringIO()
    write_csv(rows, sio, DEFAULT_CLOCK_HZ)
    csv_text = sio.getvalue()
    check(csv_text.count('\n') == 5,
          'CSV has 1 comment + 1 header + 3 data rows')
    check('15.625' in csv_text, 'CSV states 15.625 ns per cycle')
    check('15578.125' in csv_text, 'CSV carries the ns figures')
    sio = io.StringIO()
    write_tex(rows, sio, DEFAULT_CLOCK_HZ, DEFAULT_THRESHOLD_PCT)
    tex_text = sio.getvalue()
    body = [l for l in tex_text.splitlines() if not l.startswith('%')]
    check(len(body) == 3, 'LaTeX body has one row per benchmark')
    check(all(l.rstrip().endswith('\\\\') for l in body),
          'every LaTeX row is terminated with a row break')
    check('FS-UP seal' in tex_text and '\\dagger' in tex_text,
          'LaTeX body carries the labels and the contamination dagger')
    check(all(l.count('&') == 10 for l in body),
          'every LaTeX row has 11 columns')

    print('SELF-TEST %s' % ('PASSED' if ok[0] else 'FAILED'))
    return 0 if ok[0] else 1

def main(argv=None):
    ap = argparse.ArgumentParser(
        description='Summarise per-iteration benchmark samples into a '
                    'dispersion table (CSV + LaTeX).')
    ap.add_argument('log', nargs='?',
                    help='captured serial log (use - for stdin)')
    ap.add_argument('--csv', help='write the table as CSV to this path')
    ap.add_argument('--tex', help='write the LaTeX table body to this path')
    ap.add_argument('--xlsx', help='also write an .xlsx (needs openpyxl)')
    ap.add_argument('--clock-hz', type=int, default=DEFAULT_CLOCK_HZ,
                    help='core clock for the ns conversion (default %d)'
                         % DEFAULT_CLOCK_HZ)
    ap.add_argument('--threshold', type=float, default=DEFAULT_THRESHOLD_PCT,
                    help='flag a benchmark when max exceeds min by more than '
                         'this percentage (default %.1f)' % DEFAULT_THRESHOLD_PCT)
    ap.add_argument('--selftest', action='store_true',
                    help='run the built-in synthetic self-test and exit')
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.log:
        ap.error('give a log file, or --selftest')

    if args.log == '-':
        text = sys.stdin.read()
    else:
        with open(args.log, 'r', errors='replace') as fh:
            text = fh.read()

    recs, problems = parse_log(text)
    if not recs:
        sys.stderr.write(
            'No BENCHSAMPLES or BENCHSTATS lines found in %s.\n'
            'Was the firmware built with the dispersion harness enabled?\n'
            % args.log)
        return 2

    rows = [analyse(r, args.clock_hz, args.threshold) for r in recs]

    if args.csv:
        with open(args.csv, 'w', newline='') as fh:
            write_csv(rows, fh, args.clock_hz)
        print('wrote %s' % args.csv)
    if args.tex:
        with open(args.tex, 'w') as fh:
            write_tex(rows, fh, args.clock_hz, args.threshold)
        print('wrote %s' % args.tex)
    if args.xlsx:
        if write_xlsx(rows, args.xlsx, args.clock_hz):
            print('wrote %s' % args.xlsx)
    if not (args.csv or args.tex or args.xlsx):
        write_csv(rows, sys.stdout, args.clock_hz)

    # console summary
    print('')
    print('%-28s %-22s %6s %5s %12s %12s %12s %8s %8s'
          % ('label', 'mode', 'size', 'n', 'min cyc', 'median cyc',
             'mean cyc', 'gap %', 'spread %'))
    for r in rows:
        print('%-28s %-22s %6s %5s %12s %12s %12s %8s %8s%s'
              % (r['label'][:28], r['mode'][:22], r['size_bytes'],
                 r.get('n', '?'), _fmt(r.get('min_cyc')),
                 _fmt(r.get('median_cyc')), _fmt(r.get('mean_cyc')),
                 '%.2f' % r.get('gap_pct', 0.0),
                 '%.2f' % r.get('spread_pct', 0.0),
                 '   <-- WIDE SPREAD' if r.get('flagged') else ''))

    flagged = [r for r in rows if r.get('flagged')]
    mismatch = [r for r in rows if r.get('device_check') not in
                ('ok', 'no stats line')]
    unusable = [r for r in rows if r.get('source') == 'unusable']
    print('')
    print('%d benchmark(s); %d flagged for a spread wider than %.2f %% '
          '(interrupt contamination); %d with disagreeing on-device statistics; '
          '%d unusable.'
          % (len(rows), len(flagged), args.threshold, len(mismatch),
             len(unusable)))
    for p in problems:
        print('note: %s' % p)
    return 1 if (mismatch or unusable) else 0

if __name__ == '__main__':
    sys.exit(main())
