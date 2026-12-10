"""Generate numbers_rev.tex: values recomputed or newly measured during revision v2 (2026-12-09).

Every value is read from a result file or computed exactly here; nothing is typed by hand except fixed parameters of the
standards. Usage (repository copy):  python -I 21_Revision_v2/tools/make_numbers_rev.py
Sources (paths relative to 26_Revision_v2):
  checks/g2_exact.json, checks/g2_stats.json, checks/g4_sqlite_pages.json        (revision recomputations)
  ../25_GitHub_Repository/.../17_Processed_Results/{E8,E10,E11}_results.json      (original processed results)
  ../25_GitHub_Repository/.../16_Raw_Results/E8/mem_{768,1024}.jsonl              (E8 memory measurement)
  regression/divtest.log, regression/smalln_part2.log, regression/stack/b4ct.su   (revision regression tests)
  new_experiments/R1/data/R1_results.json, new_experiments/R1b/data/R1b_results.json (new measurements, if present)
"""
import json, math, re, sys
from fractions import Fraction
from pathlib import Path

# Repository copy (21_Revision_v2/tools/): only the path constants below were adapted to the repository layout;
# the computation is identical to the version that produced the paper's numbers and figures.
REV = Path(__file__).resolve().parents[1]          # 21_Revision_v2 (was 26_Revision_v2)
REPO = REV.parent                                  # repository root
OUT = REV / 'numbers_rev.tex'
V = {}
SRC = {}


def put(key, value, src):
    if key in V:
        raise SystemExit('duplicate key ' + key)
    V[key] = value
    SRC[key] = src


def grp(n):
    """Integer with thin-space grouping for five or more digits (journal style of numbers.tex)."""
    s = str(int(n))
    if len(s) <= 4:
        return s
    out = ''
    while len(s) > 3:
        out = r'\,' + s[-3:] + out
        s = s[:-3]
    return s + out


def f(x, d):
    s = f'{x:.{d}f}'
    return r'\ensuremath{' + s + '}' if s.startswith('-') else s


def sci(x, digits=1, up=False):
    """a\\cdot10^{e} with `digits` significant digits; up=True rounds upwards (for upper bounds)."""
    e = math.floor(math.log10(abs(x)))
    m = x / 10 ** e
    q = 10 ** (digits - 1)
    m = math.ceil(m * q - 1e-12) / q if up else round(m * q) / q
    if m >= 10:
        m /= 10
        e += 1
    return r'\ensuremath{' + f'{m:.{digits - 1}f}' + r'\cdot10^{' + str(e) + '}}'


def ceil1(x):
    return math.ceil(x * 10) / 10


ex = json.loads((REV / 'checks/g2_exact.json').read_text())
st = json.loads((REV / 'checks/g2_stats.json').read_text())
pg = json.loads((REV / 'checks/g4_sqlite_pages.json').read_text())
G2E, G2S, G4 = 'checks/g2_exact.json', 'checks/g2_stats.json', 'checks/g4_sqlite_pages.json'

# ---- SampleNTT escape probability (exact binomial; FIPS 203 Appendix B) ------------------------------------------------------
# 280 iterations draw 560 12-bit candidates, each accepted with probability q/4096; the loop needs 256 acceptances.
q, it = 3329, 280
p = Fraction(q, 4096)
tail = sum(math.comb(2 * it, i) * p ** i * (1 - p) ** (2 * it - i) for i in range(256))
lp = math.log2(tail.numerator) - math.log2(tail.denominator)
put('r.esc.poly', f(round(lp, 1), 1), 'computed here: log2 Pr[Bin(560, 3329/4096) <= 255] = %.4f' % lp)
lk = max(lp + math.log2(k * k) for k in (3, 4))
put('r.esc.key', f(ceil1(lk), 1), 'computed here: union bound over k^2 matrix entries, max over k=3,4: %.4f' % lk)

# ---- exact type-class model ---------------------------------------------------------------------------------------------------
for s, N in (('k768', '1536'), ('k1024', '2048')):
    e = ex[N]
    ev = e['scan'][str(e['evaluated_l1'])]
    put(f'r.{s}.types', grp(e['types']), G2E)
    put(f'r.{s}.keygap', sci(e['min_key_gap']['gap'], 2), G2E)
    put(f'r.{s}.partial', sci(ev['partial_fill_gain_B'], 2), G2E + ' (evaluated l1)')
    put(f'r.{s}.bench', f(e['ideal_benchmark_record_B'], 2), G2E)
    put(f'r.{s}.oto', f(e['oto_unconstrained_record_B'], 2), G2E)
    put(f'r.{s}.otobits', f(-e['oto_unconstrained_minus_NH_bits'], 2), G2E)
    put(f'r.{s}.fixopt', grp(e['full_support_fixed_record_B']), G2E)
    put(f'r.{s}.model.mean', f(ev['mean_record_B'], 2), G2E)
    put(f'r.{s}.plong.model', f(ev['P_long'], 5), G2E)
    b3 = e['scan'][str(e['b3r_l'])]
    put(f'r.{s}.b3r.lp', f(round(b3['log2_P_long'], 1), 1), G2E)
    put(f'r.{s}.b3r.hj', f(round(math.log2(b3['H_J_bits']), 1), 1), G2E)
put('r.floaterr', sci(max(ex[N]['min_key_gap']['float_error_bound'] for N in ('1536', '2048')), 1, up=True), G2E)
e = ex['2048']
put('r.k1024.l1opt', str(e['model_optimal_l1']), G2E)
m3 = json.loads((REV / 'checks/g2_m3.json').read_text())          # optimal three-length whole-type code (SP-09)
for N, s in (('1536', 'k768'), ('2048', 'k1024')):
    put(f'r.{s}.m3.mean', f(m3[N]['m3_opt']['mean_record_B'], 2), 'checks/g2_m3.json')
    put(f'r.{s}.m3.gain', f(m3[N]['m3_gain_B'], 2), 'checks/g2_m3.json (vs the optimal two-length code)')
    put(f'r.{s}.m3.l', '%d, %d and %d' % (m3[N]['m3_opt']['l1'], m3[N]['m3_opt']['l2'], m3[N]['R']), 'checks/g2_m3.json')
put('r.k1024.model.diff', f(e['scan'][str(e['evaluated_l1'])]['mean_record_B'] - e['scan'][str(e['model_optimal_l1'])]['mean_record_B'], 3), G2E)
put('r.k1024.opt.HJ', f(e['scan'][str(e['model_optimal_l1'])]['H_J_bits'], 4), G2E)

# ---- observed class frequencies, intervals ------------------------------------------------------------------------------------
for s in ('k768', 'k1024'):
    t = st[s]
    put(f'r.{s}.plong.obs', f(t['p_long_obs'], 5), G2S)
    put(f'r.{s}.plong.lo', f(t['p_long_CP95'][0], 5), G2S)
    put(f'r.{s}.plong.hi', f(t['p_long_CP95'][1], 5), G2S)
    put(f'r.{s}.HJobs', f(t['H_J_obs_plugin'], 4), G2S)
    put(f'r.{s}.HJobs.lo', f(t['H_J_obs_CP95'][0], 4), G2S)
    put(f'r.{s}.HJobs.hi', f(t['H_J_obs_CP95'][1], 4), G2S)
    put(f'r.{s}.z', f(t['z_obs_vs_model'], 2), G2S)
    for c, k in (('B1', 'B1'), ('RPAD', 'RPAD_m2'), ('B4', 'B4_m2')):
        put(f'r.{s}.p99.{c}', f(t['E8_full_decode_p99_us'][k] / 1000, 3), G2S)
for s in ('f640', 'f976', 'f1344'):
    t = st[s]
    put(f'r.{s}.plong', f(t['p_long_obs'], 5), G2S)
    put(f'r.{s}.plong.lo', f(t['p_long_CP95'][0], 5), G2S)
    put(f'r.{s}.plong.hi', f(t['p_long_CP95'][1], 5), G2S)
    put(f'r.{s}.HJ.lo', f(t['H_J_CP95'][0], 3), G2S)
    put(f'r.{s}.HJ.hi', f(t['H_J_CP95'][1], 3), G2S)
z = st['zero_failure_upper95']
put('r.ub.k', sci(z['per_100000'], 2, up=True), G2S)
put('r.ub.f', sci(z['per_20000'], 2, up=True), G2S)
put('r.ub.pooled', sci(z['pooled_260000'], 2, up=True), G2S)

# ---- E6 ablation --------------------------------------------------------------------------------------------------------------
for k in ('512', '768', '1024'):
    e6 = st['E6']['ML-KEM-' + k]
    put(f'r.e6.mm.{k}', grp(e6['M04+M09']['bytes']), G2S + ' (E6)')
    put(f'r.e6.mmp.{k}', f(e6['M04+M09']['saving_pct'], 1), G2S + ' (E6)')
    put(f'r.e6.b0.{k}', grp(e6['B0']['bytes']), G2S + ' (E6)')
    put(f'r.e6.b0p.{k}', f(e6['B0']['saving_pct'], 1), G2S + ' (E6)')

# ---- cost: hardened b4ct (E10) relative to E8 decoders ------------------------------------------------------------------------
E10 = json.loads((REPO / '17_Processed_Results/E10_results.json').read_text())
for s, kk in (('768', 'k768'), ('1024', 'k1024')):
    ct = E10['configs']['O2/P']['cttime'][s]
    full = ct['ct_full_dec']['median_ms']
    put(f'r.t7.hard.ref.{s}', f(full / (st[kk]['E8_full_decode_median_us']['B4_m2'] / 1000), 1), 'E10_results.json / g2_stats.json (E8)')
    put(f'r.t7.hard.rpad.{s}', f(full / (st[kk]['E8_full_decode_median_us']['RPAD_m2'] / 1000), 0), 'E10_results.json / g2_stats.json (E8)')
    put(f'r.t7.body.{s}', f(ct['ct_dec']['median_ms'] / ct['ref_dec']['median_ms'], 1), 'E10_results.json (same campaign, body only)')

# ---- memory (E8) and static stack usage ---------------------------------------------------------------------------------------
for s, tab in (('768', 'b4_768_396.bin'), ('1024', 'b4_1024_527.bin')):
    rows = [json.loads(l) for l in (REPO / f'16_Raw_Results/E8/mem_{s}.jsonl').read_text().splitlines() if l.strip()]
    none = next(r for r in rows if r['codec'] == 'none')
    b4 = next(r for r in rows if r['codec'] == 'B4_m2')
    put(f'r.k{s}.tabmem', grp(b4['table_bytes']), f'16_Raw_Results/E8/mem_{s}.jsonl')
    put(f'r.k{s}.dws', f((b4['peak_ws_after_load'] - none['peak_ws_after_load']) / 1e6, 1), f'16_Raw_Results/E8/mem_{s}.jsonl')
    put(f'r.k{s}.tabfile', grp((REPO / '16_Raw_Results/E8/tables' / tab).stat().st_size), '16_Raw_Results/E8/tables/' + tab)
su = {}
for line in (REV / 'regression/stack/b4ct.su').read_text().splitlines():
    loc, nbytes, _ = line.split('\t')
    su[loc.split(':')[-1]] = int(nbytes)
callees = sum(v for k, v in su.items() if k not in ('b4ct_decode', 'b4ct_encode', 'b4ct_init', 'b4ct_free'))
put('r.stack.dec', grp(su['b4ct_decode']), 'regression/stack/b4ct.su')
put('r.stack.callees', grp(callees), 'regression/stack/b4ct.su (all non-API functions of the module)')
put('r.stack.bound', grp(su['b4ct_decode'] + callees), 'regression/stack/b4ct.su')

# ---- regression tests ---------------------------------------------------------------------------------------------------------
m = re.search(r'TOTAL checks = (\d+), failures = (\d+)', (REV / 'regression/divtest.log').read_text())
assert m and m.group(2) == '0'
put('r.rg.div', grp(int(m.group(1))), 'regression/divtest.log')
dl = (REV / 'regression/divtest.log').read_text()
assert 'all u < 2^32: mismatches = 0' in dl
parts = re.findall(r'\(([bcd])\) [^:]+: (\d+) ', dl)
assert [p for p, _ in parts] == ['b', 'c', 'd']
other = sum(int(y) for _, y in parts)
put('r.rg.div.other', grp(other), 'regression/divtest.log, sections (b)-(d)')
m = re.search(r'N=11 .*radix_bodies_tested=(\d+) .*mismatches=0', (REV / 'regression/smalln_part2.log').read_text())
put('r.rg.radix11', grp(int(m.group(1))), 'regression/smalln_part2.log')

# ---- E11 page analysis ----------------------------------------------------------------------------------------------------------
def cpl(v):
    c = pg[v]['cells_per_leaf']
    return max(c, key=lambda k: c[k])


put('r.e11.768.B4.cpl', cpl('768_B4'), G4)
put('r.e11.768.B1.cpl', cpl('768_B1'), G4)
put('r.e11.768.B4.leaf', grp(pg['768_B4']['leaf']), G4)
put('r.e11.768.B1.leaf', grp(pg['768_B1']['leaf']), G4)
assert cpl('1024_B4') == cpl('1024_B1') and pg['1024_B4']['leaf'] == pg['1024_B1']['leaf']
put('r.e11.1024.cpl', cpl('1024_B4'), G4)
put('r.e11.1024.leaf', grp(pg['1024_B4']['leaf']), G4)
put('r.e11.match', str(sum(1 for v in pg.values() if isinstance(v, dict) and v.get('size_match'))), G4)
E11 = json.loads((REPO / '17_Processed_Results/E11_results.json').read_text())
r1024 = E11['results']['1024']
put('r.e11.ratio1024', f(r1024['B4']['read_decode_ms_median'] / r1024['B1']['read_decode_ms_median'], 0), 'E11_results.json')

# ---- new timing tests R1 and post-hoc diagnostic R1b ----------------------------------------------------------------------------
def timing(path, prefix):
    if not path.exists():
        print('warning: missing', path, file=sys.stderr)
        return
    R = json.loads(path.read_text())
    for stem, r in R.items():
        key = prefix + '.' + stem.replace('r1_', '').replace('_', '.')
        put(key + '.t', f(r['max_abs_t'], 2), str(path.relative_to(REV)))
        put(key + '.flag', 'yes' if r['flag'] else 'no', str(path.relative_to(REV)))
        put(key + '.med', f(r['median_us_fixed'], 1), str(path.relative_to(REV)))
        put(key + '.n', grp(int(r['meta']['n'])), str(path.relative_to(REV)))
        raw = [c for c in r['crops'] if c['crop_percentile'] is None][0]['t']
        put(key + '.traw', f(raw, 2), str(path.relative_to(REV)))
        top = max(r['crops'], key=lambda c: abs(c['t']))
        put(key + '.crop', 'raw' if top['crop_percentile'] is None else str(top['crop_percentile']), str(path.relative_to(REV)))
        put(key + '.tsigned', f(top['t'], 2), str(path.relative_to(REV)))
        put(key + '.unexp', r['meta'].get('unexpected_results', 'n/a'), str(path.relative_to(REV)))
        put(key + '.f25', f(r['max_abs_t_by_fraction']['0.25'], 2), str(path.relative_to(REV)))
        put(key + '.f50', f(r['max_abs_t_by_fraction']['0.5'], 2), str(path.relative_to(REV)))


timing(REV / 'new_experiments/R1/data/R1_results.json', 'r.r1')
timing(REV / 'new_experiments/R1b/data/R1b_results.json', 'r.r1b')
timing(REV / 'new_experiments/R1c/data/R1c_results.json', 'r.r1c')


def r1c_summary():
    """R1c aggregates: decisions, extremes over the 20 class-1 entries, and the radix mean difference at the crop of max |t|."""
    d = REV / 'new_experiments/R1c/data'
    if not (d / 'R1c_decision.json').exists():
        print('warning: missing R1c decision', file=sys.stderr)
        return
    src = 'new_experiments/R1c/data/R1c_decision.json + R1c_results.json'
    dec = json.loads((d / 'R1c_decision.json').read_text())
    res = json.loads((d / 'R1c_results.json').read_text())
    put('r.r1c.cls1.summary', dec['class1_summary'], src)
    put('r.r1c.radix.summary', dec['radix_summary'], src)
    put('r.r1c.cls1.entries', str(len(dec['class1'])), src)
    put('r.r1c.cls1.notdet', str(sum(v == 'NOT_DETECTED' for v in dec['class1'].values())), src)
    ct = [v['max_abs_t'] for k, v in res.items() if k.endswith('_ct') and '_radix_' not in k]
    ref = [v['max_abs_t'] for k, v in res.items() if k.endswith('_key_ref')]
    put('r.r1c.cls1.maxct', f(max(ct), 2), src)
    put('r.r1c.cls1.minref', f(min(ref), 2), src)
    put('r.r1c.cls1.maxref', f(max(ref), 2), src)
    put('r.r1c.cls1.nct', str(len(ct)), src)
    # radix: mean(fixed) - mean(random) in ns, at the crop where |t| is largest (same crop rule as r1_analyse.py)
    for st in ('768', '1024'):
        for impl in ('ct', 'ref'):
            stem = 'r1_O2_P_%s_radix_%s' % (st, impl)
            r = res[stem]
            top = max(r['crops'], key=lambda c: abs(c['t']))
            lines = (d / (stem + '.csv')).read_text().splitlines()
            hz = float(r['meta']['tsc_hz'])
            rows = [tuple(map(int, ln.split(','))) for ln in lines[2:] if ln]
            tk = [t for _, t in rows]
            thr = None
            if top['crop_percentile']:
                srt = sorted(tk)
                thr = srt[min(len(srt) - 1, int(len(srt) * top['crop_percentile'] / 100))]
            a = [t for k, t in rows if k == 0 and (thr is None or t <= thr)]
            b = [t for k, t in rows if k == 1 and (thr is None or t <= thr)]
            diff_ns = (sum(a) / len(a) - sum(b) / len(b)) / hz * 1e9
            put('r.r1c.radix.%s.%s.dns' % (st, impl), f(diff_ns, 1), 'new_experiments/R1c/data/' + stem + '.csv')
            put('r.r1c.radix.%s.%s.dnsabs' % (st, impl), f(abs(diff_ns), 1), 'new_experiments/R1c/data/' + stem + '.csv')
            put('r.r1c.radix.%s.%s.dcyc' % (st, impl), f(abs(diff_ns) * hz / 1e9, 1), 'new_experiments/R1c/data/' + stem + '.csv')
            put('r.r1c.radix.%s.%s.fixfaster' % (st, impl), 'yes' if diff_ns < 0 else 'no', 'new_experiments/R1c/data/' + stem + '.csv')


r1c_summary()

# ---- write ------------------------------------------------------------------------------------------------------------------------
lines = ['% generated by tools/make_numbers_rev.py -- do not edit by hand (revision v2)', r'\makeatletter']
for k in sorted(V):
    lines.append(r'\expandafter\def\csname val@%s\endcsname{%s}%% %s' % (k, V[k], SRC[k]))
lines.append(r'\makeatother')
OUT.write_text('\n'.join(lines) + '\n', encoding='utf-8')
(REV / 'numbers_rev_sources.json').write_text(json.dumps({k: [V[k], SRC[k]] for k in sorted(V)}, indent=1))
print('wrote', len(V), 'values to', OUT)
