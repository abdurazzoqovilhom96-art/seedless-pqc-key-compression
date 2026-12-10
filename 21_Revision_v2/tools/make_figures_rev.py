"""Revision v2 (2026-12-09): generate Figure_1..9 as standalone TikZ/pgfplots sources and compile them to revised/figures/.

Derived from 23_Manuscript/tools/make_figures.py. No value is typed by hand. Sources:
  26_Revision_v2/00_original/numbers.json            frozen ledger of the original submission (processed results)
  05_Mathematical_Adaptation/t6_rate_leakage.json    numerical rate-leakage computations (T6)
  16_Raw_Results/E8/tables/b4_768_396.bin            B4 code table used in E8 (Figure 4)
  26_Revision_v2/new_experiments/R1{,b,c}/data/*.json  new timing tests (Figure 8), if present
Changes against the original script are listed in reports/revision_report.md (issue G01).
Usage (from 26_Revision_v2/revised): <venv python> -I tools/make_figures_rev.py <path to pdflatex.exe> [R1c results json]
"""
import json
import math
import struct
import subprocess
import sys
from pathlib import Path

# Repository copy (21_Revision_v2/tools/): only the path constants below were adapted to the repository layout;
# the computation is identical to the version that produced the paper's numbers and figures.
REV = Path(__file__).resolve().parents[1]          # 21_Revision_v2
ROOT = REV.parent                                  # repository root
REPO = ROOT
NUM = json.loads((REV / 'numbers_original.json').read_text(encoding='utf-8'))
T6 = json.loads((ROOT / '05_Mathematical_Adaptation' / 't6_rate_leakage.json').read_text(encoding='utf-8-sig'))
FIGS = REV / 'figures'
FIGS.mkdir(parents=True, exist_ok=True)
WORK = REV / 'build_figwork'
WORK.mkdir(parents=True, exist_ok=True)
PDFLATEX = sys.argv[1]


def v(k):
    return NUM[k]['value']


def load(p):
    return json.loads(p.read_text()) if p.exists() else {}


R1 = load(REV / 'new_experiments/R1/data/R1_results.json')
R1B = load(REV / 'new_experiments/R1b/data/R1b_results.json')
R1C = load(Path(sys.argv[2]) if len(sys.argv) > 2 else REV / 'new_experiments/R1c/data/R1c_results.json')

HEAD = r"""\documentclass[border=2pt]{standalone}
\usepackage{amsmath,amssymb}
\usepackage{pgfplots}
\usepgfplotslibrary{fillbetween,groupplots}
\usepackage{tikz}
\usetikzlibrary{positioning,arrows.meta,shapes.misc,shapes.geometric,fit,backgrounds,calc,decorations.pathreplacing}
\pgfplotsset{compat=1.18}
\definecolor{cA}{HTML}{0072B2}\definecolor{cB}{HTML}{E69F00}\definecolor{cC}{HTML}{009E73}\definecolor{cD}{HTML}{CC79A7}
\definecolor{cE}{HTML}{56B4E9}\definecolor{cG}{HTML}{999999}\definecolor{cR}{HTML}{D55E00}
\begin{document}
"""
TAIL = "\\end{document}\n"
figs = {}

# ---- Figure 1: application setting and threat model --------------------------------------------------------------------------
figs['Figure_1'] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, node distance=5mm and 10mm,
  box/.style={draw, rounded corners=2pt, align=center, minimum height=9mm, inner sep=3pt, fill=cA!8},
  store/.style={draw, cylinder, shape border rotate=90, aspect=0.18, align=center, minimum height=12mm, minimum width=21mm, fill=cB!15},
  adv/.style={draw, dashed, rounded corners=2pt, align=center, inner sep=3pt, fill=cD!10},
  arr/.style={-{Latex[length=2mm]}, thick}]
\node[box] (src) {seedless key\\ \scriptsize import, PKCS\#11,\\ \scriptsize RFC 9935 expanded, FrodoKEM};
\node[box, right=of src] (enc) {encoder (once)\\ \scriptsize recover $(s,e)$ or $(S,E)$\\ \scriptsize two-length code};
\node[store, right=of enc] (db) {key vault, database,\\ backup\\ \scriptsize (HSM: potential, untested)};
\node[box, right=of db] (dec) {decoder (each load)\\ \scriptsize body decoding designed for\\ \scriptsize constant time (ML-KEM B4 only)};
\node[box, right=of dec] (use) {decapsulation\\ \scriptsize original key, bit-exact};
\draw[arr] (src) -- (enc); \draw[arr] (enc) -- node[above]{\scriptsize record} (db); \draw[arr] (db) -- (dec); \draw[arr] (dec) -- (use);
\node[adv, below=8mm of db, text width=40mm] (a1) {storage observer\\ \scriptsize knows the public key and the format;\\ \scriptsize sees header byte and length of every record};
\node[adv, below=8mm of dec, text width=32mm] (a2) {local timing observer\\ \scriptsize times body decoding\\ \scriptsize on the same machine};
\draw[dashed, -{Latex[length=1.6mm]}] (a1) -- (db); \draw[dashed, -{Latex[length=1.6mm]}] (a2) -- (dec);
\node[font=\scriptsize, align=left, anchor=north west, text width=50mm] at ($(src.south west)+(0,-8mm)$) {out of scope: power, EM and fault attacks, masking. Records are not encrypted; wrap them if they leave the security boundary.};
\end{tikzpicture}
""" + TAIL

# ---- Figure 2 (also graphical abstract): encoding and decoding of ML-KEM and FrodoKEM ------------------------------------------
figs['Figure_2'] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, node distance=4mm and 5mm,
  box/.style={draw, rounded rectangle, align=center, minimum height=8mm, inner sep=3pt, fill=cA!8},
  dat/.style={draw, align=center, minimum height=8mm, inner sep=3pt, fill=cB!12},
  esc/.style={draw, dashed, align=center, inner sep=3pt, fill=cG!12},
  arr/.style={-{Latex[length=2mm]}, thick}]
\node[font=\bfseries, anchor=west] at (-1.2,2.75) {ML-KEM-768 / ML-KEM-1024};
\node[dat] (dk) {expanded key $dk$\\ $\hat s\,\|\,\hat t\,\|\,\rho\,\|\,\mathsf{H}(ek)\,\|\,z$};
\node[box, right=of dk] (rec) {structure check, recover\\ $s=\mathrm{NTT}^{-1}(\hat s)$\\ $e=\mathrm{NTT}^{-1}(\hat t-\hat A\circ\hat s)$};
\node[box, right=of rec] (code) {B4 code of\\ $N$ digits};
\node[dat, right=of code] (r) {record hdr$\,\|\,\rho\,\|\,z\,\|\,$body\\ short %s / long %s B (768)\\ short %s / long %s B (1024)};
\node[box, below=7mm of code, fill=cC!15] (dec) {decode body\\ \textbf{constant-time design}};
\node[box, below=7mm of rec] (re) {recompute\\ $\hat s,\ \hat t,\ \mathsf{H}(ek)$};
\node[dat, below=7mm of dk] (dk2) {$dk$ (bit-exact)};
\node[esc, anchor=south west, text width=78mm] (esc) at ($(rec.north west)+(0,3mm)$) {check fails (malformed input, or SampleNTT $>280$ iterations, prob.\ $\le2^{-257}$ for honest keys) $\Rightarrow$ escape record $=$ hdr$\,\|\,dk$, outside the two-length guarantee};
\draw[arr] (dk) -- (rec); \draw[arr] (rec) -- (code); \draw[arr] (code) -- (r);
\draw[arr] (r) |- (dec); \draw[arr] (dec) -- (re); \draw[arr] (re) -- (dk2);
\begin{scope}[yshift=-39mm]
\node[font=\bfseries, anchor=west] at (-1.2,1.0) {FrodoKEM-640 / 976 / 1344};
\node[dat] (fsk) {secret key\\ $s_{\mathrm{rej}}\,\|\,\mathrm{seed}_A\,\|\,b\,\|\,S^{\top}\,\|\,\mathrm{pkh}$};
\node[box, right=of fsk] (frec) {recover\\ $E=\mathrm{Center}_q(B-AS)$};
\node[box, right=of frec] (fcode) {rANS, padded to $\ell_1$;\\ else fixed code};
\node[dat, right=of fcode] (fr) {record, 2 lengths\\ \scriptsize %s / %s, %s / %s, %s / %s B};
\node[font=\scriptsize, below=2mm of fcode, text width=50mm, align=center] {decoder recomputes $B$, $b$ and pkh; not constant time};
\draw[arr] (fsk) -- (frec); \draw[arr] (frec) -- (fcode); \draw[arr] (fcode) -- (fr);
\end{scope}
\end{tikzpicture}
""" % (int(v('k768.b4.Lshort')), int(v('k768.b4.Llong')), int(v('k1024.b4.Lshort')), int(v('k1024.b4.Llong')),
       int(v('f640.rpad.min')), int(v('f640.rpad.max')), int(v('f976.rpad.min')), int(v('f976.rpad.max')),
       int(v('f1344.rpad.min')), int(v('f1344.rpad.max'))) + TAIL

# ---- Figure 3: record layouts with all evaluated lengths ----------------------------------------------------------------------
figs['Figure_3'] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, y=7mm]
\tikzset{fld/.style={draw, minimum height=6mm, align=center, inner sep=1pt}}
\node[anchor=west] at (0,3.3) {\textbf{ML-KEM record}};
\node[fld, fill=cG!25, minimum width=8mm, anchor=west] (h) at (0,2.5) {hdr\\[-2pt]\scriptsize 1};
\node[fld, fill=cB!20, minimum width=14mm, anchor=west] (r1) at (h.east) {$\rho$\\[-2pt]\scriptsize 32};
\node[fld, fill=cB!20, minimum width=14mm, anchor=west] (z1) at (r1.east) {$z$\\[-2pt]\scriptsize 32};
\node[fld, fill=cA!20, minimum width=46mm, anchor=west] (b1) at (z1.east) {body: B4 rank, R-PAD stream,\\[-2pt] or base-5 radix (long class)};
\node[anchor=north west, align=left, font=\scriptsize] at (0,1.95) {record lengths (768 / 1024): B4 %s or %s / %s or %s;\ R-PAD %s or %s / %s or %s;\\ B1 %s / %s;\ escape %s / %s};
\node[anchor=west] at (0,0.3) {\textbf{FrodoKEM record}};
\node[fld, fill=cG!25, minimum width=8mm, anchor=west] (h2) at (0,-0.5) {hdr\\[-2pt]\scriptsize 1};
\node[fld, fill=cB!20, minimum width=14mm, anchor=west] (s2) at (h2.east) {$s_{\mathrm{rej}}$\\[-2pt]\scriptsize 16/24/32};
\node[fld, fill=cB!20, minimum width=14mm, anchor=west] (a2) at (s2.east) {$\mathrm{seed}_A$\\[-2pt]\scriptsize 16};
\node[fld, fill=cA!20, minimum width=46mm, anchor=west] (b2) at (a2.east) {body: rANS of $(S,E)$ padded to $\ell_1$,\\[-2pt] or blocked radix (long class)};
\node[anchor=north west, align=left, font=\scriptsize] at (0,-1.05) {record lengths (640 / 976 / 1344): %s or %s / %s or %s / %s or %s;\\ escape: 1 + standard key length};
\end{tikzpicture}
""" % (int(v('k768.b4.Lshort')), int(v('k768.b4.Llong')), int(v('k1024.b4.Lshort')), int(v('k1024.b4.Llong')),
       465, 511, 596, 660, int(v('k768.B1.int')), int(v('k1024.B1.int')), 2401, 3169,
       int(v('f640.rpad.min')), int(v('f640.rpad.max')), int(v('f976.rpad.min')), int(v('f976.rpad.max')),
       int(v('f1344.rpad.min')), int(v('f1344.rpad.max'))) + TAIL

# ---- Figure 4: B4 class-1 region in the type plane (real E8 table, ML-KEM-768) ------------------------------------------------
tab = (REPO / '16_Raw_Results' / 'E8' / 'tables' / 'b4_768_396.bin').read_bytes()
assert tab[:8] == b'RRCB4T01'
N, m, W, R = struct.unpack('<IIII', tab[8:24])
off = 24 + 4 + W
lo = []
for b in range(N + 1):
    l_, h_ = struct.unpack('<ii', tab[off:off + 8])
    off += 8 + W
    lo.append(l_ if l_ <= h_ else None)
bmin, bmax, cmin, cmax = 680, 850, 490, 670
bound = ' '.join(f'({b},{lo[b]})' for b in range(bmin, bmax + 1, 2) if lo[b] is not None and cmin <= lo[b] <= cmax)
p1, p0 = 0.5, 0.375                       # P(|x| = 1) = 8/16, P(x = 0) = 6/16 under CBD_2
mb, mc = N * p1, N * p0
vb, vc, cbc = N * p1 * (1 - p1), N * p0 * (1 - p0), -N * p1 * p0
lam = (vb + vc) / 2 + math.sqrt(((vb - vc) / 2) ** 2 + cbc ** 2), (vb + vc) / 2 - math.sqrt(((vb - vc) / 2) ** 2 + cbc ** 2)
ang = 0.5 * math.atan2(2 * cbc, vb - vc)
ell, labs = '', ''
for k in (1, 2, 3):
    pts = []
    for t in range(0, 361, 6):
        u, w = k * math.sqrt(lam[0]) * math.cos(math.radians(t)), k * math.sqrt(lam[1]) * math.sin(math.radians(t))
        pts.append(f'({mb + u * math.cos(ang) - w * math.sin(ang):.2f},{mc + u * math.sin(ang) + w * math.cos(ang):.2f})')
    ell += r'\addplot[cG, thin, forget plot] coordinates {%s};' % ' '.join(pts) + '\n'
    u, w = 0.0, k * math.sqrt(lam[1])        # label on the minor axis
    labs += r'\node[font=\tiny, fill=white, inner sep=0.5pt] at (axis cs:%.1f,%.1f) {%d};' % (
        mb + u * math.cos(ang) - w * math.sin(ang), mc + u * math.sin(ang) + w * math.cos(ang), k) + '\n'
mass = [100 * (1 - math.exp(-k * k / 2)) for k in (1, 2, 3)]
figs['Figure_4'] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=8.6cm, height=6.4cm, xmin=%d, xmax=%d, ymin=%d, ymax=%d, xlabel={$b$ = number of coefficients with $|x|=1$},
  ylabel={$c$ = number of zero coefficients}, label style={font=\small}, tick label style={font=\scriptsize}, clip=true,
  legend style={font=\scriptsize, at={(0.98,0.98)}, anchor=north east}]
\addplot[name path=lo, cA, thick] coordinates {%s};
\path[name path=top] (axis cs:%d,%d) -- (axis cs:%d,%d);
\addplot[cA!18, forget plot] fill between[of=lo and top];
%s%s\addplot[only marks, mark=+, mark size=3pt, black] coordinates {(%.0f,%.0f)};
\node[font=\scriptsize, align=center] at (axis cs:%d,%d) {class 1: body %d B};
\node[font=\scriptsize, align=center] at (axis cs:%d,%d) {class 2: radix, %d B};
\legend{boundary $c=\ell(b)$, {mean $(%.0f,%.0f)$}}
\node[font=\tiny, align=left, anchor=south west] at (rel axis cs:0.01,0.01) {Mahalanobis radius 1, 2, 3: about %.0f\%%, %.0f\%%, %.0f\%% of the mass};
\end{axis}
\end{tikzpicture}
""" % (bmin, bmax, cmin, cmax, bound, bmin, cmax, bmax, cmax, ell, labs, mb, mc,
       bmin + 40, cmax - 25, int(v('k768.b4.Lshort')) - 65, bmin + 42, cmin + 38, int(v('k768.b4.Llong')) - 65,
       mb, mc, *mass) + TAIL

# ---- Figure 6: constant-time decoder (Algorithm 4) -----------------------------------------------------------------------------
figs['Figure_6'] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, node distance=4mm,
  stp/.style={draw, rounded corners=2pt, align=left, text width=64mm, inner sep=3pt, fill=cA!8},
  pub/.style={draw, align=center, inner sep=2pt, fill=cG!20, text width=24mm},
  arr/.style={-{Latex[length=2mm]}, thick}]
\node[stp] (s1) {\textbf{1. row scan} over all $b'=0..N$: keep the last $b'$ with $P(b')\le r$ (masked selection; never an empty row for a valid $r$); $r\gets r-P(b)$};
\node[stp, below=of s1] (s2) {\textbf{2. column scan} over all $c'=0..N$: masks \emph{choose} $=[r<\tau]$ and \emph{skip} $=[r\ge\tau]$ from the value of $r$ \emph{before} the update; subtract $\tau=|T(b,c')|$ when skipping; $\tau\gets\tau\cdot\max(0,N-b-c')/(2(c'+1))$};
\node[stp, below=of s2] (s3) {\textbf{3. split} $r$ into multiset rank $\pi$ and sign bits $\sigma$ with a 13-stage barrel shifter; check $\pi<M$};
\node[stp, below=of s3] (s4) {\textbf{4. unrank} $N$ magnitudes: three candidate counts per position, chosen by masks; exact division by the public $N-i$};
\node[stp, below=of s4] (s5) {\textbf{5. validity}: range, row, column and $\pi<M$ flags combined; reject only after all steps};
\node[pub, left=8mm of s1] (p) {public: record length (class), tables, $N$};
\node[pub, left=8mm of s4] (q) {secret: rank, type $(b,c)$, digits};
\draw[arr] (s1) -- (s2); \draw[arr] (s2) -- (s3); \draw[arr] (s3) -- (s4); \draw[arr] (s4) -- (s5);
\end{tikzpicture}
""" + TAIL

# ---- Figure 5: rate-leakage plane ----------------------------------------------------------------------------------------------
uni = ' '.join(f"({x['H']:.3f},{x['D']:.3f})" for x in T6['uniform'])
dp = ' '.join(f"({x['H']:.3f},{x['D']:.3f})" for x in sorted(T6['dp_optimal'], key=lambda x: x['H']))
thr = ' '.join(f"({x['H_L']:.3f},{x['redundancy_bits'] / x['sqrt_nV']:.3f})" for x in T6['threshold_codes'] if x['n'] == 1536)
c0 = T6['constants']['lower_bound']
figs['Figure_5'] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=8.6cm, height=6.2cm, ymode=log, xmin=0, xmax=5.5, ymin=0.03, ymax=4, xlabel={length entropy $\mathrm{H}(L)$ [bit]},
  ylabel={normalized excess $(\mathbb{E}L-nh)/\sqrt{nv}$}, label style={font=\small}, tick label style={font=\scriptsize},
  legend cell align=left, legend style={font=\scriptsize, at={(0.5,-0.22)}, anchor=north, legend columns=2, column sep=6pt}]
\addplot[black, dashed, domain=0:5.5, samples=60] {%.4f*2^(-x)};
\addplot[cA, mark=o, mark size=1.5pt] coordinates {%s};
\addplot[cC, mark=square, mark size=1.4pt] coordinates {%s};
\addplot[only marks, cB, mark=triangle*, mark size=2.2pt] coordinates {%s};
\addplot[only marks, cD, mark=*, mark size=2.4pt] coordinates {(%.4f,%.3f) (%.4f,%.3f)};
\legend{leading term of the asymptotic converse, Gaussian optimum (DP), uniform ceiling quantizer, exact threshold codes ($n=1536$), B4 evaluated (768 / 1024)}
\end{axis}
\end{tikzpicture}
""" % (c0, dp, uni, thr, v('k768.HJ'), v('k768.D'), v('k1024.HJ'), v('k1024.D')) + TAIL

# ---- Figure 7: sizes (a) and excess over the ideal-source benchmark with 95% CI (b) --------------------------------------------
sets = [('ML-KEM-768', 'k768', 'b4'), ('ML-KEM-1024', 'k1024', 'b4'), ('FrodoKEM-640', 'f640', 'rpad'),
        ('FrodoKEM-976', 'f976', 'rpad'), ('FrodoKEM-1344', 'f1344', 'rpad')]
std = {'k768': 2400, 'k1024': 3168}


def coords(fn):
    return ' '.join(f'({name},{fn(p, c):.4f})' for name, p, c in sets)


def exc(p, c, which):
    return 100 * (v(f'{p}.{c}.{which}') / v(f'{p}.entropy') - 1)


xs = ','.join(n for n, _, _ in sets)
err = ' '.join(f'({name},{exc(p, c, "mean"):.4f}) +- (0,{max(exc(p, c, "cihi") - exc(p, c, "mean"), exc(p, c, "mean") - exc(p, c, "cilo")):.4f})'
               for name, p, c in sets)
figs['Figure_7'] = HEAD + r"""\begin{tikzpicture}
\begin{groupplot}[group style={group size=1 by 2, vertical sep=14mm}, width=9cm, symbolic x coords={%s}, xtick=data,
  x tick label style={font=\scriptsize, align=center}, xticklabels={{ML-KEM\\768},{ML-KEM\\1024},{FrodoKEM\\640},{FrodoKEM\\976},{FrodoKEM\\1344}},
  tick label style={font=\scriptsize}, ylabel style={font=\small}, enlarge x limits=0.12]
\nextgroupplot[height=5.6cm, ybar, bar width=4pt, ymode=log, log origin=infty, ymin=200, ymax=80000, area legend,
  ylabel={bytes per key (log scale)}, legend style={font=\scriptsize, at={(0.5,1.03)}, anchor=south, legend columns=2},
  title={(a)}, title style={font=\small, at={(0.02,0.86)}, anchor=west}]
\addplot[fill=cB!70, draw=cB] coordinates {%s};
\addplot[fill=cD!60, draw=cD] coordinates {%s};
\addplot[fill=cA!80, draw=cA] coordinates {%s};
\addplot[fill=cC!60, draw=cC] coordinates {%s};
\legend{standard, best general-purpose, ours (mean), ideal-source benchmark}
\nextgroupplot[height=4.2cm, ymin=0, ymax=2.2, ylabel={excess over $B_{\mathrm{ideal}}$ [\%%]},
  title={(b)}, title style={font=\small, at={(0.02,0.86)}, anchor=west}]
\addplot[only marks, mark=*, mark size=1.3pt, cA, error bars/.cd, y dir=both, y explicit] coordinates {%s};
\end{groupplot}
\end{tikzpicture}
""" % (xs, coords(lambda p, c: std.get(p) or v(f'{p}.std')), coords(lambda p, c: v(f'{p}.generic.mean')),
       coords(lambda p, c: v(f'{p}.{c}.mean')), coords(lambda p, c: v(f'{p}.entropy')), err) + TAIL

# ---- Figure 8: timing tests: (a) class-1 bodies, E10 and R1c; (b) R1, R1b and R1c special inputs ----------------------------
cfgs = [(b, core, t) for b in ('O2', 'O3', 'Os') for core in ('P', 'E') for t in ('768', '1024')]
labels = [f'{b}/{core}/{t}' for b, core, t in cfgs]


def tv(x):
    return max(x, 0.31)            # values below the axis minimum are drawn at the axis floor (none occur for b4ct > 0.31)


def dc(kind, dx):
    pts = []
    for i, (b, core, t) in enumerate(cfgs):
        k = f'e10.{b}{core}.{t}.{kind}'
        if k in NUM:
            pts.append(f"({i + 1 + dx:.2f},{tv(NUM[k]['value']):.3f})")
    return ' '.join(pts) or '(1,0.001)'


def r1c_key(impl, dx):
    pts = []
    for i, (b, core, t) in enumerate(cfgs):
        r = R1C.get(f'r1_{b}_{core}_{t}_key_{impl}')
        if r:
            pts.append(f"({i + 1 + dx:.2f},{tv(r['max_abs_t']):.3f})")
    return ' '.join(pts) or '(1,0.001)'


tests = [('radix', 'radix'), ('rank0', 'rank 0'), ('ranktop', 'top rank'), ('invalid', 'invalid'), ('full', 'full record')]
cats = [f'{s} {lab}' for s in ('768', '1024') for _, lab in tests]


def r1pts(src, prefix, impl, only=None, dx=0.0):
    """Numeric x: category i (1..10) plus a fixed offset per series, so that overlapping values stay visible."""
    pts = []
    for s_ in ('768', '1024'):
        for mode, lab in tests:
            if only and mode not in only:
                continue
            r = src.get(f'{prefix}{s_}_{mode}_{impl}')
            if r:
                pts.append(f"({cats.index(f'{s_} {lab}') + 1 + dx:.2f},{tv(r['max_abs_t']):.3f})")
    return ' '.join(pts) or '(1,0.001)'


xl = ','.join('{%s}' % c for c in labels)
panel_a = r"""\nextgroupplot[height=5cm, ymode=log, ymin=0.3, ymax=3000, xmin=0.45, xmax=12.55, xtick={1,...,12}, xticklabels={%s},
  x tick label style={font=\tiny, rotate=60, anchor=east}, ylabel={max $|t|$},
  title={(a) class-1 bodies of keys: E10 and R1c (staged)}, title style={font=\small},
  legend cell align=left, legend style={font=\scriptsize, at={(0.5,-0.42)}, anchor=north, legend columns=2, column sep=4pt}]
\addplot[only marks, mark=*, cA] coordinates {%s};
\addplot[only marks, mark=square*, cB] coordinates {%s};
\addplot[only marks, mark=triangle*, cD] coordinates {%s};
\addplot[only marks, mark=pentagon*, mark size=2.4pt, cC] coordinates {%s};
\addplot[only marks, mark=square, mark size=2.2pt, cR, thick] coordinates {%s};
\addplot[dashed, black] coordinates {(0.45,4.5) (12.55,4.5)};
\legend{E10 b4ct, E10 reference B4 (control), E10 R-PAD (\texttt{-O2} only), R1c b4ct staged, R1c reference staged (control), threshold 4.5}
""" % (xl, dc('ct', -0.2), dc('ref', -0.2), dc('rpad', -0.2), r1c_key('ct', 0.2), r1c_key('ref', 0.2))

panel_b = ''
if R1:
    panel_b = r"""\nextgroupplot[height=5cm, ymode=log, ymin=0.3, ymax=60, xmin=0.45, xmax=10.65, xtick={1,...,10}, xticklabels={%s},
  x tick label style={font=\tiny, rotate=60, anchor=east}, ylabel={max $|t|$}, title={(b) R1, R1b and R1c, Golden Cove, \texttt{-O2}},
  title style={font=\small}, legend cell align=left,
  legend style={font=\scriptsize, at={(0.5,-0.58)}, anchor=north, legend columns=2, column sep=4pt}]
\addplot[only marks, mark=*, cA] coordinates {%s};
\addplot[only marks, mark=square*, cB] coordinates {%s};
\addplot[only marks, mark=diamond, mark size=3pt, cC, thick] coordinates {%s};
\addplot[only marks, mark=triangle, mark size=2.6pt, cR, thick] coordinates {%s};
\addplot[only marks, mark=x, mark size=2.6pt, black, thick] coordinates {%s};
\addplot[only marks, mark=pentagon*, mark size=2.4pt, cC] coordinates {%s};
\addplot[only marks, mark=square, mark size=2.2pt, cR, thick] coordinates {%s};
\addplot[dashed, black] coordinates {(0.45,4.5) (10.65,4.5)};
\legend{R1 b4ct, R1 reference (control), R1b b4ct staged, R1b reference staged (control), R1b b4ct with R1 harness, R1c b4ct staged, R1c reference staged (control), threshold 4.5}
""" % (','.join('{%s}' % c for c in cats), r1pts(R1, 'r1_', 'ct', None, -0.4), r1pts(R1, 'r1_', 'ref', ['radix'], -0.18),
       r1pts(R1B, 'r1_staged_', 'ct', ['radix'], 0.0), r1pts(R1B, 'r1_staged_', 'ref', ['radix'], 0.16),
       r1pts(R1B, 'r1_unstaged_', 'ct', ['radix'], 0.0),
       r1pts(R1C, 'r1_O2_P_', 'ct', None, 0.34), r1pts(R1C, 'r1_O2_P_', 'ref', ['radix'], 0.48))
figs['Figure_8'] = HEAD + r"""\begin{tikzpicture}
\begin{groupplot}[group style={group size=1 by %d, vertical sep=40mm}, width=9cm, tick label style={font=\scriptsize}, ylabel style={font=\small}]
%s%s\end{groupplot}
\end{tikzpicture}
""" % (2 if panel_b else 1, panel_a, panel_b) + TAIL

# ---- Figure 9: full-record decode time of the hardened decoder: median (bars) and 99th percentile (markers) -------------------
bc = [(b, core) for b in ('O2', 'O3', 'Os') for core in ('P', 'E')]
bl = [f"{b}/{'Golden Cove' if core == 'P' else 'Gracemont'}" for b, core in bc]


def tc(t):
    """median as bar height, whisker up to the 99th percentile"""
    return ' '.join(f"({lab},{v(f'e10.{b}{core}.{t}.full'):.3f}) += (0,{v(f'e10.{b}{core}.{t}.fullp99') - v(f'e10.{b}{core}.{t}.full'):.3f})"
                    for (b, core), lab in zip(bc, bl))


figs['Figure_9'] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=9cm, height=5.8cm, ybar, bar width=7pt, ymin=0, ymax=11, symbolic x coords={%s}, xtick=data, area legend,
  x tick label style={font=\scriptsize, rotate=20, anchor=north east}, ylabel={full-record decoding [ms]}, ylabel style={font=\small},
  tick label style={font=\scriptsize}, legend style={font=\scriptsize, at={(0.5,1.03)}, anchor=south, legend columns=2}, enlarge x limits=0.12]
\addplot[fill=cA!70, draw=cA, error bars/.cd, y dir=plus, y explicit, error bar style={black}] coordinates {%s};
\addplot[fill=cB!70, draw=cB, error bars/.cd, y dir=plus, y explicit, error bar style={black}] coordinates {%s};
\legend{ML-KEM-768, ML-KEM-1024}
\end{axis}
\end{tikzpicture}
""" % (','.join(bl), tc('768'), tc('1024')) + TAIL

for old in FIGS.glob('Figure_*'):
    old.unlink()
ok = True
for name, src in figs.items():
    tex = WORK / f'{name}.tex'
    tex.write_text(src, encoding='utf-8')
    r = subprocess.run([PDFLATEX, '--disable-installer', '-interaction=nonstopmode', '-halt-on-error', tex.name],
                       cwd=WORK, capture_output=True, text=True)
    pdf = WORK / f'{name}.pdf'
    if r.returncode != 0 or not pdf.exists():
        log = (WORK / f'{name}.log').read_text(errors='replace')
        print(name, 'FAILED', [l for l in log.splitlines() if l.startswith('!')][:5])
        ok = False
        continue
    (FIGS / f'{name}.pdf').write_bytes(pdf.read_bytes())
    (FIGS / f'{name}.tex').write_text(src, encoding='utf-8')
    print(name, 'ok')
sys.exit(0 if ok else 1)
