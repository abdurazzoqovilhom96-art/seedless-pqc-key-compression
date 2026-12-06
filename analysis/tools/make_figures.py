"""Generate Figure_1..9 as standalone TikZ/pgfplots sources and compile them to src/figs/*.pdf.

No new measurements: plotted values come from build/numbers.json (extracted from the processed result files), from
05_Mathematical_Adaptation/t6_rate_leakage.json, and from the B4 table used in E8 (16_Raw_Results/E8/tables/b4_768_396.bin).
Usage: <venv python> -I make_figures.py <path to pdflatex.exe>
"""
import json
import math
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
NUM = json.loads((HERE / "build" / "numbers.json").read_text(encoding="utf-8"))
T6 = json.loads((ROOT / "05_Mathematical_Adaptation" / "t6_rate_leakage.json").read_text(encoding="utf-8-sig"))
FIGS = HERE / "src" / "figs"
FIGS.mkdir(parents=True, exist_ok=True)
WORK = HERE / "build" / "figwork"
WORK.mkdir(parents=True, exist_ok=True)
PDFLATEX = sys.argv[1]


def v(k):
    return NUM[k]["value"]


HEAD = r"""\documentclass[border=2pt]{standalone}
\usepackage{amsmath,amssymb}
\usepackage{pgfplots}
\usepgfplotslibrary{fillbetween}
\usepackage{tikz}
\usetikzlibrary{positioning,arrows.meta,shapes.misc,shapes.geometric,fit,backgrounds,calc,decorations.pathreplacing}
\pgfplotsset{compat=1.18}
\definecolor{cA}{HTML}{0072B2}\definecolor{cB}{HTML}{E69F00}\definecolor{cC}{HTML}{009E73}\definecolor{cD}{HTML}{CC79A7}
\definecolor{cE}{HTML}{56B4E9}\definecolor{cG}{HTML}{999999}
\begin{document}
"""
TAIL = "\\end{document}\n"
figs = {}

# ---- Figure 1: application and threat model (schematic) ----
figs["Figure_1"] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, node distance=5mm and 9mm,
  box/.style={draw, rounded corners=2pt, align=center, minimum height=9mm, inner sep=3pt, fill=cA!8},
  store/.style={draw, cylinder, shape border rotate=90, aspect=0.18, align=center, minimum height=12mm, minimum width=19mm, fill=cB!15},
  adv/.style={draw, dashed, rounded corners=2pt, align=center, inner sep=3pt, fill=cD!10},
  arr/.style={-{Latex[length=2mm]}, thick}]
\node[box] (src) {key source\\ \scriptsize import, PKCS\#11, RFC 9935\\ \scriptsize expanded key, no seed};
\node[box, right=of src] (enc) {encoder\\ \scriptsize recover $(s,e)$ or $(S,E)$\\ \scriptsize two-length code};
\node[store, right=of enc] (db) {key vault /\\ HSM backup};
\node[box, right=of db] (dec) {decoder\\ \scriptsize constant time (ML-KEM)\\ \scriptsize recompute public part};
\node[box, right=of dec] (use) {decapsulation\\ \scriptsize original key, bit-exact};
\draw[arr] (src) -- (enc); \draw[arr] (enc) -- node[above]{\scriptsize record} (db); \draw[arr] (db) -- (dec); \draw[arr] (dec) -- (use);
\node[adv, below=7mm of db] (a1) {observer of storage\\ \scriptsize sees record lengths\\ \scriptsize (file sizes, allocation)};
\node[adv, below=7mm of dec] (a2) {local timing observer\\ \scriptsize measures decoding time};
\draw[dashed, -{Latex[length=1.6mm]}] (a1) -- (db); \draw[dashed, -{Latex[length=1.6mm]}] (a2) -- (dec);
\end{tikzpicture}
""" + TAIL

# ---- Figure 2: encode/decode pipeline ----
figs["Figure_2"] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, node distance=4mm and 6mm,
  box/.style={draw, rounded rectangle, align=center, minimum height=8mm, inner sep=3pt, fill=cA!8},
  dat/.style={draw, align=center, minimum height=8mm, inner sep=3pt, fill=cB!12},
  arr/.style={-{Latex[length=2mm]}, thick}]
\node[dat] (dk) {expanded key $dk$\\ $\hat s\,\|\,\hat t\,\|\,\rho\,\|\,H(ek)\,\|\,z$};
\node[box, right=of dk] (rec) {recover\\ $s=\mathrm{NTT}^{-1}(\hat s)$\\ $e=\mathrm{NTT}^{-1}(\hat t-\hat A\circ\hat s)$};
\node[box, right=of rec] (code) {two-length code\\ (B4 / R-PAD)};
\node[dat, right=of code] (r) {record\\ hdr$\,\|\,\rho\,\|\,z\,\|\,$body\\ length $\in\{\ell_1,\ell_2\}$};
\node[box, below=7mm of code] (dec) {decode digits\\ (constant time, b4ct)};
\node[box, below=7mm of rec] (re) {recompute\\ $\hat s,\ \hat t,\ H(ek)$};
\node[dat, below=7mm of dk] (dk2) {$dk$ (bit-exact)};
\node[draw, dashed, align=center, above=3mm of code] (esc) {structure check fails $\Rightarrow$ escape record (verbatim)};
\draw[arr] (dk) -- (rec); \draw[arr] (rec) -- (code); \draw[arr] (code) -- (r);
\draw[arr] (r) |- (dec); \draw[arr] (dec) -- (re); \draw[arr] (re) -- (dk2);
\end{tikzpicture}
""" + TAIL

# ---- Figure 3: record byte layouts (from the format specification) ----
fh = [int(v("f640.header")), 41, 49]
figs["Figure_3"] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, y=7mm]
\tikzset{fld/.style={draw, minimum height=6mm, align=center, inner sep=1pt}}
\node[anchor=west] at (0,3.2) {\textbf{ML-KEM record} (normal)};
\node[fld, fill=cG!25, minimum width=8mm, anchor=west] (h) at (0,2.4) {hdr\\[-2pt]\scriptsize 1};
\node[fld, fill=cB!20, minimum width=22mm, anchor=west] (r1) at (h.east) {$\rho$\\[-2pt]\scriptsize 32};
\node[fld, fill=cB!20, minimum width=22mm, anchor=west] (z1) at (r1.east) {$z$\\[-2pt]\scriptsize 32};
\node[fld, fill=cA!20, minimum width=48mm, anchor=west] (b1) at (z1.east) {body: B4 rank or base-5 radix of $N$ digits\\[-2pt]\scriptsize %s or %s bytes (768);\ %s or %s bytes (1024)};
\node[anchor=west] at (0,1.2) {\textbf{FrodoKEM record} (normal)};
\node[fld, fill=cG!25, minimum width=8mm, anchor=west] (h2) at (0,0.4) {hdr\\[-2pt]\scriptsize 1};
\node[fld, fill=cB!20, minimum width=22mm, anchor=west] (s2) at (h2.east) {$s$\\[-2pt]\scriptsize 16/24/32};
\node[fld, fill=cB!20, minimum width=22mm, anchor=west] (a2) at (s2.east) {$\mathrm{seed}_A$\\[-2pt]\scriptsize 16};
\node[fld, fill=cA!20, minimum width=48mm, anchor=west] (b2) at (a2.east) {body: rANS of $(S,E)$, padded; else fixed code\\[-2pt]\scriptsize short / long class};
\node[anchor=west] at (0,-0.8) {\textbf{Escape record} (any other input)};
\node[fld, fill=cG!25, minimum width=8mm, anchor=west] (h3) at (0,-1.6) {hdr};
\node[fld, fill=cD!15, minimum width=92mm, anchor=west] at (h3.east) {original key bytes, verbatim};
\end{tikzpicture}
""" % (int(v("k768.b4.Lshort")) - 65, int(v("k768.b4.Llong")) - 65, int(v("k1024.b4.Lshort")) - 65, int(v("k1024.b4.Llong")) - 65) + TAIL

# ---- Figure 4: B4 class-1 region in the type plane (real E8 table, ML-KEM-768) ----
tab = (ROOT / "16_Raw_Results" / "E8" / "tables" / "b4_768_396.bin").read_bytes()
assert tab[:8] == b"RRCB4T01"
N, m, W, R = struct.unpack("<IIII", tab[8:24])
off = 24 + 4 + W
lo = []
for b in range(N + 1):
    l_, h_ = struct.unpack("<ii", tab[off:off + 8])
    off += 8 + W
    lo.append(l_ if l_ <= h_ else None)
bmin, bmax, cmin, cmax = 680, 860, 490, 670
bound = " ".join(f"({b},{lo[b]})" for b in range(bmin, bmax + 1, 2) if lo[b] is not None and cmin <= lo[b] <= cmax)
upper = " ".join(f"({b},{N - b})" for b in range(bmin, bmax + 1, 2) if cmin <= N - b <= cmax + 200)
p1, p0 = 0.5, 0.375
mb, mc = N * p1, N * p0
vb, vc, cbc = N * p1 * (1 - p1), N * p0 * (1 - p0), -N * p1 * p0
lam = (vb + vc) / 2 + math.sqrt(((vb - vc) / 2) ** 2 + cbc ** 2), (vb + vc) / 2 - math.sqrt(((vb - vc) / 2) ** 2 + cbc ** 2)
ang = 0.5 * math.atan2(2 * cbc, vb - vc)
ell = ""
for k in (1, 2, 3):
    pts = []
    for t in range(0, 361, 6):
        u, w = k * math.sqrt(lam[0]) * math.cos(math.radians(t)), k * math.sqrt(lam[1]) * math.sin(math.radians(t))
        pts.append(f"({mb + u * math.cos(ang) - w * math.sin(ang):.2f},{mc + u * math.sin(ang) + w * math.cos(ang):.2f})")
    ell += r"\addplot[cG, thin] coordinates {%s};" % " ".join(pts) + "\n"
figs["Figure_4"] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=8.6cm, height=6.4cm, xmin=%d, xmax=%d, ymin=%d, ymax=%d, xlabel={$b$ = number of coefficients with $|x|=1$},
  ylabel={$c$ = number of zero coefficients}, label style={font=\small}, tick label style={font=\scriptsize}, clip=true,
  legend style={font=\scriptsize, at={(0.98,0.98)}, anchor=north east}]
\addplot[name path=lo, cA, thick] coordinates {%s};
\path[name path=top] (axis cs:%d,%d) -- (axis cs:%d,%d);
\addplot[cA!18] fill between[of=lo and top];
%s\addplot[only marks, mark=+, black] coordinates {(%.0f,%.0f)};
\node[font=\scriptsize, align=center] at (axis cs:%d,%d) {class 1: body %d B};
\node[font=\scriptsize, align=center] at (axis cs:%d,%d) {class 2: radix, %d B};
\legend{boundary $c=\ell(b)$}
\end{axis}
\end{tikzpicture}
""" % (bmin, bmax, cmin, cmax, bound, bmin, cmax, bmax, cmax, ell, mb, mc,
       bmin + 40, cmax - 25, int(v("k768.b4.Lshort")) - 65, bmax - 45, cmin + 20, int(v("k768.b4.Llong")) - 65) + TAIL

# ---- Figure 5: constant-time decoder data flow (schematic of b4ct_decode) ----
figs["Figure_5"] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, node distance=4mm,
  stp/.style={draw, rounded corners=2pt, align=left, text width=62mm, inner sep=3pt, fill=cA!8},
  pub/.style={draw, align=center, inner sep=2pt, fill=cG!20, text width=24mm},
  arr/.style={-{Latex[length=2mm]}, thick}]
\node[stp] (s1) {\textbf{1. row search} over all $b=0..N$: keep the last $b$ with prefix $P(b)\le r$ (masked select, no early exit)};
\node[stp, below=of s1] (s2) {\textbf{2. column search} over all $k=0..N$: subtract class sizes $|T(b,k)|$ while in range (masked)};
\node[stp, below=of s2] (s3) {\textbf{3. split} rank into multiset rank and sign bits with a fixed 13-stage barrel shifter};
\node[stp, below=of s3] (s4) {\textbf{4. unrank} $N$ magnitudes: three candidate counts per position, chosen by masks; exact division by public $N-i$};
\node[stp, below=of s4] (s5) {\textbf{5. validity}: canonicity and range flags combined; reject only after all steps};
\node[pub, left=8mm of s1] (p) {public: record length (class), tables, $N$};
\node[pub, left=8mm of s4] (q) {secret: rank, type $(b,c)$, digits};
\draw[arr] (s1) -- (s2); \draw[arr] (s2) -- (s3); \draw[arr] (s3) -- (s4); \draw[arr] (s4) -- (s5);
\end{tikzpicture}
""" + TAIL

# ---- Figure 6: rate-leakage plane ----
uni = " ".join(f"({x['H']:.3f},{x['D']:.3f})" for x in T6["uniform"])
dp = " ".join(f"({x['H']:.3f},{x['D']:.3f})" for x in sorted(T6["dp_optimal"], key=lambda x: x["H"]))
thr = " ".join(f"({x['H_L']:.3f},{x['redundancy_bits'] / x['sqrt_nV']:.3f})" for x in T6["threshold_codes"] if x["n"] == 1536)
c0 = T6["constants"]["lower_bound"]
figs["Figure_6"] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=8.6cm, height=6.2cm, ymode=log, xmin=0, xmax=5.5, ymin=0.03, ymax=4, xlabel={length leakage $\mathrm{H}(L)$ [bit]},
  ylabel={normalized excess $(\mathbb{E}L-nH)/\sqrt{nV}$}, label style={font=\small}, tick label style={font=\scriptsize},
  legend style={font=\scriptsize, at={(0.5,-0.22)}, anchor=north, legend columns=2}]
\addplot[black, dashed, domain=0:5.5, samples=60] {%.4f*2^(-x)};
\addplot[cA, mark=o, mark size=1.5pt] coordinates {%s};
\addplot[cC, mark=square, mark size=1.4pt] coordinates {%s};
\addplot[only marks, cB, mark=triangle*, mark size=2.2pt] coordinates {%s};
\addplot[only marks, cD, mark=*, mark size=2.4pt] coordinates {(%.4f,%.3f) (%.4f,%.3f)};
\legend{converse $1.52\cdot2^{-\mathrm{H}}$, Gaussian optimum (DP), uniform quantizer, exact threshold codes ($n=1536$), B4 measured (768 / 1024)}
\end{axis}
\end{tikzpicture}
""" % (c0, dp, uni, thr, v("k768.HJ"), v("k768.D"), v("k1024.HJ"), v("k1024.D")) + TAIL

# ---- Figure 7: sizes ----
sets = [("ML-KEM-768", "k768", "b4"), ("ML-KEM-1024", "k1024", "b4"), ("Frodo-640", "f640", "rpad"),
        ("Frodo-976", "f976", "rpad"), ("Frodo-1344", "f1344", "rpad")]
std = {"k768": 2400, "k1024": 3168}


def coords(fn):
    return " ".join(f"({name},{fn(p, c):.2f})" for name, p, c in sets)


xs = ",".join(n for n, _, _ in sets)
figs["Figure_7"] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=9cm, height=6cm, ybar, bar width=4pt, ymode=log, log origin=infty, ymin=200, ymax=80000, clip=false,
  symbolic x coords={%s}, xtick=data, x tick label style={font=\scriptsize, rotate=20, anchor=east},
  ylabel={bytes per key (log scale)}, ylabel style={font=\small}, tick label style={font=\scriptsize},
  legend style={font=\scriptsize, at={(0.5,1.03)}, anchor=south, legend columns=4}, enlarge x limits=0.12]
\addplot[fill=cB!70, draw=cB] coordinates {%s};
\addplot[fill=cD!60, draw=cD] coordinates {%s};
\addplot[fill=cA!80, draw=cA] coordinates {%s};
\addplot[fill=cC!60, draw=cC] coordinates {%s};
\legend{standard, best generic, ours, entropy bound}
\end{axis}
\end{tikzpicture}
""" % (xs, coords(lambda p, c: std.get(p) or v(f"{p}.std")), coords(lambda p, c: v(f"{p}.generic.mean")),
       coords(lambda p, c: v(f"{p}.{c}.mean")), coords(lambda p, c: v(f"{p}.entropy"))) + TAIL

# ---- Figure 8: dudect ----
cfgs = [(b, core, t) for b in ("O2", "O3", "Os") for core in ("P", "E") for t in ("768", "1024")]
labels = [f"{b}/{core}/{t}" for b, core, t in cfgs]


def dc(kind):
    pts = []
    for (b, core, t), lab in zip(cfgs, labels):
        k = f"e10.{b}{core}.{t}.{kind}"
        if k in NUM:
            pts.append(f"({lab},{NUM[k]['value']:.3f})")
    return " ".join(pts)


figs["Figure_8"] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=9cm, height=6cm, ymode=log, ymin=0.3, ymax=3000, symbolic x coords={%s}, xtick=data,
  x tick label style={font=\tiny, rotate=60, anchor=east}, ylabel={max $|t|$ (log scale)}, ylabel style={font=\small},
  tick label style={font=\scriptsize}, legend style={font=\scriptsize, at={(0.5,1.03)}, anchor=south, legend columns=2}, enlarge x limits=0.05]
\addplot[only marks, mark=*, cA] coordinates {%s};
\addplot[only marks, mark=square*, cB] coordinates {%s};
\addplot[only marks, mark=triangle*, cD] coordinates {%s};
\addplot[dashed, black] coordinates {(%s,4.5) (%s,4.5)};
\legend{CT decoder (b4ct), reference B4, R-PAD, threshold 4.5}
\end{axis}
\end{tikzpicture}
""" % (",".join(labels), dc("ct"), dc("ref"), dc("rpad"), labels[0], labels[-1]) + TAIL

# ---- Figure 9: CT decode time ----
bc = [(b, core) for b in ("O2", "O3", "Os") for core in ("P", "E")]
bl = [f"{b}/{core}" for b, core in bc]


def tc(t):
    return " ".join(f"({lab},{v(f'e10.{b}{core}.{t}.full'):.2f})" for (b, core), lab in zip(bc, bl))


figs["Figure_9"] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=9cm, height=5.5cm, ybar, bar width=7pt, ymin=0, symbolic x coords={%s}, xtick=data,
  x tick label style={font=\scriptsize}, ylabel={median decode time [ms]}, ylabel style={font=\small},
  tick label style={font=\scriptsize}, legend style={font=\scriptsize, at={(0.5,1.03)}, anchor=south, legend columns=2}, enlarge x limits=0.12,
  nodes near coords, nodes near coords style={font=\tiny, /pgf/number format/fixed, /pgf/number format/precision=2, /pgf/number format/fixed zerofill}]
\addplot[fill=cA!70, draw=cA] coordinates {%s};
\addplot[fill=cB!70, draw=cB] coordinates {%s};
\legend{ML-KEM-768, ML-KEM-1024}
\end{axis}
\end{tikzpicture}
""" % (",".join(bl), tc("768"), tc("1024")) + TAIL

for old in FIGS.glob("Figure_*"):
    old.unlink()
ok = True
for name, src in figs.items():
    tex = WORK / f"{name}.tex"
    tex.write_text(src, encoding="utf-8")
    r = subprocess.run([PDFLATEX, "--disable-installer", "-interaction=nonstopmode", "-halt-on-error", tex.name],
                       cwd=WORK, capture_output=True, text=True)
    pdf = WORK / f"{name}.pdf"
    if r.returncode != 0 or not pdf.exists():
        log = (WORK / f"{name}.log").read_text(errors="replace")
        print(name, "FAILED", [l for l in log.splitlines() if l.startswith("!")][:5])
        ok = False
        continue
    (FIGS / f"{name}.pdf").write_bytes(pdf.read_bytes())
    (FIGS / f"{name}.tex").write_text(src, encoding="utf-8")
    print(name, "ok")
sys.exit(0 if ok else 1)
