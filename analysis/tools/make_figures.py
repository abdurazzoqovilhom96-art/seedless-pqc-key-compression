"""Generate Figure_1..4 as standalone TikZ/pgfplots sources from build/numbers.json and compile them to src/figs/*.pdf.

No new measurements: every plotted value is read from numbers.json (itself extracted from the processed result files).
Usage: <venv python> -I make_figures.py <path to pdflatex.exe>
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
NUM = json.loads((HERE / "build" / "numbers.json").read_text(encoding="utf-8"))
FIGS = HERE / "src" / "figs"
FIGS.mkdir(parents=True, exist_ok=True)
WORK = HERE / "build" / "figwork"
WORK.mkdir(parents=True, exist_ok=True)
PDFLATEX = sys.argv[1]


def v(k):
    return NUM[k]["value"]


HEAD = r"""\documentclass[border=2pt]{standalone}
\usepackage{pgfplots}
\usepackage{tikz}
\usetikzlibrary{positioning,arrows.meta,shapes.misc}
\pgfplotsset{compat=1.18}
\definecolor{cA}{HTML}{0072B2}\definecolor{cB}{HTML}{E69F00}\definecolor{cC}{HTML}{009E73}\definecolor{cD}{HTML}{CC79A7}
\begin{document}
"""
TAIL = "\\end{document}\n"

figs = {}

# ---- Figure 1: pipeline (no data) ----
figs["Figure_1"] = HEAD + r"""\begin{tikzpicture}[font=\footnotesize, node distance=4mm and 6mm,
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

# ---- Figure 2: sizes ----
sets = [("ML-KEM-768", "k768", "b4"), ("ML-KEM-1024", "k1024", "b4"), ("Frodo-640", "f640", "rpad"),
        ("Frodo-976", "f976", "rpad"), ("Frodo-1344", "f1344", "rpad")]
std = {"k768": 2400, "k1024": 3168}


def coords(fn):
    return " ".join(f"({name},{fn(p, c):.2f})" for name, p, c in sets)


xs = ",".join(n for n, _, _ in sets)
figs["Figure_2"] = HEAD + r"""\begin{tikzpicture}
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
""" % (xs,
       coords(lambda p, c: std.get(p) or v(f"{p}.std")),
       coords(lambda p, c: v(f"{p}.generic.mean")),
       coords(lambda p, c: v(f"{p}.{c}.mean")),
       coords(lambda p, c: v(f"{p}.entropy"))) + TAIL

# ---- Figure 3: dudect ----
cfgs = [(b, core, t) for b in ("O2", "O3", "Os") for core in ("P", "E") for t in ("768", "1024")]
labels = [f"{b}/{core}/{t}" for b, core, t in cfgs]


def dc(kind):
    pts = []
    for (b, core, t), lab in zip(cfgs, labels):
        k = f"e10.{b}{core}.{t}.{kind}"
        if k in NUM:
            pts.append(f"({lab},{NUM[k]['value']:.3f})")
    return " ".join(pts)


figs["Figure_3"] = HEAD + r"""\begin{tikzpicture}
\begin{axis}[width=9cm, height=6cm, ymode=log, ymin=0.3, ymax=3000, symbolic x coords={%s}, xtick=data,
  x tick label style={font=\tiny, rotate=60, anchor=east}, ylabel={max $|t|$ (log scale)}, ylabel style={font=\small},
  tick label style={font=\scriptsize}, legend style={font=\scriptsize, at={(0.5,1.03)}, anchor=south, legend columns=2}, enlarge x limits=0.05]
\addplot[only marks, mark=*, cA] coordinates {%s};
\addplot[only marks, mark=square*, cB] coordinates {%s};
\addplot[only marks, mark=triangle*, cD] coordinates {%s};
\addplot[dashed, black, domain=0:1, samples=2] coordinates {(%s,4.5) (%s,4.5)};
\legend{CT decoder (b4ct), reference B4, R-PAD, threshold 4.5}
\end{axis}
\end{tikzpicture}
""" % (",".join(labels), dc("ct"), dc("ref"), dc("rpad"), labels[0], labels[-1]) + TAIL

# ---- Figure 4: CT decode time ----
bc = [(b, core) for b in ("O2", "O3", "Os") for core in ("P", "E")]
bl = [f"{b}/{core}" for b, core in bc]


def tc(t):
    return " ".join(f"({lab},{v(f'e10.{b}{core}.{t}.full'):.2f})" for (b, core), lab in zip(bc, bl))


figs["Figure_4"] = HEAD + r"""\begin{tikzpicture}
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

for name, src in figs.items():
    tex = WORK / f"{name}.tex"
    tex.write_text(src, encoding="utf-8")
    r = subprocess.run([PDFLATEX, "--disable-installer", "-interaction=nonstopmode", "-halt-on-error", tex.name],
                       cwd=WORK, capture_output=True, text=True)
    pdf = WORK / f"{name}.pdf"
    if r.returncode != 0 or not pdf.exists():
        log = (WORK / f"{name}.log").read_text(errors="replace")
        err = [l for l in log.splitlines() if l.startswith("!")][:5]
        print(name, "FAILED", err)
        continue
    (FIGS / f"{name}.pdf").write_bytes(pdf.read_bytes())
    (FIGS / f"{name}.tex").write_text(src, encoding="utf-8")
    print(name, "ok")
