# T1 — Length-quantised one-to-one coding: exact optimum and second-order law (2026-12-05, approval A4)

Labels: **[P]** proved here, **[N]** verified numerically (exact integer type-class computation, `05_Mathematical_Adaptation/t1_length_quantised.py`
→ `.json/.log`), **[C]** conjecture / proof sketch only, **[L]** from the literature.

## 1. Setting

X^n i.i.d. with law P on a finite alphabet A; ι(x) = −log2 P(x) (information density), H = E ι(X₁), V = Var ι(X₁) > 0, D = log2|A| − H.
An **m-length one-to-one code** is an injective map f : A^n → ⋃_{j=1}^{m} {0,1}^{ℓ_j} with ℓ₁ < … < ℓ_{m−1} free and ℓ_m = ⌈n log2|A|⌉
(a fallback that can hold every sequence, e.g. the full mixed-radix code). The decoder learns the record length (as in a stored record or
a length-delimited container), so f need not be prefix-free. The record length L = |f(X^n)| is the only information about X^n that the
length reveals: **I(X^n; L) = H(L) ≤ log2 m** [P] (L is a function of X^n).

L*_m(n) := min over m-length one-to-one codes (and over ℓ₁,…,ℓ_{m−1}) of E|f(X^n)|.
L*_∞(n) := the unconstrained one-to-one optimum (all lengths 0, 1, 2, … allowed); L*_∞(n) = nH − ½ log2 n + O(1) [L: Szpankowski–Verdú 2011, Thm 4;
Kontoyiannis–Verdú 2014].

## 2. Results

**Proposition T1.1 (exact optimum for fixed lengths) [P].** For fixed ℓ₁ < … < ℓ_m with Σ 2^{ℓ_j} ≥ |A|^n, an optimal code assigns the 2^{ℓ₁}
most probable sequences to length ℓ₁, the next 2^{ℓ₂} to ℓ₂, etc. *Proof:* if x is more probable than y but |f(x)| > |f(y)|, swapping
their codewords keeps injectivity and does not increase E|f|; repeat (exchange argument, as in the audit, Sec. 6). Sequences of one type
are equiprobable, so the optimum is computable exactly from type-class counts; a type class may be split between two lengths. ∎
(B4 additionally restricts layers to whole type classes; for ML-KEM-768/1024 this costs ≤ 0.0003 / 0.0001 B, audit Sec. 6.)

**Theorem T1.2 (second-order law) [P since 2026-12-06: full proof with error O((log n)²) in `t1_2_proof.md`; the sketch below is
kept for orientation].** For fixed m ≥ 2, with K_n = D·√(n/V),

  L*_m(n) = L*_∞(n) + √(nV)·ψ_m(K_n) + o(√n · ψ_m(K_n)),

  ψ_m(K) = min_{z₁<…<z_{m−1}} [ Σ_{j=1}^{m−1} z_j (Φ(z_j) − Φ(z_{j−1})) + K·Q(z_{m−1}) ],  z₀ = −∞, Q = 1 − Φ.

*Proof sketch.* (i) By T1.1 and the rank–probability relation of optimal one-to-one codes, sequence x falls into block j iff its rank is
in the j-th capacity interval; log2 rank(x) = ι(x) − ½ log2 n + O(1) in the central and moderate-deviation range (this is the source of the
L*_∞ term). (ii) Writing ℓ_j = nH − ½ log2 n + √(nV) z_j, block j receives probability P(z_{j−1} < (ι − nH)/√(nV) ≤ z_j) + o(·).
(iii) The fallback receives Q(z_{m−1})(1 + o(1)) by Cramér's moderate-deviation theorem (z_{m−1} = Θ(√ln n) = o(n^{1/6})); its excess
length is ≈ nD, giving the term K·Q(z_{m−1}) after division by √(nV). (iv) Optimising over z gives ψ_m. A complete proof must control
the lattice/non-lattice local behaviour of ι and the uniformity of (i) in the moderate-deviation range. Done in `t1_2_proof.md`
(2026-12-06): a rank lemma replaces (i), and Berry–Esseen plus Cramér handle both cases. The proved statement is
L*_m(n) = nH + √(nV) ψ_m(K_n) + O((log n)²); the ½ log2 n of L*_∞ lies inside the error term.

**Corollary T1.3 (iterated-logarithm behaviour) [P for the optimisation problem; N].** Stationarity gives, for the last threshold,
Φ(z_{m−1}) − Φ(z_{m−2}) = (K − z_{m−1}) φ(z_{m−1}), hence z_{m−1} = √(2 ln K)(1 + o(1)), and for j < m−1,
Φ(z_j) − Φ(z_{j−1}) = (z_{j+1} − z_j) φ(z_j), hence z_j ≈ √(2 ln z_{j+1}). Consequently
ψ₂(K) = √(2 ln K)(1 + o(1)) ≈ √(ln n): two lengths cost Θ(√(n ln n)) bits (consistent with Figueroa–Houdré 2002, binary prefix case),
and each additional allowed length replaces the outermost logarithm by an iterated one: ψ₃ grows like √(2 ln √(2 ln K)), etc.
Numerically (K = 10 … 10¹²): ψ₂ = 2.06 … 7.44 (√(2 ln K) = 2.15 … 7.43); ψ₃ = 1.13 … 1.91; ψ₄ = 0.78 … 1.08; ψ₅ = 0.59 … 0.76; ψ₆ = 0.48 … 0.58.

**Interpretation (rate–leakage law).** Revealing at most log2 m bits through the length costs √(nV)·ψ_m(K_n) bits over the unconstrained
optimum. Going from m = 2 to m = 3 (+0.58 bit of leakage) removes more than half of the excess in the exact table (the Gaussian term
alone gives 45–47 % at K = 10–14.4); beyond m ≈ 5 the gains are small. (For the mutual-information view see T6: the actual leakage
H(L) of optimal m-length codes is far below log2 m.)

## 3. Numerical verification [N]

Exact optimum (lengths optimised exactly: full scans for m = 2, 3; coordinate descent for m = 4, 5) versus the Gaussian term. The
column "exact − Gaussian" should approach the unconstrained redundancy L*_∞ − nH (≈ −½ log2 n − const):

| source | n | m=2: exact red. / Gauss / exact−Gauss | m=3 | m=5 | L*_∞ − nH |
|---|---|---|---|---|---|
| Bernoulli(0.11) | 1 024 | 63.40 / 70.44 / −7.04 | 29.76 / 36.39 / −6.64 | 12.06 / 18.51 / −6.45 | −6.69 |
| Bernoulli(0.11) | 4 096 | 150.62 / 159.28 / −8.66 | 69.65 / 77.46 / −7.81 | 30.77 / 38.19 / −7.42 | −7.69 |
| Bernoulli(0.11) | 16 384 | 340.43 / 350.51 / −10.08 | 153.22 / 162.17 / −8.95 | 69.41 / 78.09 / −8.69 | −8.69 |
| CBD₂ | 256 | 17.30 / 22.04 / −4.74 | 7.87 / 12.89 / −5.02 | 1.97 / 7.07 / −5.10 | −5.69 |
| CBD₂ | 512 | 29.27 / 35.04 / −5.77 | 13.84 / 19.59 / −5.74 | 4.73 / 10.43 / −5.70 | −6.19 |

(all values in bits; full table incl. m = 4, optimal lengths and H(L) in the JSON). For m ≥ 3 the column approaches L*_∞ − nH. For m = 2
the difference still drifts at these n (0.35, 0.97, 1.39 bits further for Bernoulli at n = 1024, 4096, 16384), because the threshold sits
furthest in the tail. This is consistent with the proved error O((log n)²) of T1.2 (`t1_2_proof.md`), not with convergence. The measured H(L) is always below log2 m (e.g. 0.05–0.66 bit at m = 2).

**Application to ML-KEM-768** (s‖e, n = 1536 CBD₂ digits, V = 0.6271, √(nV) = 31.0 bits, K = 14.4, ψ₂ = 2.2): the law predicts a
body ≈ nH/8 + (√(nV)ψ₂ − ½ log2 n − c)/8 ≈ 397.5 B, i.e. ≈ 462.5 B per record; exact B4 (byte lengths, whole type classes): 462.72 B;
measured in E8: 462.70 B.

## 4. Position relative to the literature

* Figueroa–Houdré (2002): two lengths, binary sources, Kraft (prefix) constraint; rate slower than O(n^{−1/2}) per symbol, construction
  with O(n^{−1/2+ε}). T1 differs by: one-to-one setting with a fallback; any m and any finite alphabet; exact finite-n optimum;
  explicit second-order constant ψ_m; iterated-logarithm law in m; leakage interpretation. 
* Szpankowski–Verdú (2011), Kontoyiannis–Verdú (2014): unconstrained one-to-one codes (m = ∞) — T1 reduces to them as m grows.
* Baer (2007): optimal prefix codes with lengths from a reserved set (small alphabets, DP); no block asymptotics.
* Kelsey (2002), Padmé (2019): padding to few lengths without optimal coding.
Novelty status: not found in the Stage 0 search (`04_Gap_and_Prior_Art/stage0_prior_art_2026-12-05.md`); a deeper search of the
coding-theory literature on "codes with few distinct lengths" is still required before claiming it in a manuscript.
