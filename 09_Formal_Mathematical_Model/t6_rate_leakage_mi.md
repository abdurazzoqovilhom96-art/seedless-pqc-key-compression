# T6 — Rate–leakage theory with a mutual-information constraint ("length-hiding uncertainty principle") — 2026-12-06, approval A6

Labels as in T1/T5. Numerical checks: `05_Mathematical_Adaptation/t6_rate_leakage.py` → `.json/.log` [N].

## 1. Problem

T1 bounds the leakage of a record length L by the number of lengths: I(X^n; L) = H(L) ≤ log2 m. That bound is loose: the B4 codes
used in E8 leak H(L) = 0.216 bit (ML-KEM-768) and 0.219 bit (1024), far below log2 2 = 1 bit. (Erratum 2026-12-06: the value 0.143 bit given here earlier for ML-KEM-1024 belonged to the model-optimal length, not to the tuned length evaluated in E8; see t7 Sec. 2.) The natural question is therefore:

> What is the smallest expected record length E L of a one-to-one code (decoder knows the length) whose length leaks at most ℓ bits,
> I(X^n; L) = H(L) ≤ ℓ?

Setting as in `t1_2_proof.md`: X^n i.i.d. on a finite alphabet with full support, ι = −log2 P^n(X^n), H, V > 0, any number of
lengths allowed.

## 2. Results

**Theorem T6.1 (asymptotic converse; uncertainty principle) [P].** For every one-to-one code f,

  E L ≥ nH + (√(2π/e) − o(1)) · √(nV) · 2^{−H(L)} − 3 n^{1/4} − O(log n),   √(2π/e) = 1.5203,

where the o(1) is uniform over codes and of order (ln n)^{−1/2} (slowly vanishing; ≈ 0.37 relative at n = 1536). The bound is
non-trivial only when √(nV) 2^{−H(L)} dominates 3 n^{1/4}, i.e. for H(L) < ¼ log2 n + ½ log2 V − O(1). It is an asymptotic statement,
not an explicit finite-n inequality. (Revision 2026-12-06b, audit findings 11–12; the constant 3n^{1/4} matches step (iv). It can be
tightened to 2n^{1/4} via ⌊a⌋ − ⌊b⌋ ≤ a − b + 1, or to O((log n)²) with δ = (log n)², M_n = √(ln ln n).)

Equivalently, up to lower-order terms, **(E L − nH) · 2^{I(X^n;L)} ≥ 1.52 √(nV)**: each bit of length leakage that is given up can
at most halve the excess over the entropy, and no code can push both to zero.

*Proof.*
(i) *Lengths almost dominate ι.* Put s_l := γ + 2 log2(l + 1), γ := 3 log2 n and E := {ι(X^n) ≥ L + s_L}. Then
Pr[E] = Σ_x P(x) 1{P(x) ≤ 2^{−l(x)−s_{l(x)}}} ≤ Σ_{l≥0} 2^l · 2^{−l−s_l} = 2^{−γ} Σ_l (l+1)^{−2} ≤ 2n^{−3}.
(ii) *Quantised information density.* Let δ := n^{1/4} and Ĩ := ⌊ι(X^n)/δ⌋. By Berry–Esseen, each cell has probability
Φ(b_k) − Φ(a_k) ± 2C_BE/√n with Gaussian width Δ_n = δ/√(nV) → 0, and Δ_n √n → ∞. On |z| ≤ M_n := √(3 ln ln n) the relative error
is O(n^{−1/4} e^{M_n²/2}) = O(n^{−1/4}(ln n)^{3/2}) → 0, and the mass outside is 2Q(M_n) = o(1/log n). A Riemann-sum estimate
(dropping the non-negative terms outside the window) gives H(Ĩ) ≥ log2(√(2πe nV)/δ) − o(1).
(iii) *Chain rule.* H(Ĩ) ≤ H(Ĩ, L) = H(L) + H(Ĩ | L). Split on E: H(Ĩ | L) ≤ h(Pr E) + Pr[E] log2(#values of Ĩ) + H(Ĩ | L, E^c).
Ĩ takes O(n^{3/4}) values, so the first two terms are o(1). On E^c and given L = l, Ũ := ⌊(l + s_l)/δ⌋ − Ĩ is a non-negative integer and
determines Ĩ. The largest entropy of a non-negative integer variable with mean μ is that of the geometric law,
g(μ) = (μ+1) log2(μ+1) − μ log2 μ ≤ log2(e(μ + 1)). g is concave, so by Jensen H(Ĩ | L, E^c) ≤ log2(e(μ̄ + 1)) with
μ̄ := E[Ũ | E^c] ≤ (E L + E s_L − nH)/δ + 2 + o(1). (We used E[ι | E^c] ≥ nH − O(n · n^{−3}) and, w.l.o.g., E L ≤ n log2|A| + 1; codes
with larger E L satisfy the theorem trivially because nD grows linearly. E s_L ≤ γ + 2 log2(E L + 1) = O(log n) by Jensen.)
(iv) Combining (ii) and (iii): log2(√(2πe nV)/δ) − o(1) ≤ H(L) + log2(e(μ̄ + 1)), i.e.
μ̄ + 1 ≥ (√(2πe nV)/(e δ)) 2^{−H(L)} (1 − o(1)). Substituting the bound on μ̄ and multiplying by δ:
E L − nH + O(log n) + 3δ ≥ √(2π/e) √(nV) 2^{−H(L)} (1 − o(1)). ∎

**Theorem T6.2 (normalised Gaussian problem) [P].** Let W ~ N(0,1) and q be any "ceiling" quantiser (q(w) ≥ w, countably many levels;
in T1 the level of W is the record length in units of √(nV) above nH). Then for every q

  E[q(W) − W] ≥ √(2π/e) · 2^{−H(q(W))}.

*Proof.* J = q(W) is a function of W, so h(W) = H(J) + Σ_j p_j h(W | J = j). Given J = j, U = q_j − W ≥ 0 has mean d_j, so
h(W | J = j) = h(U | J = j) ≤ log2(e d_j) (the exponential law maximises differential entropy on [0, ∞) for a given mean). Jensen:
Σ p_j log2(e d_j) ≤ log2(e D), D = E[q(W) − W]. Hence ½ log2(2πe) ≤ H(J) + log2(e D). ∎

The uniform ceiling quantiser of step Δ achieves D = Δ/2 + o(Δ) and H = ½ log2(2πe) − log2 Δ + o(1) as Δ → 0, i.e.
D ≈ (√(2πe)/2) 2^{−H} = 2.0664 · 2^{−H}. The ratio of the two constants is e/2 = 1.359 (0.44 bit in the exponent), the same kind of
gap as the classical 1.53 dB gap between the Shannon lower bound and the uniform scalar quantiser.

**Lemma T6.3 (optimal cells are intervals) [P].** Assume sup_j z_j = ∞ (so that every w has a feasible level) and break ties by the
smallest index. For fixed levels z_j and probabilities p_j, a Lagrangian-optimal encoder for
D + β H assigns w to argmin_{j : z_j ≥ w} (z_j − β log2 p_j). The feasible set {j : z_j ≥ w} only shrinks as w grows, so the chosen
index is non-decreasing in w. Hence optimal cells are intervals (rank-monotone codes) and the thresholds can be optimised by dynamic
programming. Precisely: re-encoding any quantiser with this rule does not increase D + βH, so for every β an interval-cell
Lagrangian optimum exists. (Non-Lagrangian points of the constrained problem lie above the lower convex envelope, as usual for ECSQ.)

**Proposition T6.4 (achievability at finite n) [P, proof outline].** For each fixed Δ, the threshold code with lengths
ℓ_j = ⌈nH + √(nV)(a + jΔ)⌉ on a growing window plus the fallback (blocks by ι-thresholds, capacity by the counting bound
#{ι ≤ τ} ≤ 2^τ as in T1.2) satisfies (E L − nH)/√(nV) → D(Δ, a) and H(L) → H(Δ, a), the values of the Gaussian uniform quantiser.
The errors are controlled by Berry–Esseen on the cells and Cramér on the fallback, as in T1.2. Consequently
inf_codes (E L − nH)/√(nV) ≤ 2.0664 · 2^{−ℓ}(1 + o(1)) as ℓ → ∞, with H(L) ≤ ℓ. Order of limits: for fixed ℓ choose Δ, a with
H(Δ, a) < ℓ; then H(L) ≤ ℓ for all large n, and limsup_n inf_{H(L) ≤ ℓ} (E L − nH)/√(nV) ≤ D(Δ, a). Let Δ → 0 along H(Δ, a) ↑ ℓ.
The window must satisfy K_n Q(z_max) → 0, and (number of cells) · C_BE/√n → 0.

**Conjecture T6.5 (tight constant) [C].** As ℓ → ∞, the optimal normalised excess is (√(2πe)/2) 2^{−ℓ}(1 + o(1)), i.e. the uniform
quantiser is asymptotically optimal (Gish–Pierce analogue for the one-sided linear cost). Numerical support: Sec. 3.

**Corollary T6.6 (batching k keys) [P, from T1.2].** Encoding k independent keys as one record of kn digits, with m lengths for the
whole batch, gives per-key excess √(nV/k) · ψ_m(K_n √k) + O((log kn)²/k). For m = 2 this decreases like √(ln k / k). The batch leaks
≤ log2 m bits in total, not per key. This applies to HSM backups or key-vault exports where many keys are stored together.

## 3. Numerical verification [N]

See `t6_rate_leakage.json/.log`. It contains:
(a) the exact Gaussian Lagrangian-optimal ceiling quantiser (DP on a fine grid) compared with the lower bound 1.5203 · 2^{−H} and the
uniform quantiser 2.0664 · 2^{−H};
(b) the uncertainty product (E L − nH) 2^{H(L)} / √(nV) for the exact optimal m-length codes of T1 and for B4 (ML-KEM-768/1024);
(c) exact finite-n threshold codes (type-class computation) for CBD₂ n = 1536 and Bernoulli(0.11);
(e) the batching corollary for ML-KEM-768 records ((d) in the JSON is the class leakage, used in T7).

Results (2026-12-06):
* (a) Uniform ceiling quantiser: D·2^H = 2.311, 2.361, 2.151, 2.088, 2.072, 2.068, 2.067 for Δ = 4 … 1/16, converging to 2.0664.
  DP-optimal quantiser (grid 0.02 on [−6, 6]): D·2^H = 2.067 (H = 4.84), 2.064 (3.84), 2.056 (2.82), 2.034 (2.18), 1.973 (1.37),
  1.952 (0.87), 1.974 (0.61), 2.048 (0.38), 2.125 (0.27), 2.259 (0.17). It is always ≥ 1.5203 (ratio to the bound 1.28–1.49), and for
  large H it tends to the uniform constant (support for C T6.5). At small H the optimum lies below the uniform constant (minimum ≈ 1.95
  at H ≈ 0.9 bit). So the true constant depends on H. The gap to the bound T6.2 is 0.36–0.57 bit in the exponent over the computed
  range (0.57 bit at H = 0.17), and tends to the high-resolution value 0.44 bit for large H.
* (b) B4 (E8 codes): product (E L − nH)·2^{H(J)}/√(nV) = 2.347 (ML-KEM-768: excess 62.72 bits, H(J) = 0.216) and 2.344 (1024: 76.11 bits,
  H(J) = 0.143). The T6.1 leading term is 40.6 / 49.4 bits, so B4 is within a factor 1.54 of the *leading term* of the converse at its
  own leakage. At n = 1536 the slack 3n^{1/4} + O(log n) of T6.1 is not negligible, so this is a comparison with the asymptotic
  constant, not a finite-n optimality statement.
  Exact optimal m-length codes of T1 at m = 2: products 2.10–2.91 for Bernoulli(0.11), but 1.24 / 1.62 / 1.87 / 2.06 for CBD₂ at
  n = 64 / 128 / 256 / 512. For small n, and especially for larger m (H(L) ≈ 2 bit, excess of a few bits), the raw product falls below
  1.52, down to negative values (CBD₂ n = 64, m = 5). Adding back ½ log2 n (the one-to-one saving L*_∞ − nH = −½ log2 n + O(1)) does
  not remove all cases (CBD₂ n = 64, m = 5 still gives 1.43). These cases lie inside the 3n^{1/4} + O(log n) slack of T6.1 and do not
  contradict it. **The asymptotic constant 1.52 must not be applied to small blocks.**
* (c) Exact finite-n threshold codes: CBD₂ n = 1536: products 2.40, 2.18, 2.15, 2.19, 2.28 (H(L) = 1.25 … 5.04);
  Bernoulli(0.11) n = 16384: 2.43, 2.16, 2.10, 2.02, 1.97. All are above the converse 1.52, and they approach the Gaussian values of (a)
  as n grows.
* (e) Batching (Gaussian term, m = 2 per batch): per-key excess 69.9, 53.1, 27.0, 9.8, 3.5 bits for k = 1, 2, 10, 100, 1000 ML-KEM-768
  keys, with the whole batch leaking ≤ 1 bit. (The exact single-key value is 62.7 bits; the Gaussian term omits −½ log2 n.)

## 4. Literature and novelty position

* Entropy-constrained scalar quantisation (Gish–Pierce 1968) and the Shannon lower bound [L]: the techniques in T6.2/T6.3 are classical
  quantisation theory. The new part is the identification of length-hiding lossless coding with ceiling-cost ECSQ of the normalised
  information density, and the finite-n converse T6.1 for one-to-one codes.
* Length hiding by padding. Read in full text on 2026-12-06 (details in `04_Gap_and_Prior_Art/a6_literature_check_2026-12-06.md`):
  - Nikitin et al., PURBs/Padmé (PETS 2019): leakage is defined as ⌈log2 |R|⌉, the number of bits needed to name one of the |R|
    possible padded sizes. That is the count measure (our log2 m bound), not Shannon information. Deterministic padding, no source
    distribution, no compression. Padmé: O(log log M) bits of leakage, overhead < 12 %.
  - Tezcan–Vaudenay (ACNS 2011): randomised pre-encryption padding; security as the distinguishing advantage between two chosen
    plaintext lengths (one encryption); uniform padding nearly optimal, with lower-bound theorems on the best advantage.
    Adversarially chosen messages, no source distribution, no compression.
  - Degabriele (CCS 2021): length-hiding security reduced to statistical distance between shifted padding distributions over many
    samples; Gaussian padding outperforms uniform padding for multi-sample adversaries; CRIME/BREACH as motivation.
  - Simon–Petrui–Pinzón–Palamidessi (arXiv 2209.04379): known size distribution, per-file padding factor ≤ c, minimises Rényi-min
    leakage (Shannon as a secondary objective) by dynamic programming. Padding of **given** sizes, no compression, no asymptotic law
    (an optimal leakage/overhead trade-off is listed as future work). Reed–Reiter (Shannon variant) is known only through this
    paper's description; the original was not reachable.
  Difference from T6: all these works pad sizes that are given (or messages that are chosen adversarially). T6 designs the code
  itself for a known memoryless source, so compression and length hiding are optimised jointly. T6 measures leakage by mutual
  information and gives a converse of the form excess × 2^{leakage} ≥ 1.52 √(nV) at second order. None of the papers read contains
  such a statement. This remains a literature-search result, not a proof of novelty. A deeper search of the information-theory
  literature (codes with few lengths, "length-limited"/"length-quantised" one-to-one codes) is still advisable.
