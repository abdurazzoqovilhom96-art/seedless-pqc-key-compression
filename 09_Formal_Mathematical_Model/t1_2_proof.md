# Proof of Theorem T1.2 (second-order law for m-length one-to-one codes) — 2026-12-06, approval A6

Status: **[P]**, with the explicit error term O((log n)²). This is stronger than the sketched statement in `t1_theory.md`
(error o(√n ψ_m)). The only external ingredients are the classical Berry–Esseen theorem, Hoeffding's inequality and Cramér's
moderate-deviation theorem, all valid for lattice and non-lattice summands [L].
Revision 2026-12-06b: an independent audit found a gap in the converse (Step 3(b)) and several inaccurate remarks; all were repaired here.
See `09_Formal_Mathematical_Model/audit_A6_2026-12-06.md`.

## Setting and statement

X^n i.i.d. ~ P on a finite alphabet A with P(a) > 0 for every a (zero-probability letters can be removed). ι(x) = −log2 P^n(x) = Σ ι₁(x_i),
ι₁ ∈ [ι_min, ι_max] bounded, R := ι_max − ι_min, H = E ι₁, V = Var ι₁ > 0, D = log2|A| − H > 0 (V > 0 implies P is not uniform).
Codes as in T1: injective f into lengths ℓ₁ < … < ℓ_{m−1} < ℓ_m := ⌈n log2|A|⌉ (bits; integer). K_n := D √(n/V), so
ℓ_m − nH = √(nV) K_n + O(1).

G(z; K) := Σ_{j=1}^{m−1} z_j (Φ(z_j) − Φ(z_{j−1})) + K Q(z_{m−1}), z₀ = −∞;  ψ_m(K) := inf_{z₁<…<z_{m−1}} G(z; K).

**Theorem T1.2.** For fixed m ≥ 2 and P as above, L*_m(n) = nH + √(nV) ψ_m(K_n) + O((log n)²).
ψ_m(K) is non-decreasing in K, satisfies ψ_m(K) ≤ K, and tends to ∞ as K → ∞ (ψ₂(K) = √(2 ln K)(1 + o(1)); each extra length
adds one more iterated logarithm, Cor. T1.3). Note that ψ_m(0⁺) < 0 (e.g. ψ₂(0⁺) = min_z zΦ(z) ≈ −0.170), so positivity holds
only for large K. Since K_n → ∞, the error O((log n)²) is o(√n ψ_m(K_n)). The ½ log2 n term of L*_∞ lies inside the error
term. Numerically, exact − Gaussian ≈ −½ log2 n − c for m ≥ 3; for m = 2 the difference still drifts at the sizes computed
(Bernoulli: 0.35, 0.97, 1.39 bits further from L*_∞ − nH at n = 1024, 4096, 16384). This is consistent with the O((log n)²)
bound, not with convergence to the ½ log2 n term.

## Tools

* **(BE)** sup_t |Pr[ι(X^n) ≤ nH + t√(nV)] − Φ(t)| ≤ C_BE/√n, C_BE = 0.56 ρ/V^{3/2}, ρ = E|ι₁ − H|³ (Berry–Esseen; no lattice assumption).
* **(HO)** Pr[|ι(X^n) − nH| ≥ s] ≤ 2 exp(−2s²/(n R²)) (Hoeffding).
* **(MD)** Cramér: for 0 ≤ t = o(n^{1/6}), Pr[ι(X^n) > nH + t√(nV)] = Q(t)(1 + O((1 + t³)/√n)), uniformly
  (Petrov 1975, Ch. VIII, Thm 1; requires only Cramér's condition, true for bounded ι₁; lattice summands included).
* **(CNT)** #{x : ι(x) ≤ τ} ≤ 2^τ (each such x has P^n(x) ≥ 2^{−τ}).
* **(RK)** For any set S with |S| ≤ C and any γ > 0: Pr[X^n ∈ S] ≤ Pr[ι(X^n) ≤ log2 C + γ] + 2^{−γ}.
  *Proof:* elements of S with ι > log2 C + γ have probability < 2^{−γ}/C each, and there are at most C of them. ∎
* **(TEL)** For any code with lengths ℓ₁ < … < ℓ_m and L = |f(X^n)|: E L = ℓ₁ + Σ_{j=2}^{m} (ℓ_j − ℓ_{j−1}) Pr[L > ℓ_{j−1}].
  Gaussian analogue: G(z; K) = z₁ + Σ_{j=2}^{m−1}(z_j − z_{j−1}) Q(z_{j−1}) + (K − z_{m−1}) Q(z_{m−1})
  (both sides equal Σ_{j<m} z_j Q(z_{j−1}) − Σ_{j<m} z_j Q(z_j) + K Q(z_{m−1}), Q(z₀) = 1).
* **(MR)** Mills ratio: for z < 0, |z| Φ(z) ≤ φ(z); Q(t) ≤ e^{−t²/2} for t ≥ 0.

**Window.** w := c₀ √(ln n), c₀ := 2R/√V. By Popoviciu's inequality V ≤ R²/4, so c₀ ≥ 4 and w²/2 ≥ 8 ln n. Hence
(HO) gives Pr[|ι − nH| ≥ w√(nV)] ≤ 2 exp(−2c₀²V ln n / R²) = 2n^{−8}, and (MR) gives Q(w) ≤ n^{−8} and φ(w) ≤ n^{−8}.

## Achievability: L*_m(n) ≤ nH + √(nV) ψ_m(K_n) + O((log n)²)

Choose z with G(z; K_n) ≤ ψ_m(K_n) + 1/n and clip it into [−w, w]:
* upper clipping (z_j ↦ min(z_j, w), with ties broken by w, w + η, …, η → 0⁺). In the telescoped form (TEL), increments can only
  shrink, and the last term becomes at most K_n Q(w). So G changes by at most K_n Q(w) = O(n^{−7.5}).
* lower clipping (z_j ↦ max(z_j, −w)). Only blocks of Gaussian mass ≤ Φ(−w) are affected. By (MR) the change is at most
  O((w + |z_{j+1}|) φ(w)) = O(n^{−7.5}).
So there is z* ∈ [−w, w]^{m−1} with G(z*; K_n) ≤ ψ_m(K_n) + 2/n. No stationarity argument is needed.
Put ℓ_j := ⌈nH + √(nV) z*_j⌉ (j < m; make them strictly increasing by adding at most m bits). Define block j = {x : ℓ_{j−1} < ι(x) ≤ ℓ_j}
(ℓ₀ = −∞); the remaining sequences go to the fallback. By (CNT) block j has at most 2^{ℓ_j} elements, so an injective assignment
exists (the fallback, 2^{ℓ_m} ≥ |A|^n, can hold anything). By (TEL),

  E L = ℓ₁ + Σ_{j=2}^{m−1} (ℓ_j − ℓ_{j−1}) Pr[ι > ℓ_{j−1}] + (ℓ_m − ℓ_{m−1}) Pr[ι > ℓ_{m−1}].

Middle terms: ℓ_j − ℓ_{j−1} ≤ √(nV)(z*_j − z*_{j−1}) + m + 1 and, by (BE), Pr[ι > ℓ_{j−1}] ≤ Q(z*_{j−1}) + C_BE/√n. The error is
≤ m(m+1) + 2w√V C_BE = O(√(log n)).
Last term: ℓ_m − ℓ_{m−1} ≤ √(nV)(K_n − z*_{m−1}) + O(1) and, by (MD) (or (BE) when z*_{m−1} < 0, where Q ≥ ½), Pr[ι > ℓ_{m−1}] ≤
Q(z*_{m−1})(1 + O(w³/√n)). The sum part of G is ≥ z*₁ ≥ −w, so K_n Q(z*_{m−1}) ≤ ψ_m(K_n) + w + 1 = O(√(log n)), and the error is
√(nV) K_n Q(z*_{m−1}) · O(w³/√n) = O((log n)²).
Collecting terms: E L ≤ nH + √(nV) ψ_m(K_n) + O((log n)²). ∎

## Converse: L*_m(n) ≥ nH + √(nV) ψ_m(K_n) − O((log n)²)

Let f be any m-length one-to-one code, L = |f(X^n)|, lengths ℓ₁ < … < ℓ_m. Unused lengths can be removed. A code with m' < m
lengths is compared with ψ_{m'} ≥ ψ_m, since ψ is non-increasing in the number of lengths.

*Step 1 (rank bound).* The sequences with L ≤ ℓ_j number at most C_j = Σ_{i≤j} 2^{ℓ_i} ≤ m 2^{ℓ_j}. By (RK) with γ := 2 log2 n,
Pr[L ≤ ℓ_j] ≤ Pr[ι ≤ ℓ_j + δ] + n^{−2},  δ := log2 m + 2 log2 n. Hence Pr[L > ℓ_j] ≥ Pr[ι > ℓ_j + δ] − n^{−2}.

*Step 2 (telescoping).* All increments ℓ_j − ℓ_{j−1} are ≥ 0 and ≤ ℓ_m ≤ n log2|A| + 1. By (TEL) and Step 1, with ℓ̃_j := ℓ_j + δ (j < m),

  E L ≥ ℓ₁ + Σ_{j=2}^{m} (ℓ_j − ℓ_{j−1}) Pr[ι > ℓ̃_{j−1}] − m (n log2|A| + 1) n^{−2}.

Since ℓ₁ = ℓ̃₁ − δ, ℓ_j − ℓ_{j−1} = ℓ̃_j − ℓ̃_{j−1} (1 < j < m) and ℓ_m − ℓ_{m−1} = (ℓ_m − ℓ̃_{m−1}) + δ, this is

  E L ≥ B − δ − O(1/n),  B := ℓ̃₁ + Σ_{j=2}^{m−1}(ℓ̃_j − ℓ̃_{j−1}) Pr[ι > ℓ̃_{j−1}] + (ℓ_m − ℓ̃_{m−1}) Pr[ι > ℓ̃_{m−1}].   (★)

The last increment ℓ_m − ℓ̃_{m−1} may be negative, but it is ≥ −δ.

*Step 3 (window reduction).* Let z̃_j := (ℓ̃_j − nH)/√(nV), j < m.
(a) *Thresholds below the window.* If z̃_j ≤ −w for j ≤ k, then Pr[ι > ℓ̃_j] ≥ 1 − 2n^{−8} for j ≤ k, and the first k + 1 summands of B
are at least ℓ̃_{k+1} − 2n^{−8}(ℓ̃_{k+1} − ℓ̃₁) ≥ ℓ̃_{k+1} − O(n^{−7}). So B is, up to O(n^{−7}), the B of a code with the m − k thresholds
ℓ̃_{k+1} < …, and ψ_{m−k} ≥ ψ_m. If k = m − 1, then B ≥ ℓ_m − δ − O(n^{−7}) ≥ nH + √(nV) K_n − O(log n) ≥ nH + √(nV) ψ_m(K_n) − O(log n),
because ψ_m ≤ K. So we may assume z̃_j > −w for all j < m.
(b) *Thresholds above the window.* Let k be the smallest j < m with z̃_j ≥ w (if any). Replace ℓ̃_k by ℓ̂_k := nH + w√(nV) ≤ ℓ̃_k in the k-th
summand. That summand only decreases, since Pr ≥ 0. Drop the summands with index k < j < m (they are ≥ 0). Bound the last summand
from below by −δ (if k ≤ m − 1 it involves Pr[ι > ℓ̃_{m−1}] ≤ 2n^{−8} and the increment ≥ −δ). Then

  B ≥ ℓ̃₁ + Σ_{j=2}^{k−1}(ℓ̃_j − ℓ̃_{j−1}) Pr[ι > ℓ̃_{j−1}] + (ℓ̂_k − ℓ̃_{k−1}) Pr[ι > ℓ̃_{k−1}] − δ.

All thresholds that remain lie in [−w, w]. On the Gaussian side take z = (z̃₁, …, z̃_{k−1}, w, w + η, …, w + (m−1−k)η), η → 0⁺. By (TEL),
G(z; K_n) equals the Gaussian version of the displayed sum plus terms tending to 0 plus (K_n − z_{m−1}) Q(z_{m−1}) ≤ K_n Q(w) = O(n^{−7.5}).
So in case (b) it suffices to bound the displayed sum. In that sum no fallback term appears and every threshold is in the window.

*Step 4 (Gaussian approximation inside the window).* Every threshold used is now in [−w, w].
Middle summands: by (BE), Pr[ι > ℓ̃_{j−1}] ≥ Q(z̃_{j−1}) − C_BE/√n, and the sum of the increments is ≤ 2w√(nV) + O(1), so the total
error is ≤ 2w√V C_BE + O(1) = O(√(log n)).
Last summand (case: no threshold above the window): by (MD), Pr[ι > ℓ̃_{m−1}] ≥ Q(z̃_{m−1})(1 − O(w³/√n)) for z̃_{m−1} ∈ [0, w];
for z̃_{m−1} < 0 use (BE) with Q ≥ ½. The absolute error is √(nV)(K_n − z̃_{m−1}) Q(z̃_{m−1}) · O(w³/√n). For an optimal f this product is
O(√(n log n)). Otherwise, using Pr ≥ Q/2 (large n), K_n − z̃_{m−1} ≥ K_n/2 and the rest of B ≥ ℓ̃₁ ≥ nH − w√(nV), E L would exceed
the achievable value. Hence the error is O((log n)²).
Therefore, for an optimal code, E L ≥ nH + √(nV) G(z̃'; K_n) − O((log n)²) ≥ nH + √(nV) ψ_m(K_n) − O((log n)²), where z̃' is the
(possibly modified) threshold vector of Step 3. ∎

## Remarks

1. The constants depend on m and P (through C_BE, R, V) but not on n.
2. Structure of near-optimal codes. The converse gives G(z̃) − ψ_m = O((log n)²/√n). If G has positive curvature at its minimiser z*,
   this implies |z̃ − z*| = O(n^{−1/4} log n), i.e. the thresholds are at nH + √(nV) z*_j + O(n^{1/4} log n) bits. A sharper O(log n)
   localisation is **not** proved. Numerically, the B4 design rule follows the Gaussian thresholds closely.
3. The same telescoping/rank argument is reused in T6 (mutual-information constraint).
