# T5 — Computational optimality of key-record codes for seed-expanded keys (2026-12-06, approval A6)

Labels: **[P]** proved here; **[L]** literature; **[A]** assumption that is already part of the published security proof of the scheme;
**[N]** number from an exact deterministic computation.

## 1. Why this is needed

All bounds used so far (entropy record, L*_m of T1) are computed for the **ideal** model: the secret digits are i.i.d. with the
specified law (CBD_η for ML-KEM, χ for FrodoKEM). Real keys are not ideal: they are a deterministic function of a short seed
(ML-KEM: 32 + 32 bytes d ‖ z; FrodoKEM: s ‖ seedSE ‖ z). Their true Shannon entropy is therefore at most the seed length, far below
the ideal entropy (e.g. ML-KEM-768: s ‖ e is a function of d, ≤ 256 bits, vs 1536 · H(CBD₂) = 1536 · 2.0306 ≈ 3 119 bits in the
ideal model). Two questions follow:

1. Could a cleverer code compress real keys far below the ideal bound? (An inefficient one can: map the key to its seed.)
2. Is B4 / F_RPAD then really "optimal", or only optimal for a model that the real keys do not follow?

T5 answers both: **no efficient code can beat the ideal optimum by more than a negligible amount**, and our codes reach the ideal
optimum. The only way below it is to store the seed. That gives a precise dichotomy, and it is the formal answer to the reviewer
question "why not keep the seed?".

## 2. Setting

* Ideal source: public part P (ρ for ML-KEM, seedA for FrodoKEM), independent of secret digits X ∈ A^n with X ~ P_X (i.i.d. law).
* Real source: (P, X̃) with X̃ = Expand(seed) produced by the standard key generation from a uniformly random seed.
* A **record code** is an injective map f(P, ·) : A^n → {0,1}^* (one-to-one; the decoder learns the record length; the public part
  may be used by encoder and decoder). Its lengths are bounded: |f(p, x)| ≤ L_max. It is **T-efficient** if the length
  ℓ_f(p, x) := |f(p, x)| can be computed in time T. (Efficiency of the decoder is not needed for the lower bound.)
* An m-length code uses at most m distinct lengths. **L*_m(ideal)** here denotes the minimum of E_ideal ℓ over *all* m-length one-to-one
  codes (any ℓ₁ < … < ℓ_m with Σ 2^{ℓ_j} ≥ |A|^n; Prop. T1.1 computes it). T1 fixes the top length at ⌈n log2|A|⌉; the two optima
  differ by at most log2 m + 1 bits. (Revision 2026-12-06b, audit finding 7.)
* **Assumption [A] (PRF/XOF output pseudorandomness).** For every distinguisher D of time T,
  Adv(D) = |Pr[D(P, X̃) = 1] − Pr[D(P, X) = 1]| ≤ ε(T).
  For ML-KEM this is the replacement of PRF_η(σ, N) = SHAKE256(σ ‖ N) outputs (and σ = G(d ‖ k)) by true CBD samples. That step is
  part of the standard IND-CPA proof of Kyber/ML-KEM. For FrodoKEM it is the replacement of SHAKE(0x5F ‖ seedSE) by true χ samples,
  part of FrodoKEM's proof. So T5 uses **no assumption beyond the scheme's own security argument**.

## 3. Results

**Lemma T5.1 (length distinguisher) [P].** For every T-efficient record code f with lengths in [0, L_max]:

  | E_real ℓ_f − E_ideal ℓ_f | ≤ L' · ε(T + O(log L_max)),   L' := 2^{⌈log2(L_max + 1)⌉} ≤ 2(L_max + 1).

*Proof.* Let D(p, x) compute ℓ = ℓ_f(p, x), draw U uniformly from {0, …, L' − 1} (exactly log2 L' random bits, no rejection
sampling) and output 1 iff U < ℓ. Then Pr[D = 1] = E[ℓ_f]/L' under either distribution, so
Adv(D) = |E_real ℓ_f − E_ideal ℓ_f| / L'. The bound follows from [A]. (Non-uniform variant: E ℓ = Σ_u Pr[ℓ > u], so some fixed
threshold u has advantage ≥ |ΔE|/L_max.) ∎ In what follows, "L_max ε" stands for L' ε ≤ 2(L_max + 1) ε.

**Theorem T5.2 (computational lower bound) [P].** For every T-efficient m-length record code f:

  E_real ℓ_f ≥ L*_m(ideal) − L_max · ε(T'),   T' = T + O(log L_max),

where L*_m(ideal) is the exact optimum of T1 for the ideal law. The bound also holds with side information P, since L*_m is a minimum
over all codes and P is independent of X in the ideal source. With m = ∞ (any number of lengths) the bound is
E_real ℓ_f ≥ L*_∞(ideal) − L_max ε = nH − ½ log2 n − O(1) − L_max ε.
*Proof.* Apply T5.1 and E_ideal ℓ_f ≥ L*_m(ideal) (definition of L*_m). ∎

**Corollary T5.3 (our codes are computationally optimal) [P + N].** B4 with lengths (ℓ_1, ℓ_2) satisfies, on real keys,

  E_real ℓ_B4 ≤ L*_m(ideal) + δ_B4 + L_max ε(T'),

where δ_B4 ≥ 0 is the gap of B4 to the bit-granular optimum. It has two parts: putting whole type classes into one layer
(≤ 0.0003 B / 0.0001 B for ML-KEM-768/1024, audit Sec. 6), and restricting lengths to whole bytes. The byte-rounding part has
**not yet been computed** exactly; the independent audit estimates it at ≲ 0.1 B. B4 is efficient, so T5.1 applies to it as well.
Together with T5.2: **no efficient m-length code beats B4 on real ML-KEM keys by more than δ_B4 + 2 L_max ε.**
For ML-KEM-768 (m = 2) the B4 record is 462.72 B [N]; this is the B4 value, not the bit-granular L*_2. If ε(T') ≤ 2^{−128}, then
L_max ε ≤ 2 · 512 · 8 · 2^{−128} bits, which is negligible. The same argument applies to the FrodoKEM codecs. The exact entropy
record is **not** a lower bound for one-to-one codes: the variable-length optimum is L*_∞ = nH − ½ log2 n + O(1). So the most any
efficient code can gain over F_RPAD_m2 is its distance to the entropy record (0.85–1.01 % [E9]) plus ½ log2 n + O(1) bits
(≈ 7 bits for n = 2·640·8). This is an upper bound on the possible improvement, not a claim that the gap is achievable.

**Theorem T5.4 (dichotomy) [P].** Let λ be the seed length in bits.
(a) There is an *inefficient* record code with E_real ℓ ≤ λ + 1. Proof sketch: write the flag bit 0 followed by the lexicographically
first seed that expands to X̃ (injective on the image of Expand); for every other x write flag 1 followed by a fixed-length index.
The code is injective on all of A^n. Its length function needs a membership test for the image of Expand, which is brute force
over seeds, consistent with (b).
(b) Every T-efficient code has E_real ℓ ≥ L*_m(ideal) − L_max ε(T') (T5.2).
So the space between λ and L*_m(ideal) (e.g. 512 bits for d ‖ z vs ≈ 3 702 bits = 462.72 B for ML-KEM-768 records) is closed to efficient algorithms
under the scheme's own assumption. Storage formats either keep the seed (seed-only formats, ≈ λ bits) or pay at least the ideal
optimum. Our codes reach that optimum.

## 4. What T5 does **not** cover (stated explicitly)

* **Public key as side information.** If the decoder is given the full public key (ML-KEM t, FrodoKEM B), the secret is
  information-theoretically determined by it (B = AS + E has a unique short solution with overwhelming probability), so
  H(X | pk) ≈ 0. Then [A] cannot be applied: a distinguisher holding (pk, X) checks B − AS for shortness. With pk as side
  information the only generic lower bound is search-type. A decoder D(pk, c) with |c| ≤ L yields a key-recovery attack of success
  probability ≥ 2^{−L−1} by guessing c, so L ≳ log2(1/Adv_search). This is about the security level, i.e. about the seed length,
  and is consistent with (a). Our record codes do not use pk; they reconstruct pk from the secret digits.
* T5 compares with the ideal *model*. If the scheme's sampler deviated from the model (it does not for ML-KEM/FrodoKEM, whose KAT
  outputs we reproduced 300/300 for FrodoKEM), the bound would refer to the deviating distribution.

## 5. Relation to the literature

* Yao (incompressibility) entropy and HILL pseudoentropy: Yao 1982; Barak–Shaltiel–Wigderson 2003 (HILL ⇒ Yao); Wee 2004 (a source
  with pseudoentropy k cannot be efficiently compressed much below k); Hsiao–Lu–Reyzin 2007 (conditional versions, separations).
  [L, from the Stage-0/A6 searches.] T5.1 is an instance of "pseudoentropy ⇒ incompressibility". The proof technique is standard and
  **we do not claim it as new**.
* What is new in T5 (to our knowledge after the A6 search, which found no work on optimality of secret-key storage codes for
  pseudorandom keys): (i) the target is the exact finite-n m-length optimum L*_m of T1, not the entropy; this matters because the gap
  between L*_m and nH is Θ(√(n log n)) for m = 2 (T1.2), much larger than the log terms of the generic results; (ii) the bound is
  combined with an explicit efficient code that attains it (B4), giving computational optimality on real keys; (iii) the dichotomy
  seed-only vs ≥ L*_m and the explicit statement that pk side information breaks the argument.
