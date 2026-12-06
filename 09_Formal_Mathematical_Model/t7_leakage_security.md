# T7 — Security of compressed key storage when the record length is observable (2026-12-06, approval A6)

Labels as in T1/T5. Numbers: `05_Mathematical_Adaptation/t6_rate_leakage.json` (section "class_leakage") [N] and E8/E9 [E].

## 1. Threat model

The adversary sees the public key and, in addition, the **length class** J ∈ {1, …, m} of the stored record (file size, slot size,
storage side channel). J = c(sk) is a deterministic function of the secret digits; for B4 and F_RPAD it depends only on the type
class / coded length of (s, e). Nothing else about the record is revealed. A fixed-length format (m = 1) is the zero-leakage
baseline.

## 2. Results

**Proposition T7.1 (exact leakage in the ideal model) [P + N].** For real (seed-expanded) keys the class probabilities differ from
the ideal ones by at most ε (T5.1 argument, since J is efficiently computable). I(sk; J) = H(J) ≤ log2 m. For the B4 codes of E8 (m = 2, exact class probabilities
from the type-class computation): ML-KEM-768 P(J = 2) = 0.034463, H(J) = 0.2163 bit; ML-KEM-1024 P(J = 2) = 0.020259, H(J) = 0.1429 bit.
**Erratum (2026-12-06, found while preparing the public repository).** The ML-KEM-1024 values above belong to the model-optimal
short body length (528 B). The code evaluated in E8 uses the tuned body length 527 B (records 592 / 660 B), whose exact class
probability is P(J = 2) = 0.034942, so H(J) = **0.2186 bit**. ML-KEM-768 is unaffected (model-optimal and tuned lengths coincide).
All quoted leakage values for the evaluated codes are therefore 0.2163 bit (ML-KEM-768) and 0.2186 bit (ML-KEM-1024).
For FrodoKEM F_RPAD_m2 the class probabilities were measured in E9 (157/20 000, 34/20 000, 21/20 000), giving H(J) ≈ 0.066, 0.018,
0.012 bit (empirical plug-in values, not exact).

**Proposition T7.2 (min-entropy) [P, L].** H̃∞(sk | J, pk) ≥ H̃∞(sk | pk) − log2 m (Dodis–Ostrovsky–Reyzin–Smith 2008, Lemma 2.2(b)).
For key recovery from (pk, J) the guessing probability grows by at most the factor m.

**Theorem T7.3 (search games) [P].** Let G be any game in which the adversary must produce an output that the challenger checks
(key recovery, OW-CPA: recover the plaintext, finding a decryption failure, forging). Let A be an adversary that additionally
receives J = c(sk). Then there is an adversary B without J, with the same running time plus sampling one value in {1, …, m}, such that

  Pr[B wins G] ≥ (1/m) · Pr[A wins G with J].

*Proof.* B draws v uniformly from {1, …, m} and runs A with v in place of J. Then
Pr[B wins] = (1/m) Σ_v Pr[A_v wins] ≥ (1/m) Σ_v Pr[c(sk) = v ∧ A_v wins] = (1/m) Pr[A wins with J]. The inequality uses only that
winning probabilities are non-negative. (If A's running time is only guaranteed on correctly distributed inputs, B aborts A after its
time bound; this does not affect the inequality.) This is why the argument is valid for search games and **not** for decisional games, where
an advantage can be negative when the guess is wrong. ∎

**Theorem T7.4 (IND-CCA of FO-type KEMs with an observable length class) [P; HHK17 read 2026-12-06 (owner-supplied PDF), see
Sec. 2c, where the argument below is replaced by the cleaner Lemma T7.6].** Let KEM = U^⊥̸[T[PKE, G], H]
(implicit-rejection Fujisaki–Okamoto transform as in Hofheinz–Hövelmanns–Kiltz, TCC 2017). Suppose the leakage is c(pk, sk_PKE),
computed from the PKE key pair; z and H(pk) are not involved. In the (classical) random-oracle model, the HHK reductions
IND-CCA(KEM) → OW-PCA(T[PKE]) → OW-CPA(PKE) do not use sk: the plaintext-checking and decapsulation oracles are simulated from the
random-oracle tables. Therefore they also work when both the reduction and the adversary are given c(pk, sk_PKE): the reduction
forwards the value it receives. Hence

  Adv^{IND-CCA, J}_{KEM}(A) ≤ HHK-bound with Adv^{OW-CPA}_{PKE} replaced by Adv^{OW-CPA, J}_{PKE} ≤ m · Adv^{OW-CPA}_{PKE}  (T7.3).

The correctness term δ is unchanged. δ is defined as E_keys[max_m Pr(failure)], so knowing J cannot raise an adversary's chance
above the per-key maximum. Concretely, for m = 2 the KEM loses at most **one bit** of security in the OW-CPA term of the classical
ROM bound. The information that is actually revealed is H(J) = 0.14–0.22 bit (ML-KEM, B4).

*Scope and caveats (stated explicitly).*
(1) ML-KEM and FrodoKEM use FO variants that differ in details from HHK17: K derived as G(m ‖ H(pk)), implicit rejection via J(z ‖ c).
In FIPS 203 the same G also derives (ρ, σ) at key generation, so in the ROM the leakage J (a function of the key) is correlated with
the random oracle, whereas HHK17 assumes key generation independent of the oracles. This must be handled explicitly.
T7.4 transfers to a concrete scheme only through a published IND-CCA proof whose reduction to an unpredictability notion does not use
sk. Checking this line by line against the Kyber/ML-KEM and FrodoKEM proofs (including machine-checked ones) is **still to be done**.
[Update: done in Sec. 2c for HHK17, 2024/843 and 2023/755, where Lemma T7.6 makes the line-by-line check unnecessary. The shared-G
issue is resolved there by the modelling of 2024/843.]
(2) In the QROM the published reductions (e.g. Jiang et al. 2018, Bindel et al. 2019) have a different shape. The same "sk-free
reduction + forwarding" argument applies if the reduction is sk-free, but this has not been checked.
(3) The decisional route through the IND-CPA proof of K-PKE (MLWE) is **not** claimed. A generic decisional transfer would need
leakage simulation (e.g. Jetchev–Pietrzak, TCC 2014), with a running-time loss exponential in log2 m. That is constant for m = 2,
but its exact constants must be taken from the source before use.

**Corollary T7.5 (choice of m) [P].** Fixed-length storage (m = 1) leaks nothing. m = 2 costs ≤ 1 bit in the search term and reveals
≈ 0.2 bit. Larger m improves the length (T1/T6) but the bound degrades by log2 m bits. Together with T6.1 this is an explicit
size–leakage–security trade-off: E L − nH ≳ 1.52 √(nV) 2^{−H(J)}, security loss ≤ log2 m bits (search term), and actual
information ≤ H(J).

## 2b. Check against the published proofs (2026-12-06, A6 continuation)

Sources read in full text (PDF text extracted locally, see `04_Gap_and_Prior_Art/a6_literature_check_2026-12-06.md`):
Kyber v3.02 specification (Sec. 4.3) and Glabush–Longa–Naehrig–Peikert–Stebila–Virdia, "FrodoKEM: A CCA-Secure LWE KEM"
(Sec. 7.1). **Not accessible** (IACR ePrint returned HTTP 403 to automated access): HHK17 (2017/604), the machine-checked ML-KEM
proof (2024/843), Barbosa–Hülsing on Kyber's FO (2023/755), and GHS25.

| Scheme / model | Published proof chain (as stated in the source) | Where J is removed | Status |
|---|---|---|---|
| FrodoKEM / eFrodoKEM, classical ROM | ST (≈ HHK17 Thm 3.2): IND-CPA(FrodoPKE) → OW-PCA; distribution switch on the OW-PCA game ("a search problem"); modified U^⊥̸ (GHS25 Thm 24): OW-PCA → IND-CCA | at the OW-PCA game, by T7.3 (factor m) | **[P, conditional]**: the chain passes through a search game, exactly where the paper itself applies its Rényi distribution switch. Remaining condition: the U^⊥̸ step forwards J and does not use sk (standard for HHK-type proofs; GHS25 text not read) |
| FrodoKEM, QROM | GHS25 Thm 17/18/22: tight IND-CPA → IND-CPA (PKE → KEM) step plus simulatability of decapsulation for deterministic encryption | the chain is decisional throughout, so T7.3 does **not** apply | **open**. Alternative: Jiang et al. 2018 (FO^⊥̸ from OW-CPA in the QROM) passes through a search game; not read |
| Kyber (v3.02 FO, K hashed with H(c)), classical ROM | Thm 2: "combining the generic bounds from [HHK17] with Theorem 1": Adv^cca ≤ 2 Adv^mlwe + Adv^prf + 4 q_RO δ | at OW-PCA of T[PKE], if the HHK17 chain is used as in FrodoKEM | **[P, conditional]** on the HHK17 chain (the spec does not spell out the intermediate step) |
| ML-KEM (FIPS 203 FO: K from G(m ‖ H(ek)), implicit rejection J(z ‖ c)) | 2024/843 (EasyCrypt, ROM; "follows HHK17 closely but not exactly"); 2023/755 | — | **not checked**: primary texts inaccessible |

The δ term. The failure hop bounds the probability that one of q random-oracle-derived encryptions fails by
q · E_sk[max_m Pr_r(fail)]. r comes from the random oracle, so this holds for every adversary, even one that knows sk. Hence, if the
correctness hop (replacing the plaintext-checking oracle by the re-encryption check) is performed **inside the J-game before** the
guessing step T7.3, δ is unaffected. If T7.3 is applied directly to the OW-PCA game, as in the rows above, the whole OW-PCA bound,
q_G δ term included, is multiplied by m. This is numerically harmless (m = 2) but must be stated. (Revision 2026-12-06b, audit
finding 19.)

Conclusion (as of Sec. 2b): the composition claim C26 is supported for the classical-ROM proofs of FrodoKEM and Kyber v3.02,
under the stated condition. For ML-KEM as standardised (FIPS 203) and for the QROM it remained unverified. **Superseded by Sec. 2c.**

## 2c. Check against HHK17, 2024/843 and 2023/755 (2026-12-06, PDFs supplied by the owner)

Read in full text (local extraction, `04_Gap_and_Prior_Art/a6_literature_check_2026-12-06.md`, rows Q4–Q6):
HHK17 (ePrint 2017/604, version of 2 Nov 2021, with the BP18 rigidity and counting corrections); Almeida et al., "Formally verifying
Kyber Episode V" (ePrint 2024/843); Barbosa–Hülsing, "The security of Kyber's FO-transform" (ePrint 2023/755, 25 May 2023).
Notation: in this section the leaked length class is written c(pk, sk) with range of size m, to avoid a clash with ML-KEM's
implicit-rejection function J.

### Lemma T7.6 (leakage as public-key augmentation) [P]

Let PKE = (Gen, Enc, Dec) and let c be an efficiently computable function of the PKE key pair with |range| = m. Define
PKE^c = (Gen^c, Enc^c, Dec^c): Gen^c runs (pk, sk) ← Gen and outputs pk' = (pk, c(pk, sk)) and sk; Enc^c(pk', ·) = Enc(pk, ·);
Dec^c = Dec. Then:

(i) PKE^c has the same key-pair distribution and the same Enc/Dec, hence the same δ-correctness (δ = E_{(pk,sk)} max_msg Pr[Dec ≠ msg]),
γ-spread and ε-injectivity. These are statistical properties of (key distribution, Enc, Dec) and do not involve the adversary.
(ii) For every search game X ∈ {OW-CPA, OW-PCA, OW-PCVA, FFC} (the challenger checks the output), Adv^X_{PKE^c}(A) ≤ m · Adv^X_PKE(B) with
B as fast as A (Theorem T7.3: B guesses the class).
(iii) For any transform Tr built on top of PKE (T, U^⊥̸, U^⊥̸_m, FO_K, U_Kyber), the IND-CCA game of Tr[PKE^c] is the IND-CCA game of
Tr[PKE] in which the adversary additionally receives c(pk, sk), which is exactly the threat model of Sec. 1. (Remark: where the
KEM hashes the public key, as G(m ‖ H(ek)) in ML-KEM, define Tr[PKE^c] to hash the first component ek only. The cited proofs drop the
pk-hash in the single-key game anyway: 2023/755 Sec. 1 says so explicitly, and 2024/843 idealises the fixed-size FO input of SHA3-512 as one RO.)

*Proof.* (i) and (iii) hold by construction. (ii) is Theorem T7.3 applied to the game X for PKE. ∎

*Consequence.* Every published theorem of the form "for every PKE satisfying hypotheses H, Adv^{IND-CCA}_{Tr[PKE]} ≤ f(Adv^X_PKE, δ, …)",
where X is a search notion and H are statistical properties (correctness, spread, injectivity, independence from the transform's
random oracles), gives Adv^{IND-CCA, c}_{Tr[PKE]} ≤ f(m · Adv^X_PKE, δ, …) **without inspecting the reduction**. This replaces the
"sk-free reduction + forwarding" condition of T7.4 and Sec. 2b. The only requirements are that the theorem is generic in the
(black-box) PKE and that c is computed from the PKE key pair alone, not from z / prfk or the random oracles of Tr. Decisional
notions (IND-CPA) cannot be used for X; for these, J must be removed one level higher.

### Results

| Scheme / model | Source theorem (as printed) | Where c is removed | Resulting bound with leakage (composition ours, not machine-checked) | Status |
|---|---|---|---|---|
| HHK17 FO^⊥̸ = U^⊥̸ ∘ T, classical ROM | Thm 3.4: Adv^{IND-CCA}_{KEM^⊥̸} ≤ q_H/\|M\| + Adv^{OW-PCA}_{PKE1}. The proof "simulate[s] the decapsulation oracle without the secret-key" using Pco. Thm 3.1: Adv^{OW-PCVA}_{T[PKE]} ≤ (q_G+q_P)δ + q_V 2^{−γ} + (q_G+q_P+1) Adv^{OW-CPA}_PKE. Thm 3.2: same with (2q_G+1)/\|M\| + 3 Adv^{IND-CPA}_PKE | (a) OW-CPA route: at OW-CPA(PKE), so δ is **not** multiplied; (b) IND-CPA route: at OW-PCA(T[PKE]), so the whole Thm 3.2 bound, δ term included, is multiplied by m | (a) q_H/\|M\| + (q_G+q_H)δ + (q_G+q_H+1)·m·Adv^{OW-CPA}_PKE (q_P = q_H Pco queries per Thm 3.4, q_V = 0); (b) q_H/\|M\| + m·[(q_G+q_H)δ + (2q_G+1)/\|M\| + 3 Adv^{IND-CPA}_PKE] | **[P]** |
| ML-KEM (FO_K = FIPS 203 ipd FO), classical ROM, machine-checked base proof | 2024/843 Thm 4 (FO_K → KEM^⊥̸_m by a perfect direct reduction), Thm 3 (Adv^{IND-CCA}_{KEM^⊥̸_m} ≤ Adv^{OW-CPA}_{T[PKE]} + Adv^{PRF}_J + 2δ_1(q_G+q_H+2)), Thm 2 (OW-PCVA of T[PKE] from IND-CPA, with (q_G+q_P+3)δ + 2(q_G+q_P+1)/\|M\| + 4 Adv^{IND-CPA}), Thm 5 (K-PKE IND-CPA → Hashed MLWE; key-generation derandomisation as a pseudorandomness term ε_kg) | at OW-CPA(T[K-PKE]) (search), via Lemma T7.6 applied to Thm 3 (generic in PKE). The PRF hop is unaffected because z is independent of c | Adv^{IND-CCA, c}_{ML-KEM} ≤ Adv^{PRF}_J + 2δ_1(q_G+q_H+2) + m·[(q_G+q_H+4)δ + 2(q_G+q_H+2)/\|M\| + 4 Adv^{IND-CPA}_{K-PKE}], with δ_1(q) = (q+1)δ (Thm 1). The OW-CPA adversary of Thm 3 makes q_G' = q_G+q_H+1 G-queries; Thm 2 is used with q_P = q_V = 0 (OW-CPA ≤ OW-PCVA without oracle use) | **[P, conditional on the printed theorems of 2024/843]**; m = 2 costs ≤ 1 bit in the bracket |
| Kyber round-3 FO (U_Kyber, K = H(K̃, H_2(c))), QROM | 2023/755 Thm 1, for any ε-injective dPKE P independent of the ROs: Adv^{IND-CCA} ≤ 2(√Adv^{OW-CPA}_P + Adv^{PRF}_F + Adv^{FFC}_P(B_5) + Adv^{FFC}_P(B_9) + 2ε + C(q_1+q_dec+1)³/\|M\| + C(q_2+q_dec+1)³/\|C_H\|) (the radical is rendered as a cmex glyph "q"/"r" in the extracted text; the proof's step "2√E[Pr[B(pk,c) → m*]] = 2√Adv^{OW-CPA}" confirms it) | at OW-CPA(P) and FFC(P), both search games | 2(√(m·Adv^{OW-CPA}_P) + Adv^{PRF}_F + m·(Adv^{FFC} + Adv^{FFC}) + 2ε + collision terms), so for m = 2 a factor √2 on the dominant term | **[P, conditional on 2023/755 Thm 1]**; OW-CPA of T[P_Kyber] in the QROM comes from BHH+19, which is not read but is used unchanged (no leakage left at that level) |
| ML-KEM (FIPS 203), QROM | — (the supplied texts treat Kyber round-3's FO, not FIPS 203's G(m ‖ H(ek)) / J(z ‖ c) variant) | — | transfers by Lemma T7.6 to any QROM theorem that is generic in the dPKE and reduces to a search notion | **open** (needs such a theorem; not in Q4–Q6) |
| FrodoKEM, classical ROM | as in Sec. 2b | at OW-PCA | as in Sec. 2b | **[P, conditional]**: the "U-step forwards c without sk" condition is replaced by "GHS25 Thm 24 is generic in PKE" (GHS25 not read) |

*Keygen / random-oracle independence (the shared-G caveat of T7.4 (1)).* 2024/843 idealises SHA3-512 only "for the fixed input
size that is used when computing the Fujisaki-Okamoto hash". The key-generation call G(d) is treated as a pseudorandomness
assumption (ε_kg), so in their model K-PKE key generation is independent of the FO random oracle, as Lemma T7.6 requires. In FIPS 203
the two G inputs also have different lengths: 33 bytes (d ‖ k) at key generation, 64 bytes (m ‖ H(ek)) in the FO. The caveat is thus
handled by the paper's own modelling, with or without leakage.

*Version gap (affects the base proof, not the leakage step).* 2024/843 verifies the ML-KEM draft (FIPS 203 ipd). The final FIPS 203
(App. C, read in `nist_specs/FIPS203.txt`) adds the domain-separation byte k to K-PKE.KeyGen and fixes swapped matrix indices of the
ipd. Both changes are inside K-PKE, i.e. below the OW-CPA level where c is removed. Whether the machine-checked proof covers the final
text is a property of the base proof, not of T7.

**Conclusion (Sec. 2c).** C26 now holds, as [P] composed with published theorems, for:
- HHK17 FO^⊥̸ in the classical ROM (unconditional within HHK17);
- ML-KEM in the classical ROM, via the machine-checked theorems of 2024/843 (ipd version);
- Kyber round-3 in the QROM, via 2023/755.

Still open: ML-KEM (FIPS 203) in the QROM, and FrodoKEM in the QROM, whose published chain is decisional. Cost of m = 2 in every
proved case: at most a factor 2 (1 bit) on the search term, √2 under a square root in the QROM. The actual information is
H(J) = 0.14–0.22 bit.

## 3. Literature

Dodis–Ostrovsky–Reyzin–Smith (SIAM J. Comput. 2008) for average min-entropy; Hofheinz–Hövelmanns–Kiltz (TCC 2017) for the modular FO
transforms; bounded-leakage public-key encryption (Akavia–Goldwasser–Vaikuntanathan 2009; Naor–Segev 2009) for the general model.
There, small leakage is usually handled by guessing, with a 2^λ loss for search games. [L; the exact theorem numbers are to be checked
in the PDFs before the manuscript.] The guessing step (T7.3) is folklore. The contribution of T7 is the exact leakage of a concrete,
optimal key-storage code and its composition with the FO reduction, not the guessing lemma.
