# Demonstrations

The first four animations are drawn from real runs of the published regaudit-fhe 0.2.1 on synthetic data. The companies, applicants and models in them are made up. The last two are diagrams of the design and the roadmap. If your system asks for reduced motion you see a still image instead.

A valid signature shows who signed a report and that it was not changed. It does not show that the numbers are true or that a model is fair, and it does not make anything compliant.

## Sign evidence and verify it

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/flagship-wide.png">
  <img src="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/flagship.gif" width="960" alt="Animation: a model supplier audits a synthetic credit model with regaudit-fhe's audit_fairness on 2,000 synthetic applicants, puts the model digest, the dataset digest and the results into one evidence document and signs it with Ed25519. A buyer who enrolled the supplier's key beforehand verifies it with its own trust store: TRUSTED. A note says a signature proves who signed and that nothing changed, not that the numbers are true.">
</picture>

AI evaluation evidence you can verify: signed by the supplier, checked by the buyer against keys the buyer chose. Real run of regaudit-fhe 0.2.1, synthetic data.

[Video (MP4)](https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/flagship.mp4)

## Change one number

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/tamper-wide.png">
  <img src="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/tamper.gif" width="960" alt="Animation: a signed fairness report showing a demographic parity difference of 0.1376 verifies TRUSTED. A copy is edited to show 0.0376 and the signature is left unchanged. The verifier recomputes the digest, which no longer matches the signed receipt, and reports INVALID with HASH_MISMATCH and SIGNATURE_INVALID; the command line exits with status 1.">
</picture>

One edited number is enough to fail verification. Signatures don't stop edits; they make them detectable. Real output of regaudit-fhe 0.2.1.

[Video (MP4)](https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/tamper.mp4)

## The six calculations

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/primitives-wide.png">
  <img src="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/primitives.gif" width="960" alt="Animation: six audit primitives run on synthetic inputs, each with a chart from its own result: fairness (approval rate by group), provenance (bucket contributions with the top three marked), concordance (a C-index of 0.596 from the circuit next to the exact value), calibration (a conformal prediction set of three labels against its quantile), drift (two histograms and a distance over the threshold) and disagreement (three model versions' response curves over debt ratio, with their variance). Each result is signed as its own report.v2 envelope and verifies TRUSTED.">
</picture>

Six audit primitives, one verifiable format. Each result is a signed report. A metric describes its inputs; it does not show a model is fit for use.

[Video (MP4)](https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/primitives.mp4)

## Fairness on encrypted decisions (experimental)

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/confidential-wide.png">
  <img src="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/confidential.gif" width="960" alt="Animation, labelled experimental: 2,000 synthetic credit decisions are encrypted with CKKS (TenSEAL, 16,384-degree ring, 8,192 slots). The fairness circuit runs on the ciphertext with 66 rotations and multiplicative depth 1 of 4; group masks and labels stay plaintext. Decrypted, the three fairness metrics match the plaintext calculation to better than one part in a million, inside the repository's own precision bound. A panel says one process holds the secret key in this run, so it is not confidentiality between organisations, and a fairness metric does not prove a model is fair.">
</picture>

Fairness metrics computed on encrypted decisions with the experimental CKKS backend of regaudit-fhe 0.2.1. One process holds the key in this run.

[Video (MP4)](https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/confidential.mp4)

## How the pieces fit

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25-2/architecture-wide.png">
  <img src="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25-2/architecture.gif" width="960" alt="Animated diagram: model and evaluation inputs feed six audit primitives, with an experimental CKKS path. Results become a report.v2 evidence document signed with Ed25519. The verifier checks it against the buyer's trust store, then the buyer's acceptance policy, which is in development, decides. The portal uses the same verifier. Each box is marked released, in development or experimental. A separate band lists what is in no release: in-toto statements in DSSE envelopes, merged on master, and Cosign interoperability and post-quantum signatures, not implemented.">
</picture>

Evidence in, a decision out. Every link in the diagram was checked against a file and line in the source at commit `287f84d`. Parts marked "dev" are on `master` and are not in a release.

[Video (MP4)](https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25-2/architecture.mp4)

## Where it could go next

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25-2/roadmap-wide.png">
  <img src="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25-2/roadmap.gif" width="960" alt="Animated diagram labelled Proposed architecture, not in any release. In the centre, regaudit-fhe today: released 0.2.1, with the acceptance policy in development. Dashed boxes marked proposed: MLflow, Fairlearn and Evidently as sources of evidence, and Encompute for confidential evaluation with data holder and evaluator as separate parties. On the output side, marked future: in-toto statements in DSSE, merged on master and unreleased, and Cosign interoperability and post-quantum signatures, not implemented.">
</picture>

A roadmap, not a release. The integrations are proposals and none of them is implemented. The in-toto/DSSE format is on `master` and is not in a release.

[Video (MP4)](https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25-2/roadmap.mp4)

To run the same steps yourself, start with the [walkthrough](WALKTHROUGH.md). The limits of the encrypted backend are in [Primitives](PRIMITIVES.md).
