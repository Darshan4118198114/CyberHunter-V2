# Strict IEEE/Scopus Review and Revision Report

**Manuscript:** *CyberHunter: An Auditable Cyber-Evidence Fusion Framework for AI-Assisted Threat Hunting and Uncertainty-Aware Attack Attribution*

**Authors:** Darshan Raut and Jayshri Dhande  
**Review standard:** Top-tier IEEE/ACM cybersecurity venue  
**Review basis:** Complete revised 16-page IEEE manuscript, source package, figures, tables, bibliography, and reported repository-verification evidence  
**Decision on the present empirical record:** **REJECT — resubmission encouraged after completion of the stated evaluation**

## 1. Executive assessment

The revised manuscript is now an intellectually honest architecture and evaluation protocol. It is not yet a validated threat-hunting or attribution system. Its strongest contribution is a cross-layer evidentiary contract: versioned evidence, dependency-aware support groups, typed graph relations, explicit uncertainty and unknown outcomes, and analyst-governed decisions remain linked from ingestion through explanation. That integration is useful and potentially publishable.

The decisive weakness is empirical. Sixteen repository tests establish limited interface behavior, not detection accuracy, reconstruction validity, calibrated attribution, scalability, adversarial robustness, or analyst benefit. A top-tier venue cannot accept a systems paper whose main performance hypotheses remain unexecuted. The revision correctly stops pretending otherwise, but honest scoping cannot substitute for results.

The work should be treated as a strong pre-empirical research architecture. It can become publishable if the authors implement the remaining analytical components and execute the frozen baseline, ablation, calibration, workload, adversarial, and analyst-study protocol.

## 2. Section-by-section review

### Title

The revised title is specific and appropriately qualified. “Auditable” is supported at the design and interface-foundation level. “AI-assisted” is preferable to “AI-driven” because the system retains human authorization. “Uncertainty-aware attack attribution” remains ambitious but is bounded by the explicit unknown outcome and the manuscript’s repeated statement that model output cannot establish public attribution.

Remaining concern: the title may still cause readers to expect completed efficacy results. If submitted before those results exist, add “Architecture and Evaluation Protocol” to the title.

### Abstract

The abstract now identifies the architecture, the exact 16-test evidence, and the unsupported claims. This is substantially more defensible than an abstract that implies validated detection or attribution. It clearly states that the contribution is an architecture and falsifiable protocol rather than an efficacy claim.

Remaining concern: the density is high. The list of contract, graph, ranking, attribution, controls, tests, and protocol elements is information-rich but difficult to absorb. After experiments, replace protocol detail with two or three quantitative findings and confidence intervals.

### Keywords

The keywords cover cyber-evidence fusion, AI-assisted threat hunting, CTI, provenance, knowledge graphs, reconstruction, selective prediction, and human-in-the-loop security. They are technically aligned and searchable. Avoid adding generic terms such as “artificial intelligence” unless the final implementation includes a clearly specified learned model.

### Introduction

The introduction correctly separates alert generation from investigation reconstruction. It explains why provenance, dependence, uncertainty, and analyst authority must be preserved. It also states five research questions and five contribution claims with maturity boundaries.

The section is still long. The literature survey begins inside the introduction and partially anticipates Section II. A final journal submission should shorten the operational background by approximately 15–20% and move detailed system comparisons exclusively to Related Work.

### Related Work

The revision materially improves currency by including KAIROS, FLASH, R-CAID, ORTHRUS, and the 2025 cross-system provenance evaluation. The manuscript now acknowledges that modern provenance systems already perform attack detection, reconstruction, and root-cause analysis. This prevents an indefensible claim that graph reconstruction itself is novel.

The comparison is analytically useful, but the paper still needs artifact-level comparison after implementation. Describing boundaries is not equivalent to reproducing baselines. The authors must document which baseline repositories, preprocessing pipelines, labels, and hyperparameters are actually usable.

### Research Gap

The gap is now bounded to representative literature rather than stated as a universal absence. This is correct. The plausible gap is the lack of one evaluated contract that preserves identity, version, collection quality, dependence, graph semantics, uncertainty contribution, and analyst disposition across the complete investigation lifecycle.

The gap remains primarily integrative. That is publishable only if the integration produces measurable benefit or a reusable artifact. Without either, it is a well-organized design proposal.

### Problem Statement

The problem statement is distributed across the Introduction and Research Gap rather than isolated under a dedicated heading. It is nevertheless identifiable: heterogeneous evidence loses provenance and dependence across tools, making later reasoning difficult to audit or falsify.

For a journal submission, add a compact formal problem statement defining inputs, desired outputs, trust boundary, and success criteria. This would reduce repetition and improve traceability to RQ1–RQ5.

### Objectives and Research Questions

RQ1–RQ5 cover representation, fusion, reconstruction, attribution support, and operational adoption. Four directional hypotheses make the expected benefits falsifiable. This is a significant improvement.

The hypotheses still require operational thresholds. For example, “reduces confidence inflation” must specify the calibration or error measure and minimum practically important difference; “improves supported-edge F1” must specify labeling and adjudication; and “reduces unsupported conclusions” must define the analyst-study scoring rubric.

### Proposed Framework

The framework is coherent and modular. The immutable evidence ledger as the authoritative source, with graph and retrieval indexes treated as projections, is a sound systems choice. Dependency grouping before fusion and explicit conflict escalation are preferable to naïve independent aggregation.

The manuscript must specify failure semantics. It should state what occurs when the graph projection lags, a citation target becomes unavailable, lineage is cyclic, or evidence integrity changes after a derived claim is produced.

### Architecture

The evidence, intelligence, analytics, assistant, governance, and implementation boundaries are clear. The deployment diagram usefully distinguishes inspected prototype topology from production accreditation.

The design still lacks:

- a complete service and data-flow threat analysis;
- consistency semantics between PostgreSQL, Neo4j, Elasticsearch, and Redis;
- idempotency and replay behavior;
- retention, deletion, and legal-hold behavior;
- key-management and signing architecture;
- multi-tenant isolation proof;
- resource budgets for graph expansion and retrieval;
- recovery-point and recovery-time objectives;
- explicit model, prompt, and retrieval-set versioning at every generated output.

### Figures and Flowcharts

The eight retained figures are sharp, consistent, professionally styled, and readable in the compiled PDF. Captions state the scientific role rather than merely repeating figure titles.

Figure-specific findings:

1. **Overall architecture:** useful system-level view; add explicit trust boundaries and data classifications in a future version.
2. **Evidence-fusion workflow:** correctly places validation and dependency clustering before fusion; define the conflict thresholds.
3. **Attack-reconstruction workflow:** clearly preserves alternative paths; add complexity or candidate-budget annotations.
4. **Evidence-correlation pipeline:** usefully separates candidate generation from scoring; add representative edge schemas.
5. **Knowledge-graph model:** distinguishes observed, derived, and hypothesized relations; include cardinalities or schema constraints in supplementary material.
6. **Deployment architecture:** reflects the prototype; mark authenticated channels, secret boundaries, and asynchronous consistency.
7. **Attribution support:** correctly includes unknown/insufficient evidence; name the actual calibration method after implementation.
8. **Experimental workflow:** is a protocol diagram, not empirical evidence; it should be followed by real result plots in a submission claiming efficacy.

Four generic diagrams from the earlier draft were removed from the main narrative because they repeated prose without adding testable information. This improved density without reducing technical scope.

### Tables

The seven retained tables fit the IEEE page width, use no vertical rules, have consistent headings, and remain legible.

Table-specific findings:

1. **Contributions and validation status:** essential because it separates implemented, specified, and unevaluated claims.
2. **Prior-work comparison:** useful but must remain conservative; avoid treating diverse systems as uniform families.
3. **Framework-level comparison:** the “implementation-dependent” wording correctly avoids categorical claims.
4. **Modules and assurance checks:** strong traceability table; map each check to an executable test identifier.
5. **Threat model:** valuable addition; add residual risk and verification status in the empirical version.
6. **Dataset roles:** correctly labels CICIDS2017 and UNSW-NB15 as aging/controlled; do not use them as proof of host-level causal reconstruction.
7. **Evaluation metrics:** strong guardrail structure; add units, estimands, sample sizes, and confidence-interval methods in the results version.

The unpopulated results template was removed. Empty tables create an appearance of missing work and should not appear in a submission.

### Algorithms

There is no formal pseudocode algorithm. The manuscript describes grouping, fusion, reconstruction, and selective attribution procedurally, but this is insufficient for independent reimplementation.

Before resubmission, provide pseudocode for:

- dependence-graph construction and grouping;
- conflict-aware fusion and abstention;
- bounded candidate subgraph generation;
- reconstruction ranking and alternative retention;
- selective attribution threshold selection;
- claim-to-evidence resolution and failure handling.

Each algorithm needs inputs, outputs, invariants, termination conditions, and time/space complexity.

### Mathematical Formulation

The revision substantially improves the formalization. It distinguishes immutable evidence records from probability variables, defines typed graphs and citation resolution, represents dependence as a graph rather than assuming a clean partition, retains uncommitted mass, restricts fusion to diagnosed independent groups, time-indexes context, provides a selective unknown-class decision rule, and normalizes reconstruction-score components.

The conditional-risk equation was corrected to an expected loss summed over hypotheses and impact outcomes.

Remaining technical gaps:

- \(\mathcal{F}\) is deliberately abstract; the selected fusion rule and behavior under high conflict remain unspecified.
- The estimators for relevance, reliability, integrity, freshness, support, and counter-support are not defined.
- Dependence-edge construction thresholds and diagnostic error rates are unknown.
- Score weights and pruning budgets have a training protocol but no implemented selection procedure.
- Complexity analysis is absent.
- Calibration-error estimation and confidence bounds for the selective decision rule are not specified.

### Threat Model

The new threat-model section is necessary and materially strengthens the paper. It covers external intruders, compromised sensors, poisoned CTI, insiders, prompt injection, privileged infrastructure compromise, graph/workload exhaustion, model evasion, and unsafe response actions. It clearly separates design obligations from production accreditation.

Remaining weaknesses:

- no STRIDE/LINDDUN-style enumeration by component or data flow;
- no quantified attacker capability or rate limits;
- no model-extraction, membership-inference, or sensitive-retrieval analysis;
- no test evidence for prompt injection, cross-case retrieval, or tenant isolation;
- no supply-chain threat model for images, dependencies, models, and CTI parsers;
- no recovery and revocation procedure after key or source compromise.

### Evidence Collection and Chain of Custody

The manuscript now requires identifiers, versions, source and collection times, clock-quality metadata, raw references, digests, parser versions, lineage, access history, and export manifests. This is a sound evidentiary design.

It is not yet forensically validated. Content hashes do not prove sensor truth; append-only application logic does not protect against a privileged administrator; and legal admissibility depends on collection procedures, jurisdiction, custody controls, and independent verification beyond this prototype.

### MITRE ATT&CK, IOC Correlation, and Attribution

ATT&CK mappings are correctly treated as contextual alignment rather than proof of actor identity. IOC correlation is time-bounded and lineage-aware. Attribution is framed as investigation prioritization with counterevidence, calibration, and an unknown outcome.

This is conceptually sound, but the paper still lacks a ground-truth attribution dataset, open-set protocol, temporal transfer study, deception/false-flag scenarios, and error-cost analysis. Public attribution must remain explicitly out of scope.

### Methodology

The design-science sequence, four-stage evaluation plan, frozen artifacts, failure logs, and independent checking are strong. The hypotheses and explicit null-result reporting improve rigor.

The plan is still a plan. The authors need preregistered primary outcomes, power or precision analysis, analyst recruitment criteria, ethics approval where required, inter-rater reliability for labels, and a concrete independent-reproduction procedure.

### Datasets

CICIDS2017 and UNSW-NB15 can test network normalization and limited detection/correlation behavior. DARPA Transparent Computing data can test provenance reconstruction. Controlled CyberHunter cases are necessary for CTI conflict, unknown attribution, poisoning, prompt injection, and analyst decisions.

No single dataset covers the full claim set. Dataset adapters must preserve provenance, and results must be reported per dataset before pooling. The authors should add at least one modern enterprise or realistic emulation corpus and document licensing and redistribution constraints.

### Experimental Setup

The revised setup specifies scenario/time splits, manifests, baselines, ablations, candidate budgets, workload factors, and analyst-study counterbalancing. This is appropriate.

Missing execution details include hardware, software versions, container resource limits, random seeds, training/search budgets, number of repetitions, failure criteria, power calculation, and exact baseline parity. These must be frozen before holdout testing.

### Evaluation Metrics

The metric families are appropriate: PR-AUC and false positives per time for rare-event detection; supported-edge and path metrics for reconstruction; lineage completeness; Brier/log loss/calibration/selective risk for attribution; percentile latency and recovery for systems; and correctness, time, workload, and citation error for analysts.

Avoid relying on ROC-AUC under severe imbalance. Report confidence intervals, effect sizes, null results, calibration plots, reliability diagrams, sensitivity to group assignment, and error analysis by attack family and evidence quality.

### Results

This is the fatal publication issue. There are no analytical, scalability, calibration, adversarial, or human-subject results. The only completed evidence is a 16-test repository run. That does not answer RQ1–RQ5.

The revised section is honest and correctly prevents the test count from entering an efficacy table. Nevertheless, a top-tier systems or security paper without results cannot be accepted.

### Discussion

The discussion now separates architectural plausibility from empirical support. It correctly states that advanced analytics cannot repair discarded provenance and that high scores can coexist with unstable preprocessing and excessive analyst burden.

After experiments, the discussion must interpret failure cases, dataset dependence, practical effect size, operational cost, and whether the proposed contract—not simply additional data or tuning—caused any improvement.

### Limitations

The limitations are unusually candid and technically relevant. They cover semantic ambiguity, hidden dependence, missing sensors, false flags, sparse attribution labels, closed-set bias, legal constraints, privileged compromise, prompt injection, and external validity.

This candor improves credibility. It does not remove the need to test the most important limitations.

### Future Work

The future-work sequence is sensible: complete analytical services, add property/adversarial/recovery tests, implement dataset adapters, run baselines and ablations, then conduct an analyst study. The ordering should be converted into a dated engineering and experiment plan with release criteria.

### Conclusion

The conclusion no longer overclaims. It accurately characterizes CyberHunter as an auditable architecture and evaluation plan rather than a validated attribution system. This is the correct conclusion for the current evidence.

After experiments, the conclusion should report only supported quantitative findings and identify where hypotheses failed.

### References

The revised IEEE bibliography contains 45 entries, including foundational evidence theory, provenance, CTI, attack graphs, calibration, human–AI interaction, NIST standards, and current 2024–2025 provenance systems. No predatory venue is apparent in the cited set. The new references materially improve freshness.

Remaining work:

- verify every DOI, page range, title, and author list against the publisher record before submission;
- archive URLs and access dates where the target venue requires them;
- add citations for the exact calibration method, selective-prediction method, analyst-workload instrument, and threat-model methodology actually used;
- cite software and datasets with versions and persistent identifiers;
- avoid treating a survey or standard as evidence that an empirical method works.

### IEEE Formatting and Language

The compiled manuscript uses IEEEtran, US-letter paper, two columns, numbered equations, IEEE-style headings, top captions for tables, bottom captions for figures, and numeric references. The final PDF has 16 pages, eight figures, seven tables, and no observed overlap or clipping. All pages were rendered and visually inspected.

The local XeTeX-based verification compiler reports font-substitution warnings, although the rendered output is visually consistent and has no overflow. Overleaf’s pdfLaTeX build should be used for the submission PDF and the publisher’s PDF eXpress check should be run if required.

The author block correctly omits academic honorifics, as IEEE convention normally lists names rather than “Dr.” The corresponding-author email is Darshan Raut’s. Jayshri Dhande’s email was not inserted because the supplied value “.com” is incomplete.

## 3. Novelty analysis

**Novelty score: 5.5/10**

CyberHunter does not introduce a new fusion theory, graph-learning model, detection algorithm, or attribution method. Its components have precedents: STIX/TAXII and MISP for CTI exchange; HOLMES, POIROT, NoDoze, UNICORN, KAIROS, FLASH, R-CAID, and ORTHRUS for provenance analysis; attack graphs for path reasoning; Dempster–Shafer and Bayesian methods for uncertainty; and established human–AI guidance for analyst interaction.

The potentially publishable novelty is the enforced cross-layer contract and claim-to-evidence discipline across heterogeneous evidence, CTI, graph reconstruction, uncertainty, retrieval, and human disposition. This is integration novelty, not algorithmic novelty. It will be convincing only if the authors demonstrate one or more of the following:

- lower unsupported-edge or unsupported-conclusion rates;
- better calibration under copied or dependent evidence;
- lower analyst inspection burden at matched reconstruction recall;
- reproducible claim-to-source resolution across service failures and reprocessing;
- robust abstention under open-set, poisoning, missingness, and false-flag scenarios.

## 4. Technical and cybersecurity defects requiring evidence

1. Dependence grouping is not implemented and its false-merge/false-split cost is unknown.
2. The fusion operator is unspecified and has no conflict-behavior experiment.
3. Candidate graph expansion has no proven complexity or workload bound.
4. Reconstruction ground truth and edge adjudication are undefined in executable form.
5. Attribution lacks open-set empirical validation and temporal transfer.
6. Calibration has no selected estimator, binning strategy, or interval method.
7. Source reliability and integrity scores have no measurement procedure.
8. Cross-store consistency and recovery semantics are not tested.
9. Chain-of-custody claims stop at design requirements.
10. Prompt injection, retrieval poisoning, and cross-case leakage remain unevaluated.
11. Tenant isolation, authorization, and signed export remain interface-level claims.
12. No red-team evaluation demonstrates resistance to evasion or false flags.
13. No system benchmark reports throughput, latency percentiles, storage growth, or recovery time.
14. No analyst study tests correctness, time, workload, or automation bias.
15. No independent reproduction establishes that results can be regenerated from frozen artifacts.

## 5. Writing-quality and AI-style assessment

AI-likelihood estimates are stylistic heuristics only. They are not evidence of authorship, misconduct, or tool use.

| Section | Estimated AI-style likelihood | Reason |
|---|---:|---|
| Abstract | 55% | Dense parallel lists and highly balanced qualification |
| Introduction | 50% | Repeated boundary-setting and polished enumerations |
| Related Work | 45% | Compressed synthesis with regular paragraph structure |
| Methodology | 65% | Protocol-like sequencing and exhaustive lists |
| Results/reporting section | 70% | Formulaic negative-claim language and repeated “must” constructions |
| Conclusion | 55% | Symmetrical contrast between contribution and non-claim |
| Entire manuscript | 55–60% | Consistent cadence, repeated triads, and unusually uniform sentence polish |

Patterns that may trigger AI detectors include:

- repeated “The manuscript/system/framework must…” constructions;
- long, balanced lists of five or more nouns;
- frequent “This does not establish…” and “not X but Y” contrasts;
- uniformly polished transitions with little author-specific empirical detail;
- generic protocol language where concrete values are still absent.

To reduce these signals legitimately:

- replace generic lists with experiment-specific values and failure observations;
- vary paragraph and sentence structure during human editing;
- add concrete implementation decisions, rejected alternatives, and unexpected results;
- preserve laboratory notes and version history;
- avoid intentionally “humanizing” text with errors;
- disclose permitted AI assistance according to the target venue’s policy.

## 6. Plagiarism and similarity risk

No plagiarism percentage can be determined without a similarity database such as iThenticate. No fabricated similarity score is provided.

**Estimated manual similarity risk: low-to-moderate.** Standard definitions of STIX, TAXII, ATT&CK, provenance, ROC/PR analysis, and Dempster–Shafer concepts are likely to resemble source or textbook wording. IEEE boilerplate, dataset descriptions, and methodological phrases such as “train, validation, and test” will also create benign matches.

Risk reduction:

- cite a source immediately after every standard or dataset definition;
- describe standards in paper-specific operational terms instead of repeating official summaries;
- avoid close paraphrase of abstracts from prior systems;
- run an authorized similarity check before submission;
- manually inspect every highlighted passage rather than optimizing for an arbitrary percentage.

## 7. Publication scorecard

| Criterion | Score / 10 | Strict rationale |
|---|---:|---|
| Novelty | 5.5 | Integrative contract novelty; no new core algorithm |
| Technical depth | 7.0 | Strong architecture and formal boundaries; key estimators absent |
| Scientific rigor | 6.5 | Good protocol; no executed efficacy study |
| Methodology | 7.0 | Falsifiable and reproducible in design |
| Writing | 7.5 | Clear and disciplined, but dense and list-heavy |
| Figures | 8.0 | Professional vector diagrams; no empirical plots |
| Tables | 7.5 | Clear claim and guardrail structure; no results |
| References | 8.0 | Balanced foundational and 2024–2025 work |
| Experiments | 1.0 | Functional tests only; RQ evidence absent |
| Reproducibility | 6.5 | Strong proposed controls; unproven end-to-end |
| Implementation | 5.5 | Foundations exist; central analytics incomplete |
| Contribution | 6.0 | Potentially useful systems integration |
| Practical impact | 6.0 | Plausible but unevaluated |
| Publication readiness | 4.0 | Format-ready, empirically not ready |
| **Overall** | **5.8** | Strong pre-empirical manuscript; not acceptable at top tier |

## 8. Acceptance probability on the current evidence

These are reviewer judgments, not statistical predictions.

| Venue class | Estimated probability |
|---|---:|
| IEEE Access | 20–30% |
| IEEE Transactions security/systems journal | 5–10% |
| Springer reputable cybersecurity journal | 20–35% |
| Elsevier reputable cybersecurity journal | 20–35% |
| ACM journal or transactions venue | 5–15% |
| Q1 journal | 5–10% |
| Q2 journal | 15–25% |
| Top security conference | <5% |
| Average peer-reviewed conference | 25–40% |

Completion of the full protocol with credible positive or informative null results, artifact release, and independent reproduction could materially improve these estimates.

## 9. Simulated reviewer comments

### Reviewer #1

The manuscript presents a coherent evidence-centric architecture and a careful evaluation plan. The strongest aspect is explicit separation of observed, derived, and hypothesized relations with versioned evidence citations. However, the paper reports no analytical results and therefore does not establish the claimed value of dependency-aware fusion, ranked reconstruction, selective attribution, or analyst controls. I would encourage resubmission after implementation and controlled evaluation.

### Reviewer #2 — very critical

This is an architecture document presented at research-paper length. Nearly every interesting claim is deferred: fusion is abstract, grouping is unspecified, reconstruction is unevaluated, attribution is uncalibrated, scalability is unmeasured, and the analyst study has not occurred. Sixteen unit/integration tests do not answer any research question. The novelty is mostly composition of known ideas. The authors have improved honesty, but honesty about absent evidence does not create evidence. Reject.

### Reviewer #3

The threat model, custody boundaries, modern provenance comparisons, and selective unknown outcome are welcome. The manuscript could become a valuable reproducible systems study if it releases an implementation, frozen scenarios, baseline adapters, and claim-level result artifacts. The next version should focus less on enumerating planned controls and more on measured failure behavior, calibration, and analyst inspection burden.

### Area Chair

The reviewers agree that the problem is important and the architecture is thoughtfully scoped. They also agree that the submission lacks the empirical evaluation required to support its research questions. The gap is not remediable by textual revision during rebuttal. A new submission after experiments is appropriate.

### Editor

The manuscript is not ready for acceptance because its principal technical contributions are specified but not evaluated. The revised framing and reporting discipline are promising. Resubmission should include completed baselines, ablations, statistical analysis, scalability testing, adversarial testing, and a reproducible artifact.

## 10. Prioritized revision roadmap

### Critical — must fix before resubmission

1. Implement dependency grouping, fusion, reconstruction ranking, and selective attribution.
2. Freeze executable algorithms, parameters, thresholds, and candidate budgets.
3. Run matched contemporary baselines and all stated ablations.
4. Produce calibration, open-set, missingness, poisoning, and false-flag results.
5. Benchmark throughput, p50/p95/p99 latency, storage growth, graph lag, and recovery.
6. Execute the counterbalanced analyst study with ethics approval where required.
7. Export immutable raw results, seeds, manifests, failures, and independently regenerated tables.

### Major

1. Add component/data-flow threat modeling and residual-risk status.
2. Define graph-label adjudication and inter-rater reliability.
3. Add complexity analysis for grouping, graph expansion, ranking, and retrieval.
4. Specify cross-store consistency, replay, idempotency, and disaster recovery.
5. Test tenant/case isolation, prompt injection, retrieval poisoning, and authorization bypass.
6. Document baseline parity and preprocessing sensitivity.

### Medium

1. Shorten Introduction and consolidate repeated boundary language.
2. Add a formal problem statement with inputs, outputs, and success criteria.
3. Add pseudocode and a requirements-to-test traceability appendix.
4. Add modern or emulated enterprise telemetry beyond aging flow datasets.
5. Report cost and operational overhead, not accuracy alone.

### Minor, formatting, and language

1. Insert Jayshri Dhande’s valid institutional email if required by the venue.
2. Verify every reference against publisher metadata.
3. Compile on Overleaf with pdfLaTeX and run IEEE PDF validation.
4. Reduce long list sentences and repeated “must” constructions.
5. Add accessibility descriptions and ensure grayscale readability for figures.

## 11. Revision actions already applied

- Replaced placeholder/anonymous authors with Darshan Raut and Jayshri Dhande.
- Strengthened and narrowed the title around auditable evidence fusion and uncertainty-aware attribution.
- Rewrote the abstract to distinguish functional verification from efficacy.
- Added a formal threat model, custody scope, attack surfaces, and required controls.
- Added 2024–2025 provenance baselines and weakened unsupported novelty claims.
- Reworked the mathematical model to represent dependence, counter-support, uncommitted mass, abstention, normalized ranking, and expected decision loss.
- Added falsifiable hypotheses, leakage-resistant splits, baselines, ablations, calibration, workload tests, adversarial tests, and analyst-study design.
- Replaced the empty results template with explicit current evidence and reporting rules.
- Expanded limitations for forensic soundness, legal custody, prompt injection, tenant isolation, false flags, hidden dependence, and deployment security.
- Removed repetitive generic figures and tables while retaining eight technically useful diagrams and seven decision-relevant tables.
- Updated the IEEE bibliography to 45 references.
- Validated all LaTeX inputs, citations, figures, tables, braces, and environments.
- Compiled and visually inspected all 16 pages; no clipping or overlap was found.

## 12. Final decision

**REJECT**

The decision is based on missing empirical evidence, not poor formatting or lack of potential. The manuscript now makes a defensible architectural contribution and contains a serious evaluation plan, but its central research questions remain unanswered. Top-tier acceptance requires demonstrated performance, calibration, robustness, scalability, analyst utility, and reproducibility against contemporary baselines. The appropriate path is to complete the protocol and submit a new empirical systems paper.

