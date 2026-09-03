# CyberHunter: A Cyber Evidence Fusion Framework for AI-Assisted Threat Hunting and Probabilistic Attack Attribution

Anonymous author(s) — identity and affiliation withheld for peer review

## Abstract

Security investigations are usually conducted across alert queues, telemetry indexes, threat-intelligence repositories, case notes, and manually assembled timelines. The resulting fragmentation makes evidential lineage, contradictory observations, and analyst assumptions difficult to preserve. This paper specifies CyberHunter, a unified operational framework that integrates heterogeneous cyber evidence, structured cyber threat intelligence, graph reasoning, uncertainty-aware fusion, and analyst-centred decision support. The framework defines an immutable canonical evidence contract, dependency-aware evidence grouping, a typed evidence graph, ranked attack reconstruction, and probabilistic attribution support with an explicit unknown outcome. Its central design rule is that every analytic relationship and generated explanation remains traceable to versioned evidence. A working repository implements the ingestion, evidence-versioning, detection, graph-projection, retrieval, and audit foundations; the fusion, calibration, and controlled analyst evaluation described here remain research components to be completed and empirically validated. The paper provides mathematical definitions, a reproducible experimental protocol, baseline and ablation plans, dataset-selection criteria, and result-reporting templates that prevent unexecuted experiments from being presented as findings. CyberHunter does not claim that evidence fusion is new. Its contribution is an integrated, reviewable architecture and research method for turning otherwise disconnected security observations into falsifiable, evidence-cited investigation hypotheses. The package is intended to support subsequent implementation, independent replication, and venue-specific empirical reporting.

**Keywords:** cyber evidence fusion; threat hunting; cyber threat intelligence; knowledge graphs; attack reconstruction; probabilistic attribution; security operations centers; human–AI interaction

## Research Questions

- **RQ1:** How can heterogeneous cyber evidence be represented within a unified analytical model?
- **RQ2:** How can cyber evidence be systematically fused to improve contextual understanding?
- **RQ3:** How can graph reasoning support attack reconstruction?
- **RQ4:** How can probabilistic reasoning assist attack attribution?
- **RQ5:** How can Security Operations Centers operationalize evidence-centric investigations?

## Introduction

A security investigation rarely begins with a self-contained incident record. It begins with an alert whose meaning depends on process ancestry, identity activity, network observations, host state, external intelligence, collection quality, and the questions an analyst asks next. Operational guidance therefore treats incident response as a set of connected preparation, detection, analysis, containment, recovery, and improvement activities rather than a single classifier invocation [1]. Log-management and forensic guidance likewise emphasize collection context, time, retention, and integrity because an event detached from those properties cannot reliably support later reasoning [3], [6]. The research problem addressed here is consequently not alert generation alone. It is how to preserve and combine heterogeneous observations so that an investigation can be reconstructed, challenged, and repeated.

Contemporary security operations centres assemble this context from intrusion-detection systems, endpoint and network telemetry, identity logs, search platforms, threat-intelligence feeds, and case-management artefacts. Intrusion-detection guidance distinguishes detection sources and analysis approaches, but does not prescribe a unified evidential model across the resulting tools [4]. Cyber-threat-intelligence sharing improves access to indicators and adversary descriptions, yet its operational value depends on relevance, timeliness, provenance, and integration with local evidence [2], [12]. Indicator-centric handling also has known temporal limits: an indicator is useful only while its semantics, confidence, and expected lifetime remain understood [10]. Treating every feed item as an independent, durable fact therefore creates duplicate support, stale conclusions, and unexplained confidence inflation.

Structured standards reduce syntactic fragmentation but do not complete the investigation. STIX 2.1 provides a language for cyber-threat and observable objects, while TAXII 2.1 defines application-layer exchange patterns [7], [8]. ATT&CK supplies a curated behavioural vocabulary and a design philosophy for representing adversary tactics and techniques [9]. The Diamond Model offers a complementary way to relate adversary, capability, infrastructure, and victim dimensions [11]. These resources make intelligence interoperable and analysable, but they do not, by themselves, establish whether a locally observed process caused a network connection, whether two sources are dependent, or whether counterevidence should lower an attribution hypothesis.

Research systems have demonstrated important parts of this problem. Provenance-based systems such as HOLMES, POIROT, NoDoze, and UNICORN construct or analyse dependency graphs to reduce alert fragmentation and recover attack structure [18], [19], [20], [21]. Query systems including AIQL and SAQL improve access to historical or streaming security behaviour [22], [23]. CTI extraction systems such as TTPDrill and EXTRACTOR map report language into machine-usable adversary behaviour [16], [17]. These contributions show that structured behaviour, provenance, and graph search are individually valuable. They also expose a systems boundary: operational investigators still need one traceable contract that connects source records, extracted intelligence, graph relationships, confidence updates, generated explanations, and human decisions.

A second boundary concerns uncertainty. Multiple observations are not automatically multiple independent reasons. A SIEM alert may be derived from the same event later indexed as raw telemetry; two feeds may copy one report; and several graph paths may share a single root observation. Classical evidence theory represents belief assigned to sets of hypotheses and explicitly accounts for incomplete support [31], [32]. Bayesian attack-graph research shows how conditional dependencies and uncertainty can be made explicit in risk analysis [28]. These models are useful only if the architecture preserves source lineage, dependency groups, missingness, and conflicts. Otherwise, numerical precision disguises undocumented assumptions.

A third boundary concerns analyst authority. Situation awareness depends on perception, comprehension, and projection, not merely on presenting more alerts [33]. Human–AI interaction guidance recommends making system capabilities, limitations, timing, correction mechanisms, and feedback legible to users [34]. In a security investigation this implies that an assistant should cite evidence, expose alternative explanations, permit abstention, and record analyst overrides. It should not silently convert a model score into containment or public attribution. CyberHunter therefore treats AI assistance as an interface to evidence-grounded retrieval, ranking, and explanation—not as an autonomous decision maker.

This paper proposes CyberHunter as a unified operational framework integrating heterogeneous cyber evidence, structured CTI, graph reasoning, and analyst-centred investigation into a reproducible architecture. Its contribution is the framework, architecture, workflow, and integration. The work does not claim that cyber evidence fusion, attack graphs, provenance analysis, or probabilistic reasoning are themselves new. The design instead contributes: (1) a versioned canonical evidence contract that retains raw-payload references and collection quality; (2) dependency-aware evidence fusion that separates observation support from copied or derived support; (3) a typed evidence graph and ranked reconstruction procedure that retains alternative paths; (4) attribution support with calibrated probabilities, counterevidence, and an explicit insufficient-evidence outcome; and (5) an operational control plane that keeps recommendations evidence-cited, auditable, and subject to analyst approval.

The investigation is organized by five research questions. RQ1 concerns a unified analytical representation; RQ2 concerns systematic evidence fusion; RQ3 concerns graph-supported attack reconstruction; RQ4 concerns probabilistic attribution assistance; and RQ5 concerns operational adoption in security operations. The repository accompanying this manuscript implements ingestion, canonical evidence versioning, evidence-linked detections, graph projection, retrieval, case context, background jobs, and audit events. A corrected local test invocation completed 16 repository tests successfully; this is functional verification of the prototype interfaces, not evidence of detection accuracy, causal validity, attribution quality, or analyst benefit. Those claims require the controlled evaluation specified in Sections VIII and IX.

The remainder of the paper critically relates the framework to CTI, provenance, graph, uncertainty, and human-centred research; states the integration gap; defines the proposed framework and architecture; formalizes evidence, graphs, fusion, risk, and attribution; and presents a staged methodology. It then specifies datasets, baselines, ablations, metrics, and an analyst study without inventing results. The final sections define how results must be reported, discuss expected design trade-offs, delimit current limitations, identify future implementation work, and conclude with the claims that the present artefacts can support.

![Figure 1: Overall CyberHunter architecture. The evidence ledger remains authoritative while graphs, retrieval indexes, fusion, hunting, and attribution operate as versioned analytical projections under analyst governance.](../figures/fig01_overall_architecture.png)

**Table: Research contributions and validation status**

| Contribution | Research questions | Current status | Required evidence |
| --- | --- | --- | --- |
| Immutable canonical evidence contract | RQ1, RQ5 | Prototype foundation implemented | Schema-loss, integrity, and reproducibility tests |
| Dependency-aware evidence fusion | RQ2 | Specified; partial supporting services | Conflict scenarios, baselines, and ablations |
| Typed graph reconstruction with alternatives | RQ3 | Graph projection foundation implemented | Scenario path accuracy and unsupported-edge analysis |
| Calibrated attribution support with unknown outcome | RQ4 | Specified, not evaluated | Calibration, selective-risk, and unknown-class tests |
| Evidence-cited analyst control plane | RQ5 | Prototype endpoints and audit foundations | Counterbalanced analyst study |

## Related Work

### Threat-intelligence representation and exchange

CTI research distinguishes strategic, operational, tactical, and technical intelligence, and repeatedly identifies interoperability, quality, sharing incentives, and actionability as unresolved concerns [12], [14]. STIX and TAXII provide widely used representation and transport specifications, while MISP demonstrates a community-oriented platform for creating and sharing structured threat events [7], [8], [15]. Mavroeidis and Bromander compare CTI models and motivate interoperable descriptions across levels of abstraction [13]. These works enable exchange, but their central unit is intelligence content rather than a locally observed, integrity-qualified evidence item. CyberHunter consequently imports CTI as versioned contextual evidence rather than accepting it as ground truth.

Automated extraction narrows the gap between narrative reporting and behavioural analysis. TTPDrill extracts threat actions from reports, whereas EXTRACTOR identifies cyber entities and relationships for structured CTI [16], [17]. Their outputs are valuable enrichment inputs, but extraction errors, report copying, and ambiguous language require lineage and confidence controls. CyberHunter groups derived items with their source report, records extraction provenance, and prevents a report plus its extracted indicators from being counted as independent confirmation.

### Provenance, attack graphs, and behavioural querying

System provenance supplies causal context that isolated events do not. Early backtracking work reconstructed intrusion paths from operating-system dependencies, and subsequent provenance-aware systems improved whole-system visibility [24], [25]. HOLMES correlates suspicious information flows into high-level scenarios; POIROT aligns a query graph with provenance; NoDoze applies contextual reduction; and UNICORN models long-running provenance evolution [18], [19], [20], [21]. CyberHunter adopts their general insight that attack understanding is graph-structured, but broadens the graph to include collection quality, CTI objects, cases, hypotheses, analyst decisions, and defeasible relationships.

Attack graphs represent possible exploit or dependency paths and have been surveyed as a mature but heterogeneous family of models [26]. Logical attack graphs support scalable vulnerability analysis, while Bayesian attack graphs associate path structure with uncertainty [27], [28]. Network-security situation projection similarly uses multi-stage reasoning to estimate future states [29]. CyberHunter does not replace these models. It uses a typed evidence graph for investigation-time reconstruction, where observed events, inferred relationships, missing prerequisites, and alternative explanations must remain separable.

Query languages address a complementary operational need. AIQL supports historical multi-event attack investigation, and SAQL supports real-time behavioural queries over system monitoring streams [22], [23]. CyberHunter positions such query capabilities beneath a case-oriented layer: query outputs become cited evidence selections, graph expansions, or falsification checks rather than unaudited prose inputs.

### Evidence fusion, ontologies, and analyst interaction

Dempster–Shafer theory provides a formal vocabulary for belief, plausibility, and uncommitted mass, while Bayesian methods encode conditional hypotheses and priors [31], [32]. Neither family automatically solves source dependence, model calibration, or semantic mismatch. Undercoffer and colleagues demonstrate how ontologies can specify intrusion-detection concepts, emphasizing the value of explicit semantic relations [30]. CyberHunter combines a compact canonical schema with typed graph relations and makes the selected fusion rule conditional on the dependency and conflict diagnostics available for a case.

Evaluation must also match operational decision costs. ROC analysis is useful but can conceal performance under severe class imbalance; precision–recall analysis is often more informative when positive events are rare [36], [37]. Probabilistic outputs require calibration assessment, for which the Brier score is a foundational proper scoring rule [35]. Analyst-facing evaluation additionally needs time, correctness, confidence, workload, and explanation-use measures. The framework therefore separates technical validity from human utility and avoids treating an interface preference survey as proof of improved detection.

![Figure 2: Evidence-fusion workflow. Validation, normalization, enrichment, and dependency grouping precede belief combination; malformed evidence and unresolved conflict follow explicit review paths.](../figures/fig02_evidence_fusion_workflow.png)

**Table: Analytical comparison of representative prior work**

| Work family | Primary strength | Boundary relevant to CyberHunter | Framework response |
| --- | --- | --- | --- |
| STIX/TAXII and MISP | Structured CTI exchange | Local evidence quality and causal context are external | Version CTI as contextual evidence with lineage |
| TTPDrill / EXTRACTOR | Narrative-to-structure extraction | Extraction and source dependence can be hidden | Link every derived object to report and method |
| HOLMES / POIROT | Provenance-based attack reconstruction | Case, CTI, uncertainty, and analyst control are not unified | Typed multi-layer evidence graph |
| NoDoze / UNICORN | Reduction and long-running provenance analysis | Operational explanation governance is separate | Ranked subgraphs with citations and alternatives |
| Attack / Bayesian graphs | Formal path and uncertainty models | Inputs often assume known semantics and dependence | Canonical contracts plus dependency groups |
| Human–AI guidelines | Interaction and correction principles | Not security-evidence specific | Evidence citation, abstention, and approval gates |

**Table: Technology roles and non-goals in the prototype**

| Technology | Assigned role | Why suitable | Not claimed |
| --- | --- | --- | --- |
| PostgreSQL | Evidence, versions, cases, audits | Transactions and relational constraints | Unlimited event-scale analytics |
| Neo4j | Typed analytical graph | Relationship traversal and explicit properties | Causal truth from connectivity |
| Elasticsearch | Evidence and CTI retrieval | Fielded search and text retrieval | Authoritative evidence storage |
| Redis | Cache and background jobs | Low-latency coordination | Durable evidence ledger |
| FastAPI | Versioned service boundary | Typed API and testable contracts | Production security accreditation |

**Table: Threat-intelligence and operational standards mapping**

| Standard / guidance | CyberHunter use | Preserved metadata | Control |
| --- | --- | --- | --- |
| STIX 2.1 | CTI object representation | IDs, markings, validity, relationships | Imported as contextual evidence |
| TAXII 2.1 | Collection exchange | Collection and transport context | Source and retrieval audit |
| MITRE ATT&CK | Behaviour vocabulary | Technique mapping and version | Mapping remains inferential |
| RFC 9424 | IOC lifecycle reasoning | Freshness, expected utility, revocation | No irreversible blacklist action |
| NIST SP 800-61r3 | Incident workflow alignment | Case decisions and improvement | Human authorization retained |

## Research Gap

The literature establishes strong components but leaves four integration discontinuities. First, CTI exchange objects and local telemetry typically enter different storage and trust paths. A feed indicator may carry producer confidence while a host observation carries collection integrity, yet operational correlation often collapses both into an undifferentiated match. Second, provenance and attack-graph systems reconstruct behavioural dependencies but commonly operate outside case notes, analyst hypotheses, and external-intelligence lineage. Third, fusion models assume evidence inputs whose semantic and statistical dependencies are known; operational pipelines frequently cannot state whether one observation was copied, derived, or independently collected. Fourth, analyst assistants may summarize retrieved material without preserving a machine-verifiable mapping from each sentence to immutable evidence.

The resulting research gap is not the absence of another detection algorithm. It is the absence of a reproducible architecture that carries evidence identity, version, source, collection quality, dependency, graph semantics, uncertainty contribution, and analyst disposition across the complete investigation lifecycle. This gap matters because later-stage reasoning cannot repair information discarded at ingestion. If the raw reference is lost, normalization cannot be audited; if derivation edges are omitted, fusion may double count; if inferred graph edges look identical to observed ones, reconstruction becomes unfalsifiable; and if attribution lacks an unknown outcome, ranking pressure can force an unjustified actor label.

CyberHunter addresses this integration gap through contracts between modules rather than a monolithic model. The evidence ledger is authoritative for immutable observations and versions. The graph is a queryable analytical projection with typed, scored edges. CTI enrichment is linked, temporally bounded context. Fusion operates on dependency groups and reports conflict. Reconstruction returns ranked subgraphs with alternatives and missing-evidence requests. Attribution conditions on evidence quality and permits abstention. The analyst control plane records acceptance, rejection, edits, and defensive approval. This division provides testable boundaries for RQ1–RQ5 and enables component ablations during evaluation.

**Table: Framework-level gap comparison**

| Capability | CTI platforms | Provenance systems | SIEM/search | CyberHunter design |
| --- | --- | --- | --- | --- |
| Immutable raw lineage | Partial | Strong for system events | Variable | Required across all sources |
| Dependency-aware fusion | Limited | Implicit in graphs | Usually rule-specific | Explicit evidence groups |
| Alternative reconstruction | Not primary | System-dependent | Manual pivots | Ranked, retained subgraphs |
| Unknown-class attribution | Not primary | Not primary | Not primary | Required abstention outcome |
| Analyst decision audit | Platform-specific | Limited | Often present | Bound to evidence versions |

## Proposed Framework

CyberHunter is organized around an evidence lifecycle: acquire, validate, normalize, enrich, group dependencies, correlate, reconstruct, estimate uncertainty, present hypotheses, and record analyst decisions. Each transition consumes and produces explicit objects. An observation is never overwritten; corrections create a new version linked to the superseded item. Derived indicators, entity extractions, relationships, scores, and narratives cite the evidence versions from which they were computed. This makes repeatability a property of the data model rather than a promise in an interface.

For RQ1, the framework uses a minimal canonical evidence item containing an identifier, version, source, collection and event times, time-quality descriptor, integrity status, typed entities, action/outcome semantics, raw-payload reference, sensitivity label, and lineage edges. Source plugins preserve source-specific fields in an extension map rather than forcing lossy conversion. The canonical core supports cross-source joins, whereas the retained raw reference permits later parser correction and forensic verification. CTI objects are represented as contextual evidence with producer markings, validity intervals, and derivation links.

For RQ2, evidence fusion occurs after dependency grouping. Candidate observations are placed into groups according to shared raw identifiers, derivation paths, feed-copy relations, collection sensors, and near-duplicate content. Reliability, freshness, integrity, and relevance are estimated at the group level. Compatible groups update support for a hypothesis; conflicting groups allocate explicit conflict or trigger analyst adjudication. Fusion output includes the rule, input groups, assumptions, support and counterevidence, uncommitted uncertainty, and sensitivity to removing any single group.

For RQ3, graph reasoning projects canonical evidence into entities and activities connected by observed, derived, and hypothesized edges. Reconstruction begins from an alert, IOC, entity, or analyst hypothesis; expands backwards and forwards; applies temporal and causal constraints; aligns behaviour with ATT&CK and CTI; retains plausible alternatives; and ranks candidate subgraphs. An explanation is generated only from the selected subgraph and its citations. Missing prerequisites and conflicting paths are first-class outputs, which lets an analyst request targeted collection instead of accepting a forced timeline.

For RQ4, attribution is framed as investigation prioritization under uncertainty. Actor hypotheses are compared using behavioural, infrastructure, temporal, and victimology features, adjusted for source quality, dependency, missingness, and counterevidence. The output is a calibrated distribution over named hypotheses plus unknown or insufficient evidence. This design prevents the model from interpreting a closed candidate list as certainty. It also separates technical similarity from the legal and political judgments required for public attribution.

For RQ5, the operational workflow begins with a falsifiable question and ends with a recorded outcome. Analysts can accept, reject, edit, or defer recommendations; inspect provenance; compare alternative reconstructions; and record negative findings. Any defensive action remains behind authorization controls. The system retains the query, evidence versions, graph snapshot, model and rule versions, response, decision, and audit event so another analyst can reproduce the case state.

![Figure 3: Threat-intelligence and IOC pipeline. Structured feeds and reports are validated, extracted, mapped, scored, versioned, and governed through expiry, revocation, or supersession.](../figures/fig03_threat_intelligence_pipeline.png)

![Figure 4: Attack-reconstruction workflow. Temporal and causal pruning, semantic alignment, and alternative retention yield ranked, evidence-cited explanations plus uncertainty views.](../figures/fig07_attack_reconstruction.png)

![Figure 5: Evidence-centric hunting lifecycle. Falsifiable hypotheses lead to evidence acquisition, analysis, analyst decision, authorized action or rejection, and recorded learning.](../figures/fig08_hunting_lifecycle.png)

**Table: CyberHunter modules, inputs, outputs, and assurance checks**

| Module | Inputs | Outputs | Key assurance check |
| --- | --- | --- | --- |
| Ingestion | Source records | Validated or quarantined record | Parser and integrity diagnostics |
| Normalization | Validated record | Canonical evidence version | Raw reference retained |
| Enrichment | Evidence and context | Versioned context edges | Effective time recorded |
| Fusion | Dependency groups | Support, conflict, uncertainty | No duplicated independent support |
| Graph reasoning | Typed graph and seed | Ranked reconstruction | Alternatives and citations retained |
| Attribution | Feature groups and quality | Calibrated ranking or unknown | Abstention and counterevidence |
| Analyst control | Recommendations and evidence | Disposition and audit | No autonomous action |

## CyberHunter Architecture

### Evidence plane

The evidence plane receives records through source-specific plugins. Validation checks schema conformance, required identifiers, payload size, time parseability, and integrity metadata before canonicalization. A rejected record is retained in a quarantine path with parser diagnostics; it does not silently disappear. Accepted items receive immutable identifiers and versions. PostgreSQL is used as the prototype evidence ledger because transactional constraints and normalized metadata suit version and case records; raw payloads may be stored externally so long as their content hash and retrieval reference remain stable.

Normalization converts source fields into UTC event time, time-quality information, typed observables, entities, action/outcome semantics, and extensions. It does not infer causality. For example, a network record may establish that a sensor observed a connection tuple, not that a particular process caused the connection unless host evidence supports that relation. This distinction constrains later graph edge types and prevents semantic overreach.

### Intelligence and enrichment plane

The CTI plane accepts structured STIX/TAXII data and controlled extraction from narrative reports. It validates producer markings and timestamps, maps behaviour to ATT&CK where justified, and creates lifecycle-managed indicator objects. IOC generation records source report, extraction method, confidence, validity interval, and revocation or supersession state. Enrichment never mutates the observed record; it adds contextual objects and edges. This supports later re-evaluation when an indicator expires or a report is corrected.

Context enrichment joins evidence with asset criticality, identity context, vulnerability state, geolocation where policy permits, and case scope. Each enrichment feature has a time basis. A present-day asset label cannot be retroactively applied to an old event without recording the effective-time assumption. These temporal semantics are necessary for reproducible risk estimation.

### Analytics plane

Candidate correlation is deliberately separated from confidence assignment. Fast indexes generate candidates using shared observables, entities, temporal windows, and case constraints. Deterministic rules, graph motifs, and probabilistic factors then evaluate each candidate. A stored relationship names its type, rule or model version, supporting and contradicting evidence, time window, score, and explanation. Neo4j is the prototype graph projection; Elasticsearch supports retrieval; Redis supports caching and durable background-job coordination in the containerized development architecture.

The evidence graph distinguishes entities, activities, evidence events, CTI, investigations, cases, and provenance qualifiers. Observed edges are created directly from parsed evidence; derived edges identify the transformation; hypothesis edges remain defeasible and visually distinct. Reconstruction queries can therefore exclude hypotheses when testing causal paths or include them when exploring alternatives. Graph snapshots or deterministic re-projection from versioned evidence are required for case reproducibility.

### Assistant and governance plane

The assistant retrieves only evidence available to the requesting case and role, composes a bounded context, and produces an answer with evidence citations. It may summarize a ranked reconstruction, identify conflicts, or propose a next query. It may not assert unsupported facts, conceal missing inputs, or directly invoke containment. Prompt, retrieval set, model version, parameters, response, and analyst disposition are retained subject to data-governance policy and risk-management controls [5].

The prototype deployment separates web, API, worker, and storage services behind a container network and environment-driven credentials. Production deployment still requires organization-specific identity integration, secret management, encryption, backup, tenant isolation, retention, monitoring, and threat modelling. The architecture diagram is therefore a repository-grounded deployment view, not a production accreditation claim.

### Implementation boundary

Repository inspection confirms implemented foundations for plugin ingestion, evidence versioning, evidence-linked detections, graph synchronization, IOC extraction, case-aware retrieval, assistant endpoints, background jobs, and audit events. Sixteen repository tests passed under the corrected project-root invocation on 14 July 2026. This evidence supports a limited statement that the tested interfaces behaved as encoded in that environment. It does not validate robustness under adversarial inputs, scalability, graph-reconstruction accuracy, probability calibration, user benefit, or deployment security. Those remain evaluation targets.

![Figure 6: Evidence-normalization workflow. Source plugins populate a canonical contract while retaining raw payload references and parser diagnostics.](../figures/fig04_normalization_workflow.png)

![Figure 7: Evidence-correlation pipeline. Candidate generation by keys, time, and scope is distinct from rule, motif, and probability-based relationship scoring.](../figures/fig05_correlation_pipeline.png)

![Figure 8: Knowledge-graph model. Evidence, operational entities, threat intelligence, investigations, cases, and provenance qualifiers use typed relations; dashed relations are defeasible hypotheses.](../figures/fig06_knowledge_graph_model.png)

![Figure 9: Prototype deployment architecture. The service topology reflects the inspected repository; production security hardening remains organization-specific.](../figures/fig09_deployment_architecture.png)

![Figure 10: Execution and decision pipeline. Every recommendation remains linked to evidence and audit records; defensive execution requires authorized analyst approval.](../figures/fig12_execution_pipeline.png)

## Mathematical Formalization

Let the immutable evidence universe be E = {e₁,…,eₙ}. Each evidence item is a tuple containing identity, version, source, event and collection time, typed content, quality attributes, raw reference, and lineage. The lineage relation ≺ is acyclic: eᵢ ≺ eⱼ means that eⱼ was derived from or supersedes eᵢ. Evidence versions are not probabilistic variables by themselves; they are auditable records from which analytical variables are constructed.

The analytical graph is G = (V, A, τᵥ, τₐ, π), where V contains evidence, entity, activity, CTI, investigation, and hypothesis nodes; A contains directed typed edges; τᵥ and τₐ map nodes and edges to types; and π maps each derived node or edge to its provenance set in E. Observed and inferred relations occupy disjoint edge subtypes. A reconstruction R is a connected, temporally consistent subgraph of G together with its evidence citations and missing prerequisites.

To limit dependence inflation, define a grouping function d:E→D that assigns evidence to dependency groups using lineage, shared collection, duplication, or derivation indicators. For hypothesis h and group Dⱼ, a support mass mⱼ is computed from relevance rⱼ, source reliability qⱼ, integrity iⱼ, freshness fⱼ, and a conflict-aware feature transform. Items within one group may refine the group assessment but do not multiply independent support. Classical mass combination is permitted only after this independence check; when high conflict persists, CyberHunter reports conflict and routes the case for adjudication rather than normalizing it away [31], [32].

Context enrichment is a time-indexed mapping C:E×T→X. For evidence e at investigation time t, C(e,t) returns features whose effective intervals and sources are recorded. This prevents future knowledge from leaking into historical evaluation. A risk estimate for asset a and hypothesis h is defined as expected loss rather than a universal severity score: Risk(a,h|E) = P(h|E) × P(impact|a,h,E) × L(a,h), with each probability accompanied by calibration evidence and an abstention policy.

For a candidate actor set A* augmented with unknown u, attribution support computes P(a|X,Q,D,M) for a∈A*∪{u}, where X is the feature matrix, Q contains reliability and freshness, D contains dependency and conflict information, and M contains missingness indicators. A model may be multinomial logistic regression, calibrated gradient boosting, or a Bayesian factor model, but selection must be determined experimentally. The decision layer returns ranked hypotheses only if calibration and coverage conditions hold; otherwise u is preferred. Feature contribution is explanatory, not causal proof.

Reconstruction ranking balances evidence coverage, temporal validity, causal consistency, behavioural alignment, complexity, and conflict. For candidate Rₖ, S(Rₖ)=w₁Cov+w₂Temp+w₃Cause+w₄Beh−w₅Complex−w₆Conflict. The weights must be learned or selected on training scenarios and frozen before holdout evaluation. Reporting the individual terms preserves analyst interpretability and permits ablation. No scalar score converts a hypothesis edge into an observed fact.

**Equation (evidence):** `$e_i=(id_i,v_i,s_i,t_i^{event},t_i^{collect},x_i,q_i,\rho_i,\ell_i)$`

**Equation (graph):** `$G=(V,A,\tau_V,\tau_A,\pi),\quad \pi:A_{derived}\rightarrow 2^E$`

**Equation (fusion):** `$M_h=\mathcal{F}\left(\{m_j(h;r_j,q_j,i_j,f_j)\}_{D_j\in D}\right)$`

**Equation (context):** `$C:E\times T\rightarrow X$`

**Equation (risk):** `$\operatorname{Risk}(a,h\mid E)=P(h\mid E)P(I\mid a,h,E)L(a,h)$`

**Equation (attribution):** `$P(a\mid X,Q,D,M),\quad a\in\mathcal{A}\cup\{u\}$`

**Equation (reconstruction):** `$S(R_k)=w_1\mathrm{Cov}+w_2\mathrm{Temp}+w_3\mathrm{Cause}+w_4\mathrm{Beh}-w_5\mathrm{Complex}-w_6\mathrm{Conflict}$`

![Figure 11: Probabilistic attribution support. Evidence quality, dependence, conflict, and missingness condition a calibrated model that can return a named hypothesis or insufficient evidence.](../figures/fig11_attribution_workflow.png)

## Methodology

The research follows a design-science sequence: problem characterization, requirements derivation, artefact design, prototype implementation, functional verification, controlled analytical evaluation, and analyst-centred assessment. Requirements are grounded in incident-response, evidence-handling, CTI, graph-analysis, uncertainty, and human–AI literature rather than inferred from one product workflow. Each requirement maps to a module, an observable acceptance criterion, and at least one research question.

The first evaluation stage is contract testing. It verifies immutable versions, parser failure behavior, raw-reference preservation, access control, deterministic re-projection, citation completeness, and audit events. Property-based and adversarial tests should cover malformed times, repeated records, parser ambiguity, cyclic lineage attempts, expired CTI, conflicting labels, missing graph nodes, and retrieval across case boundaries. The existing 16-test run is a starting point, not the planned verification campaign.

The second stage evaluates analytical validity using public datasets and controlled scenarios. Dataset artefacts are hashed and described in manifests; transformations are scripted; and train, validation, and test partitions are split by scenario or time to reduce event leakage. Ground truth is represented as event and relation labels with provenance to scenario documentation. Because public datasets vary in realism and labeling granularity, conclusions are reported per dataset before any pooled estimate.

The third stage evaluates the end-to-end system under workload. It measures ingestion throughput, evidence commit latency, graph projection lag, query latency, storage growth, recovery from worker failure, and reproducibility of case outputs. Load is defined by record size, source mixture, entity cardinality, graph density, and concurrent analyst queries, not events per second alone. Resource limits and software versions are frozen in the experiment manifest.

The fourth stage is a counterbalanced analyst study. Participants solve matched investigation tasks with a baseline tool view and with CyberHunter evidence citations, graph alternatives, and uncertainty displays. Condition order is randomized; task difficulty is balanced; and analysts receive identical source data. Primary outcomes are correct supported conclusions and time to defensible disposition. Secondary outcomes include unnecessary pivots, missed counterevidence, calibrated self-confidence, workload, explanation use, and override quality. Institutional ethics approval and informed consent are prerequisites when required.

All stages preserve seeds, configurations, code revision, container images, dataset licenses, exclusion decisions, failed runs, and analysis scripts. Hypotheses, primary metrics, and stopping rules should be preregistered or frozen before holdout execution. Confidence intervals and effect sizes accompany point estimates; null and adverse results remain reportable. This procedure makes the research package auditable even when expected benefits are not observed.

![Figure 12: Reproducible experimental workflow. Frozen artefacts, scenario-based splits, baselines, ablations, calibration assessment, analyst study, and failure logs precede result publication.](../figures/fig10_experimental_workflow.png)

## Experimental Design

### Datasets and scenarios

CICIDS2017 provides labeled benign and attack traffic generated in a controlled environment and is suitable for network-flow detection and correlation studies [38]. UNSW-NB15 supplies a distinct mixture of normal and synthetic attack traffic with labeled flows [39]. DARPA Transparent Computing engagement data provides system-level provenance traces and red-team scenarios suitable for causal reconstruction experiments [40]. None is treated as a complete SOC surrogate. CICIDS2017 and UNSW-NB15 emphasize network behavior; Transparent Computing emphasizes provenance; local synthetic cases are required to exercise CTI lineage, analyst decisions, and conflicting evidence.

A dataset manifest records source URL, license, checksum, retrieval date, original schema, transformations, excluded records, label mapping, and known limitations. Scenario/time splits prevent near-duplicate flows from appearing across partitions. Any synthetic augmentation is labeled and evaluated separately. The study does not infer attribution ground truth from malware family or IP ownership; attribution scenarios require documented, controlled candidate features and an explicit unknown class.

### Baselines and ablations

Detection baselines comprise source-rule output, a correlation baseline using shared indicators and time windows, and a learned classifier appropriate to the selected feature set. Reconstruction baselines comprise chronological event lists, unconstrained k-hop expansion, and a provenance or dependency-graph method implementable from published descriptions. Fusion baselines include maximum source score, naive independent aggregation, and a dependency-aware method. Attribution baselines include uncalibrated multinomial ranking, calibrated ranking, and calibrated ranking with unknown-class abstention.

Ablations remove one design property at a time: raw-lineage links, dependency grouping, freshness, conflict penalties, typed edges, temporal constraints, alternative-path retention, unknown-class abstention, evidence citations, and analyst feedback capture. The full system and ablations use identical splits and candidate-generation budgets. This isolates whether a claimed benefit follows from integration or merely from more retrieved data.

### Metrics and statistical analysis

Detection is reported with precision, recall, F1, area under the precision–recall curve, and false positives per unit time; ROC-AUC is supplementary because rare positives can make it optimistic [36], [37]. Reconstruction is evaluated with edge and node precision/recall, path coverage, temporal-order accuracy, mean reciprocal rank of the documented scenario, and unsupported-edge rate. Provenance completeness measures the fraction of derived claims whose complete source chain can be resolved.

Attribution evaluation uses top-k accuracy only when a supported closed-set label exists, together with log loss, Brier score, expected calibration error, reliability diagrams, selective risk, and coverage at abstention thresholds [35]. Unknown-class cases measure whether the model appropriately declines a named actor. System metrics include latency percentiles, throughput, projection lag, storage growth, and recovery time. Analyst outcomes include correctness, time, workload, self-confidence calibration, and evidence-citation error.

Paired analyst outcomes are analysed with a paired parametric or rank-based test selected after distribution checks, plus confidence intervals and an effect size. Mixed-effects models may account for participant and scenario when sample size supports them. Multiple secondary comparisons use a declared correction. Technical experiments are repeated across seeds or workload replicates; bootstrap intervals are used where analytic assumptions are weak. The analysis plan and exclusions are frozen before testing.

### Procedure and reproducibility

The executable sequence is: freeze code and images; verify checksums; provision isolated services; seed reference data; run contract tests; ingest each training partition; fit or select parameters; freeze thresholds; execute holdout scenarios; export immutable result records; run ablations; conduct workload tests; and, after technical stability, run the analyst study. Every run receives an identifier tied to code revision, configuration, dataset manifest, seeds, host resources, start/end time, and failure log.

An independent checker should recompute a sample of evidence hashes, trace derived relationships to source versions, rerun metric scripts, and verify that manuscript tables are generated from the exported result records. Cells without an executed and checked run remain marked not reported. This prevents manual transcription and distinguishes absence of evidence from a zero-valued measurement.

### Threats to validity

Internal validity may be threatened by label errors, scenario leakage, implementation asymmetry between baselines, and analyst learning effects. Mitigations include manifest audits, scenario/time splits, shared candidate budgets, counterbalancing, and blinded scoring where feasible. Construct validity is threatened if event similarity is treated as causal reconstruction or if closed-set attribution accuracy is treated as real-world attribution. Separate metric families and unknown-class cases address these risks.

External validity is limited by public-dataset age, synthetic traffic, organizational telemetry differences, and participant background. Results must be bounded to the evaluated sources, workloads, and tasks. Conclusion validity is threatened by small analyst samples, multiple metrics, and unstable rare-event estimates; effect sizes, intervals, preregistered primary outcomes, and transparent null results reduce overclaiming. Reproducibility is threatened by dataset access and evolving dependencies; checksums, container tags, lock files, and archived transformations are required.

**Table: Planned dataset roles and limitations**

| Dataset | Primary role | Useful labels | Principal limitation |
| --- | --- | --- | --- |
| CICIDS2017 | Network detection/correlation | Benign and attack traffic/flows | Controlled environment; limited host causality |
| UNSW-NB15 | Cross-dataset network validation | Flow classes and attack categories | Synthetic generation and schema differences |
| DARPA Transparent Computing | Provenance reconstruction | Red-team scenario traces | Large, complex, engagement-specific data |
| Controlled CyberHunter cases | CTI lineage, conflict, decisions | Known derivations and alternatives | Synthetic; must be reported separately |

**Table: Evaluation metrics by claim family**

| Claim family | Primary metrics | Guardrail metric | Unit |
| --- | --- | --- | --- |
| Detection/correlation | Precision, recall, F1, PR-AUC | False positives per time | Alert or event |
| Reconstruction | Edge/node F1, path coverage, MRR | Unsupported-edge rate | Scenario |
| Provenance | Resolvable lineage completeness | Broken-link count | Derived claim |
| Attribution support | Brier, log loss, calibration error | Selective risk and unknown recall | Case |
| System | p50/p95/p99 latency, throughput | Failure recovery and loss | Run |
| Analyst utility | Supported correctness and time | Citation error/workload | Participant-task |

## Results Framework

No analytical, scalability, calibration, or human-subject results are reported in this manuscript. The tables in this section are reporting contracts: values must be populated only from frozen result artefacts after the corresponding procedure has been executed and independently checked. A blank or not-reported cell is not a zero and must not be included in an aggregate.

Technical reporting will first state dataset and split, code revision, configuration, candidate budget, and uncertainty interval. Detection results will separate per-source and pooled performance. Reconstruction results will report both coverage and unsupported-edge rate so a larger graph is not mistaken for a better explanation. Calibration results will pair discrimination metrics with reliability and abstention coverage. System performance will state hardware and concurrency. Analyst results will state participant experience, task order, missing data, primary outcome, effect size, and interval.

The only completed verification presently available is the repository test run: 16 tests passed under the corrected project-root invocation in the recorded local environment. It belongs in an implementation-verification log, not in the efficacy table. No conclusion about the five research questions should be drawn from that count. RQ answers require the planned representation, fusion, reconstruction, attribution, and operational evaluations.

**Table: Result-reporting contract (intentionally unpopulated)**

| Experiment | Primary outcome | Baseline | CyberHunter | Interval / test | Status |
| --- | --- | --- | --- | --- | --- |
| Detection and correlation | PR-AUC / false positives | Not reported | Not reported | Not reported | Protocol defined |
| Graph reconstruction | Path coverage / unsupported edges | Not reported | Not reported | Not reported | Protocol defined |
| Attribution calibration | Brier / selective risk | Not reported | Not reported | Not reported | Protocol defined |
| System workload | p95 latency / throughput | Not reported | Not reported | Not reported | Protocol defined |
| Analyst study | Supported correctness / time | Not reported | Not reported | Not reported | Requires ethics and execution |

## Discussion

CyberHunter's primary design implication is that evidential discipline must precede advanced analytics. Graph search, language-model explanation, and probability estimation can improve an investigation only when their inputs preserve identity, time, integrity, and dependency. This shifts architectural effort toward contracts and provenance. The cost is additional storage, schema governance, and slower ingestion paths; the benefit to be tested is whether later conclusions become more defensible and reproducible.

The framework answers RQ1 provisionally at the design level through a canonical evidence item plus extensible source fields and immutable raw references. The representation avoids a universal event ontology that would erase source semantics, but interoperability still depends on stable entity and action mappings. Evaluation should therefore measure information loss and parser disagreement, not merely schema acceptance.

For RQ2, dependency grouping is more consequential than choosing a sophisticated fusion formula. If copied reports and derived alerts are counted independently, any later belief calculation is mis-specified. Grouping creates its own uncertainty because dependence may be hidden. CyberHunter responds by storing grouping reasons and including sensitivity analyses that remove or merge groups. A high-conflict outcome remains an analytically meaningful result rather than an error to suppress.

For RQ3, ranked subgraphs offer a middle ground between flat timelines and opaque end-to-end models. Typed edges allow observed activity, derived associations, and analyst hypotheses to coexist without becoming equivalent. Alternative retention increases cognitive and computational load; pruning must therefore remain explainable and budgeted. Reconstruction quality cannot be inferred from graph size and must be judged against supported paths, missing prerequisites, and analyst utility.

For RQ4, the explicit unknown outcome changes attribution from forced classification to selective decision support. Calibration and abstention are necessary but insufficient: actor data are non-stationary, strategically deceptive, and affected by collection bias. The proposed feature model should be used to prioritize investigative alternatives. It cannot establish identity, intent, sponsorship, or legal responsibility without evidence and methods beyond the system boundary.

For RQ5, operationalization depends on workflow fit, access control, latency, and the analyst's ability to contest the system. Evidence citations and audit records may improve review while increasing interaction cost. The analyst study must test whether those features reduce unsupported conclusions rather than assume that transparency is automatically useful. Negative findings, rejected hypotheses, and overrides should enter organizational learning without becoming unreviewed training labels.

The architecture also separates claims by maturity. Implemented foundations demonstrate feasibility of the data and service boundaries. Proposed fusion, reconstruction ranking, calibration, and human evaluation remain hypotheses embodied in a design. Publication after implementation should promote claims only when their evidence appears in a versioned result artefact and traceability matrix. This constraint is intentional: a coherent framework can be a research contribution without presenting anticipated effects as observed results.

## Limitations

The present work is an architecture and evaluation-ready prototype package, not a completed efficacy study. The repository has functional tests, but the planned public-dataset, workload, calibration, ablation, and analyst experiments have not been executed. Consequently, the manuscript makes no claim that CyberHunter improves precision, reduces investigation time, reconstructs attacks more accurately, attributes actors correctly, or scales to production volumes.

Canonicalization cannot remove semantic ambiguity. Sensors observe different layers, clocks drift, source schemas evolve, payloads may be incomplete, and adversaries can manipulate telemetry. A raw reference and quality fields make these limitations visible but do not correct them. Dependency grouping may miss covert copying or incorrectly merge independent observations. Fusion outputs must therefore include sensitivity to grouping decisions.

Graph reconstruction is bounded by collection coverage and modelled edge types. An absent edge can mean no activity, no sensor, a parser failure, or aggressive pruning. ATT&CK alignment provides a useful behavioural vocabulary but does not prove that a specific adversary performed an action. Similarly, CTI can be stale, circular, politically contested, or intentionally deceptive. The framework records these conditions but cannot guarantee intelligence truth.

Probabilistic attribution is especially limited by sparse labels, shifting actor practices, shared tools, false flags, and closed-set bias. Even calibrated historical probabilities may not transfer to a new campaign. The unknown class and abstention thresholds reduce forced labels but do not make public attribution safe. Legal, intelligence, geopolitical, and policy review remain outside CyberHunter.

The deployment view is a prototype topology. Production security properties—including tenant isolation, secrets, key rotation, backup, disaster recovery, software-supply-chain controls, privacy impact, and continuous authorization—require separate assurance. The proposed analyst study may also have limited statistical power and external validity if participants or tasks are not representative. All eventual results must state those bounds.

## Future Work

Immediate work is to complete the dependency-group service, conflict-aware fusion API, deterministic graph-snapshot mechanism, ranked reconstruction implementation, and calibrated attribution baseline with unknown-class abstention. Each component should first receive contract, property, adversarial, and failure-recovery tests. The result schema and automated manuscript-table generator should be implemented before holdout experiments begin.

The empirical programme should then execute dataset adapters for CICIDS2017, UNSW-NB15, and Transparent Computing; publish manifests and label mappings; reproduce baselines; and run ablations. A separate scenario suite should introduce duplicated intelligence, clock uncertainty, contradictory evidence, missing sensors, and adversarial CTI so fusion behavior can be examined directly. Workload studies should vary source mixture and graph density, not only event rate.

After technical stability, a preregistered analyst study can examine supported conclusion accuracy, time, counterevidence use, and trust calibration. Longer-term research should investigate privacy-preserving cross-organization evidence exchange, temporal graph models, causal discovery with explicit assumptions, robustness to evidence poisoning, model and prompt version governance, and machine-checkable claim-to-evidence citations. Cross-SOC replication is necessary before general operational recommendations are made.

## Conclusion

CyberHunter specifies an evidence-centric path from heterogeneous security records to reviewable investigation hypotheses. Its contribution is not a new claim for evidence fusion or AI, but a unified operational architecture connecting immutable evidence, structured CTI, dependency-aware fusion, typed graph reconstruction, uncertainty-aware attribution support, and analyst-governed decisions. The design preserves raw references, separates observed from inferred relations, retains alternatives, exposes conflict, and permits an explicit insufficient-evidence outcome.

The accompanying prototype establishes implementable service boundaries and has passed its current functional test suite, but the research questions remain open until the stated experiments are executed. The evaluation protocol, baselines, ablations, metrics, result templates, and traceability artefacts are therefore part of the contribution. They make clear what evidence would be required to move from architectural plausibility to empirical claims. Used with those constraints, CyberHunter provides a rigorous foundation for reproducible, evidence-cited threat hunting research and later venue-specific evaluation.

## References

[1] Alexander Nelson, Sanjay Rekhi, Murugiah Souppaya, Karen Scarfone, “Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile,”, National Institute of Standards and Technology, no. NIST SP 800-61 Rev. 3, 2025, DOI: 10.6028/NIST.SP.800-61r3.

[2] Christopher S. Johnson, Mark L. Badger, David A. Waltermire, Julie Snyder, Clem Skorupka, “Guide to Cyber Threat Information Sharing,”, National Institute of Standards and Technology, no. NIST SP 800-150, 2016, DOI: 10.6028/NIST.SP.800-150.

[3] Karen Kent, Murugiah Souppaya, “Guide to Computer Security Log Management,”, National Institute of Standards and Technology, no. NIST SP 800-92, 2006, DOI: 10.6028/NIST.SP.800-92.

[4] Karen Scarfone, Peter Mell, “Guide to Intrusion Detection and Prevention Systems (IDPS),”, National Institute of Standards and Technology, no. NIST SP 800-94, 2007, DOI: 10.6028/NIST.SP.800-94.

[5] Elham Tabassi, “Artificial Intelligence Risk Management Framework (AI RMF 1.0),”, National Institute of Standards and Technology, no. NIST AI 100-1, 2023, DOI: 10.6028/NIST.AI.100-1.

[6] Karen Kent, Suzanne Chevalier, Tim Grance, Hung Dang, “Guide to Integrating Forensic Techniques into Incident Response,”, National Institute of Standards and Technology, no. NIST SP 800-86, 2006, DOI: 10.6028/NIST.SP.800-86.

[7] Bret Jordan, Rich Piazza, Trey Darley, “STIX Version 2.1,”, OASIS Open, 2021, https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html.

[8] Bret Jordan, Drew Varner, “TAXII Version 2.1,”, OASIS Open, 2021, https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html.

[9] Blake E. Strom, Andy Applebaum, Douglas P. Miller, Kathryn C. Nickels, Adam G. Pennington, Cody B. Thomas, “MITRE ATT&CK: Design and Philosophy,”, The MITRE Corporation, 2020, https://www.mitre.org/news-insights/publication/mitre-attck-design-and-philosophy.

[10] Magnus Westerlund, Roman Danyliw, Wei Pan, “Indicators of Compromise (IoCs) and Their Role in Attack Defence,”, Internet Engineering Task Force, no. RFC 9424, 2023, DOI: 10.17487/RFC9424.

[11] Sergio Caltagirone, Andrew Pendergast, Christopher Betz, “The Diamond Model of Intrusion Analysis,”, Center for Cyber Intelligence Analysis and Threat Research, no. Technical Report ADA586960, 2013, https://apps.dtic.mil/sti/pdfs/ADA586960.pdf.

[12] Wiem Tounsi, Helmi Rais, “A Survey on Technical Threat Intelligence in the Age of Sophisticated Cyber Attacks,”, Computers \& Security, vol. 72, pp. 212–233, 2018, DOI: 10.1016/j.cose.2017.09.001.

[13] Vasileios Mavroeidis, Siri Bromander, “Cyber Threat Intelligence Model: An Evaluation of Taxonomies, Sharing Standards, and Ontologies within Cyber Threat Intelligence,”, 2017 European Intelligence and Security Informatics Conference (EISIC), pp. 91–98, 2017, DOI: 10.1109/EISIC.2017.20.

[14] Andrew Ramsdale, Stavros Shiaeles, Nicholas Kolokotronis, “A Comparative Analysis of Cyber-Threat Intelligence Sources, Formats and Languages,”, Electronics, vol. 9, no. 5, pp. 824, 2020, DOI: 10.3390/electronics9050824.

[15] Cynthia Wagner, Alexandre Dulaunoy, Gerard Wagener, Andras Iklody, “MISP: The Design and Implementation of a Collaborative Threat Intelligence Sharing Platform,”, Proceedings of the 2016 ACM Workshop on Information Sharing and Collaborative Security, pp. 49–56, 2016, DOI: 10.1145/2994539.2994542.

[16] Ghaith Husari, Ehab Al-Shaer, Mohiuddin Ahmed, Bill Chu, Xi Niu, “TTPDrill: Automatic and Accurate Extraction of Threat Actions from Unstructured Text of CTI Sources,”, Proceedings of the 33rd Annual Computer Security Applications Conference, pp. 103–115, 2017, DOI: 10.1145/3134600.3134646.

[17] Kiavash Satvat, Rigel Gjomemo, V. N. Venkatakrishnan, “EXTRACTOR: Extracting Attack Behavior from Threat Reports,”, 2021 IEEE European Symposium on Security and Privacy (EuroS\&P), pp. 598–615, 2021, DOI: 10.1109/EuroSP51992.2021.00046.

[18] Sadegh M. Milajerdi, Rigel Gjomemo, Birhanu Eshete, R. Sekar, V. N. Venkatakrishnan, “HOLMES: Real-Time APT Detection through Correlation of Suspicious Information Flows,”, 2019 IEEE Symposium on Security and Privacy, pp. 1137–1152, 2019, DOI: 10.1109/SP.2019.00026.

[19] Sadegh M. Milajerdi, Birhanu Eshete, Rigel Gjomemo, V. N. Venkatakrishnan, “POIROT: Aligning Attack Behavior with Kernel Audit Records for Cyber Threat Hunting,”, Proceedings of the 2019 ACM SIGSAC Conference on Computer and Communications Security, pp. 1795–1812, 2019, DOI: 10.1145/3319535.3363217.

[20] Wajih Ul Hassan, Shengjian Guo, Ding Li, Zhengzhang Chen, Kangkook Jee, Zhichun Li, Adam Bates, “NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage,”, Network and Distributed System Security Symposium, 2019, DOI: 10.14722/ndss.2019.23349.

[21] Xueyuan Han, Thomas Pasquier, Adam Bates, James Mickens, Margo Seltzer, “UNICORN: Runtime Provenance-Based Detector for Advanced Persistent Threats,”, Network and Distributed System Security Symposium, 2020, DOI: 10.14722/ndss.2020.24046.

[22] Peng Gao, Xusheng Xiao, Zhichun Li, Fengyuan Xu, Sanjeev R. Kulkarni, Prateek Mittal, “AIQL: Enabling Efficient Attack Investigation from System Monitoring Data,”, 2018 USENIX Annual Technical Conference, pp. 113–126, 2018, https://www.usenix.org/conference/atc18/presentation/gao.

[23] Peng Gao, Xusheng Xiao, Ding Li, Zhichun Li, Kangkook Jee, Zhenyu Wu, Chung Hwan Kim, Sanjeev R. Kulkarni, Prateek Mittal, “SAQL: A Stream-Based Query System for Real-Time Abnormal System Behavior Detection,”, 27th USENIX Security Symposium, pp. 639–656, 2018, https://www.usenix.org/conference/usenixsecurity18/presentation/gao-peng.

[24] Samuel T. King, Peter M. Chen, “Backtracking Intrusions,”, Proceedings of the Nineteenth ACM Symposium on Operating Systems Principles, pp. 223–236, 2003, DOI: 10.1145/945445.945467.

[25] Adam Bates, Dave Jing Tian, Kevin R. B. Butler, Thomas Moyer, “Trustworthy Whole-System Provenance for the Linux Kernel,”, 24th USENIX Security Symposium, pp. 319–334, 2015, https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/bates.

[26] Harjinder Singh Lallie, Kurt Debattista, Jay Bal, “A Review of Attack Graph and Attack Tree Visual Syntax in Cyber Security,”, Computer Science Review, vol. 35, pp. 100219, 2020, DOI: 10.1016/j.cosrev.2019.100219.

[27] Xinming Ou, Wayne F. Boyer, Miles A. McQueen, “A Scalable Approach to Attack Graph Generation,”, Proceedings of the 13th ACM Conference on Computer and Communications Security, pp. 336–345, 2006, DOI: 10.1145/1180405.1180446.

[28] Nayot Poolsappasit, Rinku Dewri, Indrajit Ray, “Dynamic Security Risk Management Using Bayesian Attack Graphs,”, IEEE Transactions on Dependable and Secure Computing, vol. 9, no. 1, pp. 61–74, 2012, DOI: 10.1109/TDSC.2011.34.

[29] Martin Husak, Jana Komarkova, Elias Bou-Harb, Pavel Celeda, “Survey of Attack Projection, Prediction, and Forecasting in Cyber Security,”, IEEE Communications Surveys \& Tutorials, vol. 21, no. 1, pp. 640–660, 2019, DOI: 10.1109/COMST.2018.2871866.

[30] Jeffrey Undercoffer, Anupam Joshi, John Pinkston, “Modeling Computer Attacks: An Ontology for Intrusion Detection,”, Recent Advances in Intrusion Detection, vol. 2820, pp. 113–135, 2003, DOI: 10.1007/978-3-540-45248-5_7.

[31] Arthur P. Dempster, “Upper and Lower Probabilities Induced by a Multivalued Mapping,”, The Annals of Mathematical Statistics, vol. 38, no. 2, pp. 325–339, 1967, DOI: 10.1214/aoms/1177698950.

[32] Glenn Shafer, “A Mathematical Theory of Evidence,”, Princeton University Press, 1976, https://press.princeton.edu/books/hardcover/9780691100425/a-mathematical-theory-of-evidence.

[33] Mica R. Endsley, “Toward a Theory of Situation Awareness in Dynamic Systems,”, Human Factors, vol. 37, no. 1, pp. 32–64, 1995, DOI: 10.1518/001872095779049543.

[34] Saleema Amershi, Dan Weld, Mihaela Vorvoreanu, Adam Fourney, Besmira Nushi, Penny Collisson, Jina Suh, Shamsi Iqbal, Paul N. Bennett, Kori Inkpen, Jaime Teevan, Ruth Kikin-Gil, Eric Horvitz, “Guidelines for Human-AI Interaction,”, Proceedings of the 2019 CHI Conference on Human Factors in Computing Systems, pp. 1–13, 2019, DOI: 10.1145/3290605.3300233.

[35] Glenn W. Brier, “Verification of Forecasts Expressed in Terms of Probability,”, Monthly Weather Review, vol. 78, no. 1, pp. 1–3, 1950, DOI: 10.1175/1520-0493(1950)078<0001:VOFEIT>2.0.CO;2.

[36] Tom Fawcett, “An Introduction to ROC Analysis,”, Pattern Recognition Letters, vol. 27, no. 8, pp. 861–874, 2006, DOI: 10.1016/j.patrec.2005.10.010.

[37] Takaya Saito, Marc Rehmsmeier, “The Precision-Recall Plot Is More Informative than the ROC Plot When Evaluating Binary Classifiers on Imbalanced Datasets,”, PLOS ONE, vol. 10, no. 3, pp. e0118432, 2015, DOI: 10.1371/journal.pone.0118432.

[38] Iman Sharafaldin, Arash Habibi Lashkari, Ali A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,”, Proceedings of the 4th International Conference on Information Systems Security and Privacy, pp. 108–116, 2018, DOI: 10.5220/0006639801080116.

[39] Nour Moustafa, Jill Slay, “UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems,”, 2015 Military Communications and Information Systems Conference, pp. 1–6, 2015, DOI: 10.1109/MilCIS.2015.7348942.

[40] {Defense Advanced Research Projects Agency}, “Transparent Computing Program and Engagement Data,”, 2019, https://www.darpa.mil/research/programs/transparent-computing.
