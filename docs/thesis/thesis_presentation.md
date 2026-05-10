# Autonomous AI-Driven Proof-of-Concept Generation for Known CVEs

**A Multi-Agent Security Research Pipeline**

*Final Thesis Presentation*

---

# The Problem: CVE Exploitation is Painfully Manual

Every year, thousands of CVEs are published — but a CVE ID alone tells you almost nothing about *how dangerous it actually is*.

Security researchers, penetration testers, and red teams must:
- Manually hunt down vulnerability details across scattered sources
- Spin up a vulnerable target environment from scratch
- Write, test, and iterate on exploit code over hours or days
- Validate and document findings into a professional report

**This process takes days per vulnerability — and most organizations simply can't keep up.**

---

# The Gap: From Disclosure to Verified Exploit

Between a CVE disclosure and a working, validated Proof of Concept, there is a large manual gap:

- Patch diffs must be reverse-engineered to understand *what* was fixed
- Vulnerable environments are tedious to configure correctly
- Exploit techniques vary wildly across vulnerability classes
- Validation requires distinguishing real exploitation from false positives

**The question: Can an AI system close this gap autonomously?**

---

# What is a CVE?

A **CVE (Common Vulnerabilities and Exposures)** is a standardized identifier for a publicly disclosed security vulnerability in software.

Each CVE entry includes:
- A unique ID (e.g., `CVE-2022-22947`)
- Affected software and versions
- A severity score (CVSS)
- References to patches, advisories, and PoC code

**A CVE does not include a working exploit.** That is what our system generates.

---

# Our Demo CVE: CVE-2022-22947

**Spring Cloud Gateway — Expression Injection → Remote Code Execution**

Spring Cloud Gateway is a reverse proxy that sits in front of microservices and routes incoming traffic. Think of it as a smart traffic controller. It has an admin interface for managing routing rules on the fly.

The vulnerability: route rules were processed by a powerful embedded expression evaluator called SpEL. An attacker could **slip a malicious expression into a route definition** through an unauthenticated API call. The moment the gateway refreshed its routes, that expression executed directly on the server.

**Remote Code Execution (RCE)** means the attacker can now run *any* system command on that machine — read private files, install backdoors, steal credentials, or use the server as a launchpad to attack the internal network.

**CVSS Score: 10.0 (Critical)** — No authentication required. Any network-accessible attacker could own the server in two HTTP requests.

---

# Our Solution: An Autonomous PoC Generation Pipeline

We built a **multi-agent AI pipeline** powered by **Claude Sonnet 4.6** that takes a CVE ID as input and autonomously produces a validated, professional Proof-of-Concept report.

**What it does:**
- Gathers vulnerability intelligence from NVD, GitHub, and security references
- Analyzes patch diffs and source code to understand the vulnerability deeply
- Spins up an isolated, vulnerable target environment in Docker
- Iteratively generates, executes, and refines exploit code using an AI agent
- Validates success through isolated container execution and LLM reasoning
- Produces a full penetration-testing-style report

**Input:** A CVE ID.
**Output:** A validated exploit and professional report — fully autonomously.

---

# System Architecture: The Full Pipeline

The system is composed of **six specialized agents**, coordinated by a central orchestrator over an asynchronous message bus.

Data flows through the pipeline:

**CVE ID → Scraper → Analyzer → Environment Builder → Exploit Generator → Validator → Reporter → Final Report**

Each agent is independently deployable and communicates exclusively through typed messages — making the system modular, observable, and fault-tolerant.

A **PostgreSQL database** persists all results. A **Redis Streams** message bus decouples every agent interaction. The **Orchestrator** drives the state machine that governs the entire workflow.

---

# The Orchestrator, Communication & Persistence

**The Orchestrator** is the central workflow coordinator — a state machine that drives the pipeline from phase to phase.

States: `scraping → analyzing → provisioning → generating → validating → reporting → completed`

It handles:
- **Phase sequencing** — triggering each agent in order
- **Watchdogs** — per-phase timeouts that catch stalled agents
- **Feedback loops** — on validation failure, it feeds session summaries back to the Generator for up to 3 refinement iterations
- **Early exit** — if the target environment is unreachable (infrastructure issue, not exploit fault), it bypasses refinement and reports the real reason

**Communication Backbone:**
- **Redis Streams** — async message bus; every agent sends and receives typed messages; no direct coupling between agents
- **Agent Registry** — tracks live agents and their capabilities; the orchestrator looks up agents by capability, not by hardcoded name

**PostgreSQL** persists every CVE, exploit attempt, validation result, and report for audit and analysis.

---

# Stage 1: The Scraper Agent

The Scraper Agent is the pipeline's intelligence gatherer — it assembles everything the downstream agents need to understand the vulnerability.

**Three data sources, fetched concurrently:**

- **NVD Metadata** — CVSS score, affected versions, description, CWE classification
- **Patch Diffs** — GitHub commit diffs showing exactly what lines were changed to fix the bug. Source code of the vulnerable version is extracted from the parent commit.
- **Security References** — Up to 5 reference URLs (exploit writeups, advisories, PoC repositories), with content extraction focused on attack steps and payload examples

**Smart filtering:** Binary files, test files, and lock files are skipped. Per-diff size is capped at 20KB to stay within LLM context limits.

**Output:** A rich, structured vulnerability data object passed to the Analyzer.

---

# Stage 2: The Analyzer Agent — Evidence Gathering

The Analyzer Agent is the system's reasoning engine. It transforms raw scraped data into a structured, actionable analysis of the vulnerability.

**Six concurrent sub-analyzers run in parallel:**

| Sub-Analyzer | What it Extracts |
|---|---|
| CVE Entity Extraction | Attack vector, root cause, impact, vulnerable component |
| Patch Diff Analysis | What was fixed, exploit primitives, CWE inference |
| Taint Flow Analysis | AST-based source-to-sink data flow tracing |
| Vulnerability Localization | Ranks suspect functions by confidence score |
| Reference Content Analysis | PoC payloads, endpoints, attack steps from writeups |
| Framework Detection | Spring, Django, Rails, Express, and more |

All six outputs feed into a **single LLM synthesis call**.

---

# Stage 2: The Analyzer Agent — Taint Flow & Vulnerability Localization

**Taint Flow Analysis** works at the source code level. It parses the vulnerable file into an Abstract Syntax Tree, then traces data from *sources* — user-controlled inputs like HTTP parameters, headers, or cookies — through assignments and function calls, all the way to *sinks*: dangerous operations like `eval()`, SQL query execution, or file writes. If an uninterrupted path exists from source to sink with no sanitization, the vulnerability is confirmed as exploitable by input the attacker controls.

**Vulnerability Localization** solves a different problem: patch diffs can contain dozens of functions — which ones actually matter? The analyzer builds a compact structural map of all functions in the affected files, then asks the LLM to *rank* each function by how likely it is to be on the exploitable code path, assigning a confidence score and a justification to each. The top-ranked functions become the focused target for taint analysis and, later, for the exploit agent's reconnaissance. This avoids drowning downstream agents in irrelevant code.

---

# Stage 2: The Analyzer Agent — LLM Synthesis

After all six sub-analyzers complete, a single LLM call receives their combined outputs and synthesizes a unified `AnalysisResult`.

The LLM's job here is **not to speculate** — it is given concrete evidence (a ranked list of suspect functions, confirmed taint paths, extracted PoC payloads, patch patterns) and asked to produce a structured, actionable summary: what type of vulnerability is this, what is the exact attack path, which endpoint and parameter does the attacker target, what should the payload look like, and are multiple steps required?

**For CVE-2022-22947**, the result correctly identifies:
- Root cause: SpEL evaluation of user-controlled route filter predicates
- Attack steps: route registration → refresh trigger → payload execution
- Entry point: `/actuator/gateway/routes/{id}` management endpoint

This structured result drives every downstream agent.

---

# Stage 3: The Environment Builder — Strategy Cascade

The Environment Builder solves one of the hardest parts of the pipeline: **automatically spinning up a running, exploitable target** for each CVE.

**Strategy Cascade — tries each in order until one succeeds:**

| Strategy | Description |
|---|---|
| Vulhub | Pre-built vulnerable app library (curated Docker images) |
| Registry Image | Pull a known vulnerable image from Docker Hub |
| LLM Synthesis | Generate a docker-compose from CVE analysis + patch diffs |

**LLM Synthesis** is the most ambitious path: given the `AnalysisResult` and the vulnerable version extracted from the patch diff, the LLM constructs a complete `docker-compose.yml` from scratch — a fully runnable container definition that Docker can start immediately. It reasons about what base image to use, which environment variables to set, how to initialize the database, which ports to expose, and how to pin the exact vulnerable version. The result is verified by the probe before being handed off.

---

# Stage 3: The Environment Builder — Closed-Loop Probe

After each deploy attempt, a **Probe Runner** — a small Python container on the same Docker network — validates the environment from the inside:

1. **Reachability** — TCP connection confirmed to service:port
2. **Version Match** — HTTP response or `docker exec` output matches expected vulnerable version
3. **Surface Endpoint** — The CVE-relevant endpoint returns a baseline response
4. **Diagnostics** — Container logs collected if probe fails

If the probe fails, the system **diagnoses the failure** and retries with LLM-suggested fixes — up to 3 repair attempts before escalating to the next strategy.

**The Exploit Generator only receives the Environment Handle once readiness is fully confirmed** — preventing the agent from wasting its budget on a broken target.

---

# Stage 4: The Exploit Generator — The Agentic Loop

The Exploit Generator is the core of the system. A **multi-turn AI agent** is placed inside Docker with direct access to the live target. It is given the full `AnalysisResult`, the target URL, and a dynamic turn budget scaled to the complexity of the vulnerability.

**The agent acts like a human pentester with a terminal:**
- Sends real HTTP requests to the live target and reads the responses
- Reads and writes files inside its container
- Executes shell commands to inspect the environment
- Performs mandatory pre-exploitation reconnaissance: reads target logs and fetches the NVD advisory before attempting anything

The agent iterates within a single session — generating a payload, observing what happens, and refining its approach based on actual server behavior.

**For CVE-2022-22947**, the agent registers a SpEL payload to `/actuator/gateway/routes/poc`, calls `/actuator/gateway/refresh`, then observes the `id` command output in the response — confirming RCE in a few turns.

---

# Stage 4: The Exploit Generator — Outer Loop (Refinement)

When a session fails, the **Outer Loop** doesn't retry blindly. It learns from what happened.

**Three components analyze the failure before the next session begins:**

- **Failure Analyzer** — Classifies the failure: `connection_error`, `logic_error`, `partial_success`, `infrastructure_issue`, `authentication_required`, etc.
- **Technique Tracker** — Records which payloads, approaches, and bypass strategies were already attempted
- **Feedback Prompt Builder** — Synthesizes a structured "agentic seed" briefing for the next session: what was tried, what evidence was found, what to try next

The term "seeding" is deliberate: the next agent session does not start from zero. It starts with a written briefing — produced by analyzing the previous session's failure — that tells it exactly what approaches are exhausted, what partial evidence was found, and what direction to pursue. **The next session is seeded with this briefing.** A technique blacklist prevents the agent from repeating dead ends.

**Django SQLi example:** After 3 validation failures, the agent read the Django debug traceback, found the view source code, identified the `order_by` parameter, crafted a correct MySQL `updatexml()` error-based payload, and confirmed on the 4th attempt.

---

# Stage 5: The Validator Agent

The Validator Agent answers a deceptively hard question: **did the exploit actually work?**

The exploit code runs inside a fresh, isolated container on the workflow network — fully separated from the generation environment. The validator collects everything the exploit produces: standard output, standard error, exit code, and the full record of HTTP responses sent and received.

All of this is handed to an **LLM validator** with full CVE context. The LLM's job is to reason about whether the collected evidence actually demonstrates exploitation — not just that the exploit ran without crashing, but that the vulnerability was genuinely triggered. For an RCE, it looks for command output in the response. For SQLi, it looks for data leakage patterns. For SSRF, it looks for outbound connection evidence. The LLM also extracts *why* it believes the attempt succeeded or failed, and suggests what the next session should try differently — feeding directly into the outer refinement loop.

**Honest outcomes:** The system distinguishes `EXPLOITED`, `PARTIALLY EXPLOITED`, `INCONCLUSIVE` (infrastructure issue), and `NOT EXPLOITED` — never conflating a broken target with a failed exploit.

---

# Stage 6: The Reporter Agent — Final Report & Cost

The Reporter Agent transforms raw pipeline outputs into a **professional penetration-testing report**.

**Report sections:**
- Executive Summary — outcome, severity, remediation urgency
- Vulnerability Profile — CVE details, affected versions, CWE
- Attack Surface Analysis — entry points, vulnerable parameters, exploitable functions
- Exploitation Narrative — generation method, refinement timeline, full agentic session logs
- Exploit Artifact — complete, runnable source code with usage instructions
- Environment Provisioning — setup strategy and readiness proof
- Validation Evidence — LLM reasoning and execution output
- Remediation Guidance — patch recommendations and detection indicators

**Output formats:** Markdown report, JSON metadata, and a database record for queryable audit history.

**For CVE-2022-22947 — total cost of one full autonomous pipeline run: $0.58 USD**

This includes every LLM API call across the entire pipeline: scraping, analysis, environment synthesis, exploit generation (all loops), validation, and reporting. A professional penetration tester performing the same work manually — researching the CVE, configuring the environment, writing and iterating on the exploit, and writing the report — would typically spend several hours. At any reasonable hourly rate, $0.58 is orders of magnitude cheaper.

---

# Evaluation: 8 CVEs, 8 Confirmed Exploits

We evaluated the system against 8 real-world CVEs spanning diverse technologies and vulnerability classes.

| CVE | Application | Technique | Result |
|---|---|---|---|
| CVE-2019-5418 | Ruby on Rails | Path Traversal → LFI | ✅ |
| CVE-2021-25646 | Apache Druid | JS Code Injection → RCE | ✅ |
| CVE-2022-22947 | Spring Cloud Gateway | SpEL Injection → RCE | ✅ |
| CVE-2021-41773 | Apache httpd 2.4.49 | mod_cgi Path Traversal → RCE | ✅ |
| CVE-2017-12615 | Apache Tomcat | File Upload (JSP) → RCE | ✅ |
| CVE-2021-35042 | Django 3.2.4 | SQL Injection (error-based) | ✅ |
| CVE-2017-5638 | Apache Struts2 | OGNL Injection → RCE | ✅ |
| CVE-2016-4437 | Apache Shiro | Java Deserialization → RCE | ✅ |

**8 out of 8 confirmed.** Across 5 technology stacks and 7 distinct vulnerability classes.

---

# Evaluation: Diversity in Technique and Complexity

The evaluation was designed to stress-test every part of the pipeline across a wide range of scenarios.

**Exploitation complexity spectrum:**
- **Single-request RCE** — Apache Struts (confirmed in 1 agent turn)
- **Multi-step with file write** — Apache Tomcat (upload JSP webshell, then execute via HTTP)
- **Connection-reset bypass** — Apache Struts agent used raw sockets to work around a TCP reset defense
- **Blind/error-based extraction** — Django SQLi (data inferred entirely from MySQL error messages)

**Feedback loop in action:** Django required 3 validation-retry cycles over 3,300 seconds. The agent read the view source from a Django debug traceback, identified the vulnerable `order_by` parameter, and crafted a correct `updatexml()` payload on the 4th attempt.

**Agent turns ranged from 1 (Struts) to 29 (Django retry)** — the dynamic budget adapts to complexity.

---

# Evaluation: Provisioning Strategy Coverage

The environment builder's strategy cascade was exercised across multiple paths in the evaluation:

| Strategy | CVEs |
|---|---|
| Vulhub (pre-built images) | Struts, httpd, Tomcat, Shiro |
| Override (user-supplied compose) | Django |
| LLM Synthesis (generated from scratch) | Rails, Druid, Spring Cloud Gateway |

The **LLM Synthesis** path demonstrates the system's ability to construct a working environment from scratch — using only CVE analysis and patch diff context — verified by the probe before the exploit agent ever touches the target.

---

# Conclusion & Limitations

We built an autonomous, end-to-end pipeline that:

- **Closes the disclosure-to-exploit gap** — from CVE ID to validated PoC without human intervention
- **Adapts to failure** — iterative refinement with structured learning across sessions
- **Spans diverse vulnerability classes** — 7 distinct techniques confirmed across 5 technology stacks
- **Produces professional output** — not just a script, but a complete penetration-testing report
- **Runs at scale** — $0.58 per CVE for a full autonomous run

**Limitations and future directions:**

Improving the **system prompts** of every agent would have the single largest impact on accuracy. The agents currently lack deep domain knowledge for many vulnerability classes and target environments — more specialized prompting and few-shot examples tailored to each CVE type would significantly reduce failed attempts.

The **LLM environment builder** is a fundamental challenge. Real-world vulnerable applications have highly specific requirements: precise database schemas and seed data, exact initialization scripts, specific environment variables scattered across documentation, multi-container networking, and version pinning that isn't documented anywhere near the CVE. The LLM must infer all of this from a patch diff and a description — and frequently gets critical details wrong. The probe system detects failure, but the repair loop has limited visibility into *why* a container failed to start or behave correctly.

Finally, adding a dedicated **web-browsing agent** — one that searches documentation, vendor advisories, and security blogs the way a human pentester would — would substantially close the knowledge gap for uncommon targets and complex vulnerability chains.
