# Thesis Progress Presentation — Content Brief
## AI-Powered Proof-of-Concept Exploit Generator
### For use with Gamma presentation generator

---

## META INFORMATION (Extract from Previous Presentation)
- Extract team member names, supervisor, course/thesis code, university branding from the PDF
- Presentation title: **"Autonomous CVE Exploitation: Progress Update"** (or similar — match prior style)
- Approximate total runtime: **20 minutes** (no questions)
- Tone: confident, technical but accessible, story-driven

---

## SLIDE SECTION 1: WHAT WE'RE BUILDING — THE ONE-MINUTE PITCH

**Headline:** *Finding a vulnerability is the easy part.*

Security teams don't lack vulnerability scanners. They lack answers. When a CVE drops, the real question is never "does this vulnerability exist?" — it's "**can someone actually exploit this right now, against our system, in the real world?**" That gap — between a known CVE and a working exploit — is what our system closes.

Given a CVE identifier, our system:
1. **Scrapes** structured data about the vulnerability (NVD, GitHub advisories, source code)
2. **Analyzes** it to understand the attack surface, root cause, and exploitable entry points
3. **Generates** a working exploit using an autonomous AI agent — iteratively, with tool use
4. **Executes** that exploit inside a live, isolated Docker sandbox against a real target
5. **Validates** whether it actually worked — and why
6. **Reports** the findings in a structured security report

We are not finding vulnerabilities. We are proving they can be weaponised — automatically.

---

## SLIDE SECTION 2: SYSTEM ARCHITECTURE OVERVIEW

**Headline:** *A pipeline of specialised agents, each with a job to do.*

The system is a **multi-agent pipeline** orchestrated by a central state machine. Think of it as an assembly line where each station is an AI agent with a specific expertise.

```
CVE ID → Scraper → Analyzer → Generator → Validator → Reporter
                                   ↑               ↓
                              [Feedback Loop — the new bit]
```

Under the hood, agents communicate **asynchronously via Redis message streams** — they don't call each other directly, they post messages to a shared bus. A central **Orchestrator** manages the workflow state, routes messages, handles retries, and decides what happens when something goes wrong.

Key properties of this architecture:
- **Decoupled**: each agent can be developed, scaled, and replaced independently
- **Observable**: every message, state transition, and agent heartbeat is logged
- **Resilient**: the state machine handles failures gracefully and can report partial results even when the exploit doesn't land

---

## SLIDE SECTION 3: WHERE WE LEFT OFF — LAST SEMESTER'S SYSTEM

**Headline:** *Good foundation. Real gaps.*

When we last presented, the pipeline was end-to-end functional — CVE in, report out. But three things were either missing or primitive:

### 3a. The Validator Was Rule-Based (Keyword Matching)
The validator executed the exploit in Docker and then literally looked for strings like "EXPLOITED" or "SUCCESS" in the output. This is fragile. An exploit can print a success message even when nothing worked. Worse, it cannot distinguish between:
- Real evidence (an `/etc/passwd` file being read, a database returning its version string)
- Self-reported success (the exploit script printing "Attack succeeded!" to stdout)

**The result**: false positives that said the exploit worked when it didn't, and false negatives that said it failed when the target actually responded with exploitable data.

### 3b. The Exploit Agent Had No Memory Between Attempts
When an exploit failed, the generator would just try again — from scratch, with no knowledge of what had already been attempted or why it failed. Every iteration was stateless. This meant:
- Repeated attempts with the same techniques
- No progressive learning within a session
- The agent could get stuck in loops without knowing it was looping

### 3c. The Analyzer Had No Source Code Understanding
The analyzer could read CVE descriptions and infer attack vectors — but only from text. It had no way to look at the vulnerable codebase and pinpoint *where exactly in the code* the vulnerability lives. This limited the quality of guidance it could give the exploit generator.

---

## SLIDE SECTION 4: THE ADDITIONS — WHAT WE BUILT THIS SEMESTER

### 4a. VFFinder Integration in the Analyzer (Brief)

*(Note to presenter: this was partially covered previously — keep this slide concise)*

We integrated **VFFinder**, a tool that performs entity-based matching between CVE descriptions and source code. The analyzer now:
1. Asks an LLM to extract CVE entities: the attack vector, root cause, impact, affected components
2. Asks an LLM to extract code entities: function signatures, dangerous API calls, validation gaps
3. Matches these entity sets using similarity scoring to identify the specific vulnerable function

The output is a high-confidence, function-level analysis: *"The vulnerability is in `render_file()` at line 84 — it takes the `Accept` header as input and passes it unsanitised to a file path resolver."* That is significantly more useful to an exploit agent than *"there might be a path traversal somewhere in the file handler."*

**Remaining limitation**: Multi-file analysis is still not functional — VFFinder currently works on single files only, which limits its usefulness for vulnerabilities that span multiple modules.

---

### 4b. THE FEEDBACK LOOP — Teaching the Agent to Learn From Failure

**Headline:** *The inner loop thinks. The outer loop reflects.*

This is the centrepiece of this semester's work. The exploit generator now operates in **two nested loops**, each with a distinct responsibility.

#### The Inner Loop — Agentic Exploitation Session

The agent has a genuine conversation with the LLM across multiple turns, with **real tool use**. In each session, it can:

| Tool | What it does |
|------|-------------|
| `http_request` | Send HTTP requests to the target, get status codes, headers, response timing |
| `run_command` | Execute shell commands (curl, nmap, grep) in its workspace container |
| `test_exploit` | Run Python code to test payloads locally before firing at the target |
| `write_file` | Create payload files (e.g., for file upload exploits) |
| `lookup_exploit_technique` | Query an internal knowledge base of exploit techniques |
| `enumerate_routes` | Discover web endpoints on the target, following HTML links |
| `submit_exploit` | Signal that the session is complete and submit the final exploit |

This is not the LLM guessing payloads in one shot. It's the LLM *reasoning*, *probing*, *observing*, and *refining* — the same workflow a human pentester would follow, just compressed into a structured conversation.

At the end of each session, the agent produces a **Session Summary** — a structured record of:
- What was discovered about the target (environment facts, server behaviour, endpoints)
- Which techniques were attempted and with what payloads
- What the server actually responded with
- What the best exploit attempt looked like and whether it worked
- Hypotheses that were tested and their outcomes

This summary is not discarded. It becomes the input to the outer loop.

#### The Outer Loop — Reflection and Redirection

When the inner loop exhausts its attempts or hits a plateau, the outer loop takes over. Three components work in sequence:

**1. Failure Analyzer**
Examines the session summary and the execution output to categorise exactly why it failed. Not just "it didn't work" — but *specifically*:
- Was it a Python syntax error in the exploit script?
- Did the target return a 403 (WAF blocking the payload)?
- Did the exploit connect but trigger the wrong behaviour?
- Was there a partial success — evidence that the right parameter was found but the payload format was wrong?

Crucially, the Failure Analyzer also identifies **target-produced evidence** — if the server returned a fragment of `/etc/passwd`, or a database version string, even inside an error message, that's a signal worth preserving. Partial successes are not treated as failures; they are treated as progress.

**2. Technique Tracker**
Maintains a granular record of what has been tried across *all* previous iterations — not just the current session. It detects the technique category of each attempt (e.g., for path traversal: Accept header injection, query parameter traversal, URL encoding bypass, Unicode bypass, PHP wrapper) and ensures the next iteration explores something genuinely new. Without this, the agent would cycle through the same payloads indefinitely.

**3. Feedback Prompt Builder**
Takes the failure analysis and the technique history and constructs a targeted prompt for the next inner loop session. This is not generic encouragement — it's specific redirection:
- *"Your previous attempt used Accept header injection and got a 403. The WAF appears to be blocking this vector. Try URL-encoded traversal sequences through the query parameter instead. Here is the relevant technique: ..."*
- *"Your exploit threw a Python ImportError on line 12. Here is the traceback: ... Fix this and focus your next attempt on ..."*

The outer loop iterates until either success is confirmed, the technique space is exhausted, or the maximum attempt budget is reached.

---

### 4c. THE TWO-TIER ARCHITECTURE — Why It Works

**Headline:** *When one approach hits a wall, the system knows to try a different door.*

The inner loop is powerful but has a natural failure mode: the LLM can become locally fixated on an approach that isn't working. The outer loop is the circuit breaker — it forces perspective.

The key insight is **session summarisation as a compression mechanism**. A raw agentic session might involve 30 tool calls and thousands of tokens of context. That can't be passed forward verbatim. Instead, the Session Summary extracts the *semantically meaningful* content: what was learned, what was tried, what the environment looks like, what the best lead is. The next inner loop session starts with this rich but compact context, not from zero.

This mirrors how a real pentester works during a longer engagement: you don't replay every command from yesterday — you brief yourself on the state of play and continue.

Additionally, there is a **fallback mechanism** at Tier 2 level: if the agentic generator fails entirely (model unavailable, environment error), the system falls back to a suite of **specialised one-shot generators** — dedicated LLM-driven generators for SQLi, XSS, RCE, Path Traversal, SSRF, Deserialization, and Auth Bypass. These are less powerful but ensure the pipeline never stalls completely.

---

### 4d. THE ENHANCED VALIDATOR — From Keywords to Judgement

**Headline:** *The validator now asks: "Does this output actually prove exploitation?"*

The new validator replaces keyword matching with **LLM-driven analysis**. After executing the exploit in a Docker sandbox (with resource limits, network isolation to the target only), the validator feeds the full execution output — stdout, stderr, exit code, timing data — to an LLM and asks it to reason about what happened. The validator sees every HTTP response the exploit makes, even if the exploit code never prints it.

The LLM is trained to distinguish evidence quality:

**High-confidence evidence (target-produced data):**
- Lines from `/etc/passwd` with the `uid=, gid=` format
- Database version strings
- Output of commands like `id` or `whoami`
- Cloud metadata endpoint responses (AWS, GCP metadata)

**Lower-confidence evidence (self-reported):**
- Script-generated success messages ("EXPLOITED", "SUCCESS")
- Assertions made by the exploit code itself rather than the target

**Anti-patterns the validator is trained to reject:**
- Ruby on Rails error pages (which contain path info but are not exploitation)
- Environment variables printed by the exploit script itself
- Connection timeout errors being miscategorised as success

#### Dimensional Scoring

Validation is not binary (worked / didn't work). The system tracks **five independent dimensions** of exploit quality, each scored 0.0–1.0:

| Dimension | What it measures |
|-----------|-----------------|
| `correct_attack_surface` | Did the exploit target the right parameter or endpoint? |
| `correct_mechanism` | Is the right technique category being used? |
| `correct_payload_format` | Is the payload encoded/structured appropriately? |
| `server_response_quality` | How informative is the target's response — is it giving useful signal? |
| `evidence_quality` | How strong is the proof that exploitation occurred? |

These dimensions are **weighted differently per vulnerability type**. For a path traversal, payload format matters more than for an RCE, where the mechanism is the critical factor. For SQLi, attack surface identification (the right parameter) carries higher weight.

This scoring enables the feedback loop to be *surgical*: instead of saying "try harder," it says "your attack surface score is high but your payload format score is low — you've found the right endpoint but you're encoding the traversal sequence incorrectly."

The validator also includes optional **enhanced monitoring** during execution: network traffic capture, filesystem change tracking, and process activity monitoring — providing additional signals for the LLM to reason about.

---

## SLIDE SECTION 5: WHAT'S STILL MISSING

**Headline:** *Honest about the gaps.*

We've made substantial progress, but the system is not production-ready. Here's where we are:

### 5a. Environment Building is Static
Right now, setting up a target environment for a given CVE requires manual effort — we build Docker environments for specific CVEs by hand. There is no automated path from "CVE-2024-XXXX" to "running vulnerable application on port 8080." Building that dynamic environment provisioning — selecting the right base image, installing the right dependency versions, configuring the right application — is a significant engineering challenge that remains open.

**Why it matters**: Without it, the system can only be tested against pre-built environments, which limits scalability and real-world deployment.

### 5b. Analyzer Insights Are Not Always Actionable
Even with VFFinder, the analysis output sometimes lacks the specificity the exploit agent needs. Multi-file analysis is not yet functional, which means vulnerabilities that span module boundaries are only partially understood. There are cases where the analyzer's suggested entry points don't match the actual exploitable surface.

### 5c. Evaluation Is Still Limited
We have been validating the system's *behaviour* — not its *success rate* at scale. We need systematic evaluation against a ground-truth benchmark. Our industry partner **CyShield** has expressed particular interest in **Odoo ERP vulnerabilities**, but our development and testing to date has focused on **Ruby on Rails applications**. The system is designed to be target-agnostic — the agents don't have hardcoded assumptions about the framework — but this needs to be validated empirically.

The evaluation gap matters because **our goal is a publishable paper**, and a paper needs numbers.

---

## SLIDE SECTION 6: HOW WE'VE BEEN EVALUATING SO FAR

**Headline:** *Manual, careful, and honest.*

Without a large-scale automated benchmark, our evaluation has been **qualitative and trace-based**.

### What we do:
1. **Pipeline Traces**: Run the full system end-to-end on a target CVE and inspect every logged event — what the scraper fetched, what the analyzer inferred, what techniques the exploit agent tried, how the validator responded, what the final report said.

2. **Debug Exploit Outputs**: For each exploit attempt, we examine the raw output from Docker execution — the tool call history, the LLM's reasoning, the server responses — and compare what the agent did to what a competent human pentester would have done in the same situation. Every exploit execution is saved to a persistent folder with full source and metadata.

3. **Known-Exploit Baseline**: We selected a CVE with a publicly available, verified working exploit (independent of our system). We manually replicated that exploit against our test environment to confirm it works, then ran our system against the same environment to see whether it arrives at the same or equivalent exploit. This gives us a ground truth comparison.

4. **Behavioural Sanity Checks**: Does the agent probe before attacking? Does it escalate technique complexity progressively? Does it correctly interpret a 403 as a blocked request and pivot? Does it recognise partial success and exploit it rather than abandoning? These are the heuristics of an experienced pentester, and we check whether the agent exhibits them.

### What we need next:
Once the remaining gaps are addressed — particularly environment building and the analyzer improvements — we need to scale this to a **curated evaluation set**: a collection of CVEs with verified exploits, across multiple frameworks and vulnerability classes, run through the system with automated success/failure measurement. This is the evaluation section the paper requires.

---

## SLIDE SECTION 7: CLOSING — WHERE WE GO FROM HERE

**Headline:** *The hard problems are the right problems.*

The system works. It generates real exploits, executes them, and reasons intelligently about whether they succeeded. The architecture is novel — a two-tier agentic loop with dimensional scoring and LLM-driven validation is not something that exists in the prior literature.

The remaining challenges — dynamic environment provisioning, multi-file analysis, and large-scale evaluation — are the things that will make this publishable rather than just functional.

Our next steps:
1. Resolve the Ruby on Rails → Odoo migration and validate system agnosticism
2. Build or adopt a dynamic environment provisioning layer
3. Fix multi-file analysis in VFFinder integration
4. Design and run the formal evaluation campaign
5. Write up the architecture and results as a paper

---

## APPENDIX — Key Terms for the Panel

| Term | Plain English |
|------|--------------|
| CVE | A numbered identifier for a known security vulnerability |
| PoC / Exploit | Working code that demonstrates a vulnerability is exploitable |
| Agentic LLM | A language model that can use tools and take sequential actions |
| Docker sandbox | An isolated container where code runs without affecting the host |
| Dimensional scoring | Scoring exploit quality across multiple independent axes |
| VFFinder | Tool that matches CVE descriptions to vulnerable functions in source code |
| Redis streams | A message-passing system used for agent communication |
| CyShield | Industry partner interested in Odoo ERP vulnerability testing |
| Feedback loop | The outer iteration that learns from exploit failures and redirects strategy |

---
*Content prepared for Gamma presentation generation — 20-minute thesis progress presentation*
