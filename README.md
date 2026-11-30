# AI Agentic PoC Generator

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![LLM](https://img.shields.io/badge/LLM-Anthropic%20%7C%20OpenAI-orange)](https://www.anthropic.com)
[![Docker](https://img.shields.io/badge/Validation-Docker%20Isolated-blue)](https://www.docker.com)

Security researchers spend significant time manually reproducing CVEs: finding or building a vulnerable environment, reverse-engineering the attack surface from sparse advisories, writing exploit code, and iterating when it fails. This project automates that end-to-end workflow using a multi-agent AI system. Given a CVE identifier, the pipeline collects vulnerability intelligence from NVD and GitHub, provisions a matching vulnerable Docker environment, generates and iteratively refines exploit code through a two-tier agentic reasoning loop, validates execution in isolation, and produces a structured report — all without manual intervention. The system is designed as a research tool for studying how LLMs reason about vulnerability exploitation and where they fall short.

> **WARNING:** This tool is designed exclusively for authorized security research, penetration testing, and academic purposes. Unauthorized use against systems you do not own or have explicit permission to test is illegal.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Agent Subsystems](#agent-subsystems)
- [Environment Provisioning](#environment-provisioning)
- [Exploit Generation](#exploit-generation)
- [Validation](#validation)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Pipeline Traces](#pipeline-traces)
- [Technologies](#technologies)
- [Security & Responsible Use](#security--responsible-use)

---

## Overview

The system implements a fully autonomous CVE-to-report pipeline:

1. **Scrape** — Fetch CVE details from NVD, GitHub Security Advisories, and linked references
2. **Analyze** — Extract vulnerability class, attack vector, affected components, and source-code–level taint flows
3. **Provision** — Stand up an isolated, vulnerable Docker environment matching the CVE's target software
4. **Generate** — Produce exploit code via a two-tier agentic loop (inner multi-turn reasoning + outer refinement)
5. **Validate** — Execute the exploit inside the container and use an LLM to assess success
6. **Report** — Emit a structured markdown report with evidence, confidence score, and suggested next steps

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                  User Interfaces                         │
│         CLI (autonomous_pipeline.py)  │  Web GUI (:3000) │
└───────────────────────┬─────────────────────────────────┘
                        │
              ┌─────────▼──────────┐
              │    Orchestrator     │  workflow.py — state machine
              │  (Hub-and-Spoke)   │  driving agent transitions
              └──┬──┬──┬──┬──┬────┘
                 │  │  │  │  │
      ┌──────────┘  │  │  │  └──────────────┐
      │             │  │  │                 │
  ┌───▼───┐  ┌──────▼┐ │ ┌▼────────┐  ┌───▼──────┐
  │Scraper│  │Analyz-│ │ │Environ- │  │Reporting │
  │ Agent │  │er Agent│ │ │ment     │  │  Agent   │
  └───────┘  └───────┘ │ │ Agent   │  └──────────┘
                        │ └─────────┘
                   ┌────▼──────────────┐
                   │  Generator Agent  │
                   │ ┌───────────────┐ │
                   │ │ Agentic Loop  │ │  two-tier: inner + outer
                   │ │  (inner)      │ │
                   │ └───────────────┘ │
                   └────────┬──────────┘
                            │
                   ┌────────▼──────────┐
                   │ Validator Agent   │
                   │ (LLM + Docker)    │
                   └───────────────────┘

Infrastructure: PostgreSQL + pgvector · Redis · Docker
```

---

## Agent Subsystems

### Scraper Agent (`src/agents/scraper_agent.py`)
Fetches CVE metadata from:
- **NVD** — CVSS scores, CWE, CPE, description
- **GitHub Security Advisories** — patch commits, affected versions
- **Reference URLs** — linked advisories, PoC repositories

### Analyzer Agent (`src/agents/analyzer_agent.py`)
Performs LLM-assisted vulnerability analysis:
- Structured entity extraction (attack vector, root cause, impact)
- **VFFinder integration** (ASE'24) — function-level vulnerability localization by matching CVE descriptions to source code symbols
- **Taint analysis** (`specialized_exploits/taint_analyzer.py`) — AST-based source-to-sink flow tracking across the affected codebase
- **Patch diff analysis** — extracts changed logic from fix commits to understand the vulnerability boundary

### Environment Agent (`src/agents/environment/`)
Provisions a Docker environment matching the CVE's target software (see [Environment Provisioning](#environment-provisioning)).

### Generator Agent (`src/agents/generator_agent.py`)
Coordinates exploit generation via the two-tier agentic loop (see [Exploit Generation](#exploit-generation)).

### Validator Agent (`src/agents/validator_agent.py`)
Executes exploits inside isolated containers and uses an LLM to assess results (see [Validation](#validation)).

### Reporting Agent (`src/agents/reporting_agent.py`)
Produces structured markdown and HTML reports with:
- Exploit code and execution transcript
- LLM-assigned confidence score and evidence
- Failure root-cause analysis and suggested follow-up approaches

---

## Environment Provisioning

The **EnvironmentProvisioner** (`src/agents/environment/provisioner.py`) is a closed-loop repair engine that mirrors the exploit feedback loop but for Docker environments. It selects and escalates through six strategies until a functional, vulnerable target is confirmed:

| Priority | Strategy | Description |
|----------|----------|-------------|
| 1 | `vulhub` | Pull from the [Vulhub](https://github.com/vulhub/vulhub) repository |
| 2 | `poc_import` | Adapt an existing public PoC environment |
| 3 | `registry_image` | Pull a pinned vulnerable image from a container registry |
| 4 | `source_build` | Checkout the exact vulnerable commit and build from source |
| 5 | `llm_synth` | Generate a `docker-compose.yml` from scratch using an LLM |

> A manual `override` strategy also exists for supplying a compose file directly, used mainly during development.

**Intel gathering** (`environment/intel.py`) queries NVD and GitHub before strategy selection to determine version constraints and available compose files. A **ProbeRunner** (`environment/probe.py`) verifies the environment is genuinely vulnerable (not just running) before the exploit loop begins — rejecting environments that match only trivial version patterns. The **SetupFlowExecutor** (`environment/setup_flow/`) handles application-layer initialization (creating accounts, configuring state) via a wizard-style LLM loop with full HTTP request/response context.

---

## Exploit Generation

### Two-Tier Architecture

**Inner loop** — `AgenticExploitGenerator` (`specialized_exploits/agentic_generator.py`)

A multi-turn LLM conversation with tool use that replicates how a human security researcher works: probing the target, running commands, testing draft scripts, and reasoning across steps. Each session produces an `AgenticSessionSummary` capturing reconnaissance findings, approaches tried, observations, best exploit code, and tool call history.

**Outer loop** — `IterativeExploitGenerator` (`specialized_exploits/feedback_loop/iterative_generator.py`)

Resets the inner loop conversation when it plateaus, carrying forward distilled learnings:

- `FailureAnalyzer` — classifies why the attempt failed (network, auth, payload encoding, logic, etc.)
- `TechniqueTracker` — records which approaches have been tried to avoid repeating them
- `FeedbackPromptBuilder` — constructs the next session's system prompt from prior observations

### Supported Exploit Types

Each type has a **template-based** generator and an **LLM-powered** generator:

| Type | LLM Generator |
|------|--------------|
| SQL Injection | `llm_sqli_agent.py` |
| Cross-Site Scripting | `llm_xss_agent.py` |
| Server-Side Request Forgery | `llm_ssrf_agent.py` |
| Path Traversal | `llm_path_traversal_agent.py` |
| Command Injection | `llm_cmdi_agent.py` |
| Authentication Bypass | `llm_auth_bypass_agent.py` |
| Deserialization | `llm_deserialization_agent.py` |

An **ExploitKnowledgeBase** (`exploit_knowledge_base.py`) provides technique suggestions based on vulnerability class, and a **BudgetScaler** (`budget_scaler.py`) adjusts iteration limits based on remaining time.

---

## Validation

The **LLMValidator** (`src/agents/llm_validator.py`) analyzes execution results — stdout, stderr, exit code, and container monitoring data — and returns:

- **Success determination** with a confidence score (0–1)
- **Evidence extraction** — exact output fragments supporting the conclusion
- **Failure type classification** — why the exploit failed
- **Improvement suggestions** — fed directly into the outer refinement loop

Falls back to rule-based keyword matching if the LLM is unavailable.

All exploits run inside isolated Docker containers with:
- CPU and memory limits
- No external network access
- Automatic cleanup after execution

---

## Project Structure

```
AI-PoC-generator-Thesis/
├── autonomous_pipeline.py          # Main CLI entry point
├── src/
│   ├── agents/
│   │   ├── scraper_agent.py
│   │   ├── analyzer_agent.py
│   │   ├── generator_agent.py
│   │   ├── validator_agent.py
│   │   ├── reporting_agent.py
│   │   ├── llm_validator.py        # LLM-driven validation engine
│   │   ├── exploit_wrapper.py
│   │   ├── environment/            # Environment provisioner + strategies
│   │   │   ├── agent.py
│   │   │   ├── provisioner.py      # Closed-loop repair engine
│   │   │   ├── probe.py            # False-ready gate
│   │   │   ├── intel.py            # NVD/GitHub intel gathering
│   │   │   ├── diagnoser.py
│   │   │   ├── strategies/         # 6 provisioning strategies
│   │   │   └── setup_flow/         # Application-layer wizard
│   │   └── specialized_exploits/
│   │       ├── agentic_generator.py    # Inner agentic loop
│   │       ├── feedback_loop/          # Outer refinement loop
│   │       │   ├── iterative_generator.py
│   │       │   ├── failure_analyzer.py
│   │       │   ├── technique_tracker.py
│   │       │   └── prompt_builder.py
│   │       ├── generators/             # Per-type exploit generators (template + LLM)
│   │       ├── taint_analyzer.py       # AST-based taint flow analysis
│   │       ├── patch_diff_analyzer.py
│   │       ├── source_code_fetcher.py
│   │       └── exploit_knowledge_base.py
│   ├── orchestration/
│   │   ├── orchestrator.py
│   │   └── workflow.py             # State machine
│   ├── gui/
│   │   ├── app.py                  # FastAPI web GUI (port 3000)
│   │   ├── run_manager.py
│   │   ├── websocket.py
│   │   └── web/                    # Static assets (HTML/CSS/JS)
│   ├── communication/
│   │   ├── agent_registry.py
│   │   ├── message_broker.py       # Redis Streams
│   │   └── redis_client.py
│   ├── data_ingestion/
│   │   ├── scrapers/               # NVD, GitHub scrapers
│   │   └── knowledge_module/       # PostgreSQL + pgvector store
│   ├── learning/                   # Pattern library & feedback
│   ├── reporting/                  # HTML/PDF generation
│   ├── utils/
│   │   └── pipeline_trace.py       # Per-run trace recorder
│   └── config/settings.py          # Pydantic settings (loaded from .env)
├── pipeline_traces/                # Markdown traces of completed runs
├── generated_exploits/             # Saved exploit outputs
├── vulhub/                         # Vulhub submodule
├── VFFinder/                       # VFFinder integration
├── docker-compose.yml
├── pyproject.toml
└── .env.example
```

---

## Prerequisites

- Python 3.11+
- [Poetry](https://python-poetry.org/docs/#installation)
- Docker & Docker Compose
- An **Anthropic** or **OpenAI** API key (Anthropic recommended; set as default in `.env`)
- NVD API key — optional, increases scraping rate limits ([request here](https://nvd.nist.gov/developers/request-an-api-key))
- GitHub personal access token — optional, required for GitHub Advisory scraping

---

## Installation

**1. Clone the repository** (including the Vulhub submodule used for environment provisioning):

```bash
git clone --recurse-submodules <repository-url>
cd AI-PoC-generator-Thesis
```

**2. Install Poetry** if not already installed:

```bash
curl -sSL https://install.python-poetry.org | python3 -
```

**3. Install Python dependencies:**

```bash
poetry install
```

**4. Configure environment variables:**

```bash
cp .env.example .env
# Edit .env — at minimum set one of:
#   LLM_ANTHROPIC_API_KEY=sk-ant-...
#   LLM_OPENAI_API_KEY=sk-...
```

**5. Set up the database** (starts a PostgreSQL + pgvector Docker container and runs migrations):

```bash
chmod +x scripts/setup_database.sh
./scripts/setup_database.sh
```

**6. Start Redis** (required for agent message brokering):

```bash
docker-compose up -d redis
```

The pipeline is now ready to run.

---

## Configuration

All settings are defined in `src/config/settings.py` as Pydantic models and loaded from `.env`. Key variables:

```dotenv
# LLM Provider (anthropic recommended)
LLM_PRIMARY_PROVIDER=anthropic
LLM_ANTHROPIC_API_KEY=sk-ant-...
LLM_ANTHROPIC_MODEL=claude-sonnet-4-6

# OpenAI (alternative provider)
LLM_OPENAI_API_KEY=sk-...

# Scraping (optional — increases rate limits)
SCRAPER_NVD_API_KEY=...
SCRAPER_GITHUB_TOKEN=ghp_...

# PostgreSQL
POSTGRES_USER=pocgen
POSTGRES_PASSWORD=...
POSTGRES_HOST=localhost

# Redis
REDIS_HOST=localhost
REDIS_PORT=6379

# Docker resource limits for validation containers
DOCKER_CPU_LIMIT=1.0
DOCKER_MEMORY_LIMIT=512m
DOCKER_TIMEOUT=300
```

---

## Usage

### Web GUI

The GUI provides real-time CVE submission, live exploit generation logs, attack surface visualization, and run history.

```bash
poetry run uvicorn src.gui.app:app --host 127.0.0.1 --port 3000
```

Open `http://localhost:3000` in your browser. Enter an API key (Anthropic or OpenAI) on first launch — the GUI persists it to `.env`.

### Command Line

```bash
# Run the full pipeline for a CVE
poetry run python autonomous_pipeline.py CVE-2021-41773

# Key options
poetry run python autonomous_pipeline.py CVE-2021-41773 \
  --target http://localhost:8080 \   # override default target URL
  --timeout 900 \                    # pipeline timeout in seconds (default: 600)
  --llm-provider anthropic \         # anthropic | openai
  --no-feedback-loop \               # disable outer refinement loop
  --skip-validation                  # skip Docker execution phase
```

### Running Multiple CVEs

```bash
for cve in CVE-2021-41773 CVE-2019-9053 CVE-2017-5638; do
  poetry run python autonomous_pipeline.py "$cve" --timeout 900
done
```

### REST API

A FastAPI server is also available for programmatic access:

```bash
poetry run python -m src.api.server
# API docs: http://localhost:8000/docs
```

---

## Pipeline Traces

Every run writes a structured markdown trace to `pipeline_traces/<CVE>_<timestamp>_<run_id>.md`. Traces capture:

- Environment provisioning decisions and probe results
- Each agentic session: tool calls, server responses, observations
- LLM validation reasoning and confidence score
- Failure classification and next-session suggestions

These traces are the primary artifact for understanding why an exploit succeeded or failed and what the next iteration should try differently.

---

## Technologies

| Layer | Stack |
|-------|-------|
| Language | Python 3.11+ |
| Dependency management | Poetry |
| Web framework | FastAPI + Alpine.js |
| LLM providers | Anthropic Claude, OpenAI GPT-4 |
| Agent framework | LangChain / LangGraph |
| Data store | PostgreSQL + pgvector |
| Message broker | Redis Streams |
| Container runtime | Docker / Docker Compose |
| Logging | structlog |
| Settings | Pydantic v2 |
| Testing | pytest, pytest-asyncio |

---

## Security & Responsible Use

- All exploit code runs inside **isolated Docker containers** with strict CPU, memory, and disk limits, and no external network access.
- The system is authorized **only** for: penetration testing with written permission, academic security research, and CTF challenges.
- **Never** use this tool against systems you do not own or have explicit permission to test. Unauthorized use is illegal under the Computer Fraud and Abuse Act (CFAA) and equivalent laws worldwide.
- Do not commit API keys to version control. Use `.env` (gitignored) and `.env.example` for configuration templates..

---

## License

[MIT License](LICENSE)

---

**Last Updated:** May 2026
