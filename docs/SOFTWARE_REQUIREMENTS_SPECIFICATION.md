# Software Requirements Specification (SRS)

## A Multi-Agent Framework for Automated Exploit Generation

**Date:** December 2025

---

**Authors:**
- Kirollos Zikry
- Mohab Bahnassy
- Janna Osama
- Aly Mahmoud
- Ahmed Elkhodary

**Supervisor:** Prof. Amr El-Mougy
**Industry Partner:** CyShield
**Institution:** Computer Science and Engineering Department

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Overall Description](#2-overall-description)
3. [Specific Requirements](#3-specific-requirements)
4. [External Interface Requirements](#4-external-interface-requirements)
5. [Non-Functional Requirements](#5-non-functional-requirements)
6. [System Constraints](#6-system-constraints)
7. [Appendices](#7-appendices)

---

## 1. Introduction

### 1.1 Purpose

This Software Requirements Specification (SRS) document provides a comprehensive description of the requirements for the Multi-Agent Framework for Automated Exploit Generation. It defines the functional and non-functional requirements, system interfaces, and constraints for the development of an AI-powered system capable of automatically generating and validating proof-of-concept (PoC) exploits for known vulnerabilities.

### 1.2 Scope

The system, referred to as the "AI Agentic PoC Generator," is designed to:

- Automatically collect and process CVE (Common Vulnerabilities and Exposures) data from authoritative sources
- Analyze vulnerabilities using Large Language Models (LLMs) to identify attack vectors
- Generate proof-of-concept exploit code through specialized AI agents
- Validate generated exploits in isolated sandbox environments
- Produce comprehensive security reports with remediation guidance

The system is intended for authorized security professionals, penetration testers, and security researchers to accelerate vulnerability assessment and validation workflows.

### 1.3 Definitions, Acronyms, and Abbreviations

| Term | Definition |
|------|------------|
| **CVE** | Common Vulnerabilities and Exposures - a standardized identifier for security vulnerabilities |
| **PoC** | Proof of Concept - executable code demonstrating that a vulnerability is exploitable |
| **LLM** | Large Language Model - AI models capable of understanding and generating text |
| **NVD** | National Vulnerability Database - U.S. government repository of vulnerability data |
| **CVSS** | Common Vulnerability Scoring System - severity rating scale (0-10) |
| **CWE** | Common Weakness Enumeration - categorization of software weaknesses |
| **Sandbox** | Isolated execution environment for safe code testing |
| **Agent** | Autonomous software component performing specific tasks |
| **SQLi** | SQL Injection vulnerability type |
| **XSS** | Cross-Site Scripting vulnerability type |
| **SSRF** | Server-Side Request Forgery vulnerability type |
| **RCE** | Remote Code Execution |

### 1.4 References

1. Gamblin, J. (2025). 2024 CVE data review
2. FIRST.org (2025). Vulnerability forecast: Year in review
3. Deng, G., et al. (2024). PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing
4. Zhu, Y., et al. (2025). CVE-Bench: A benchmark for AI agents' ability to exploit real-world web application vulnerabilities
5. IEEE Std 830-1998 - IEEE Recommended Practice for Software Requirements Specifications

### 1.5 Overview

This document is organized as follows:
- Section 2 provides an overall description of the product
- Section 3 details specific functional requirements
- Section 4 describes external interface requirements
- Section 5 specifies non-functional requirements
- Section 6 lists system constraints
- Section 7 contains appendices

---

## 2. Overall Description

### 2.1 Product Perspective

The AI Agentic PoC Generator addresses a critical gap in cybersecurity operations. With over 29,000 CVEs published in 2024 alone, and only approximately 7% having publicly available PoCs, security teams face significant backlogs in vulnerability assessment. High-severity web vulnerabilities are often exploited by attackers within 15 days of disclosure, making rapid PoC generation essential for defensive prioritization.

#### 2.1.1 System Context

```
┌─────────────────────────────────────────────────────────────────┐
│                    External Data Sources                         │
│         (NVD API, GitHub Security Advisories)                   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│              AI Agentic PoC Generator System                     │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │                   Multi-Agent Core                       │    │
│  │  (Scraper, Analyzer, Generator, Validator, Reporter)    │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                         End Users                                │
│    (Security Researchers, Penetration Testers, Red Teams)       │
└─────────────────────────────────────────────────────────────────┘
```

#### 2.1.2 Existing Solutions and Limitations

| Solution | Description | Limitations |
|----------|-------------|-------------|
| XBOW | Commercial AI platform for vulnerability discovery | Closed-source, $6,000+ per pentest, inaccessible for academic use |
| PentestGPT | Open-source LLM-based penetration testing | Low accuracy (~13% success on CVE-Bench) |
| PwnGPT | Research multi-agent pipeline | Limited real-world performance |

### 2.2 Product Functions

The system provides five core capabilities:

1. **Automated Data Ingestion**: Scrapes and structures vulnerability data from NVD, GitHub Security Advisories, and vendor references

2. **Orchestrated Reasoning**: Central coordination agent delegates analysis to specialized components

3. **Specialized Exploit Generation**: Domain-specific agents (SQLi, XSS, Command Injection, etc.) craft tailored PoC payloads

4. **Sandboxed Verification**: Isolated Docker containers validate exploit functionality

5. **Closed-Loop Refinement**: Failure analysis enables iterative exploit improvement

### 2.3 User Classes and Characteristics

| User Class | Description | Technical Level | Usage Frequency |
|------------|-------------|-----------------|-----------------|
| Security Researchers | Academic or industry researchers studying vulnerabilities | Expert | Regular |
| Penetration Testers | Professionals performing authorized security assessments | Expert | High |
| Red Team Operators | Internal security teams simulating attacks | Expert | Moderate |
| Security Analysts | SOC personnel validating threat intelligence | Intermediate | Occasional |
| System Administrators | IT staff assessing system vulnerabilities | Intermediate | Occasional |

### 2.4 Operating Environment

#### 2.4.1 Hardware Requirements

**Minimum Configuration:**
- CPU: 4 cores
- RAM: 8 GB
- Storage: 20 GB available disk space

**Recommended Configuration:**
- CPU: 8+ cores
- RAM: 16+ GB
- Storage: 50+ GB SSD

#### 2.4.2 Software Requirements

- Operating System: Linux (Ubuntu 20.04+), macOS, or Windows with WSL2
- Python: 3.11+
- Docker: 24.0+
- Docker Compose: 2.20+
- PostgreSQL: 15+ with pgvector extension
- Redis: 7.0+

### 2.5 Design and Implementation Constraints

1. **API Rate Limits**: NVD API limits requests; optional API key increases limits
2. **LLM Costs**: OpenAI/Anthropic API usage incurs per-token costs
3. **Container Resources**: Docker environments require sufficient system resources
4. **Network Isolation**: Sandbox environments must be network-isolated for security
5. **Ethical Use**: System must only be used for authorized security testing

### 2.6 Assumptions and Dependencies

#### Assumptions:
- Users have valid API keys for LLM providers (OpenAI or Anthropic)
- Target systems for validation are authorized for testing
- Users have basic understanding of CVE nomenclature and vulnerability types
- Docker daemon is running and accessible

#### Dependencies:
- External APIs: NVD API 2.0, GitHub GraphQL API, OpenAI API, Anthropic API
- Infrastructure: PostgreSQL database, Redis cache/message broker
- Libraries: LangChain, LangGraph, FastAPI, SQLAlchemy, Docker SDK

---

## 3. Specific Requirements

### 3.1 Functional Requirements

#### 3.1.1 Data Ingestion Module

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-DI-001 | The system SHALL fetch CVE metadata from NVD API 2.0 given a valid CVE identifier | High |
| FR-DI-002 | The system SHALL extract CVSS scores, CWE identifiers, and affected software versions from NVD data | High |
| FR-DI-003 | The system SHALL fetch security advisory data from GitHub Security Advisories | High |
| FR-DI-004 | The system SHALL scrape reference URLs from CVE entries for additional context | Medium |
| FR-DI-005 | The system SHALL store collected vulnerability data in the PostgreSQL database | High |
| FR-DI-006 | The system SHALL generate vector embeddings for vulnerability descriptions using OpenAI ada-002 | Medium |
| FR-DI-007 | The system SHALL support semantic similarity search across stored vulnerabilities | Medium |
| FR-DI-008 | The system SHALL handle API rate limiting gracefully with exponential backoff | High |
| FR-DI-009 | The system SHALL validate CVE ID format before initiating scraping | High |
| FR-DI-010 | The system SHALL merge data from multiple sources into unified vulnerability records | High |

#### 3.1.2 Orchestration Module

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-OR-001 | The system SHALL maintain workflow state through defined lifecycle stages (IDLE → SCRAPING → ANALYZING → GENERATING → VALIDATING → REPORTING → COMPLETE) | High |
| FR-OR-002 | The system SHALL dispatch tasks to appropriate specialized agents based on vulnerability type | High |
| FR-OR-003 | The system SHALL track status of all active agents (running, waiting, completed) | High |
| FR-OR-004 | The system SHALL manage message queues via Redis Streams for inter-agent communication | High |
| FR-OR-005 | The system SHALL support concurrent workflow execution (up to 5 parallel workflows) | Medium |
| FR-OR-006 | The system SHALL implement priority-based workflow scheduling | Medium |
| FR-OR-007 | The system SHALL handle agent failures gracefully with appropriate error propagation | High |
| FR-OR-008 | The system SHALL provide workflow status querying via API | High |
| FR-OR-009 | The system SHALL support workflow cancellation | Medium |
| FR-OR-010 | The system SHALL log all state transitions for audit purposes | High |

#### 3.1.3 Analysis Module

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-AN-001 | The system SHALL analyze vulnerability descriptions using LLM to identify vulnerability type | High |
| FR-AN-002 | The system SHALL determine attack vectors based on CVE description and CWE classification | High |
| FR-AN-003 | The system SHALL perform source-to-sink analysis when source code is available | Medium |
| FR-AN-004 | The system SHALL estimate exploitation likelihood with confidence scoring | Medium |
| FR-AN-005 | The system SHALL identify entry points for potential exploitation | High |
| FR-AN-006 | The system SHALL map vulnerabilities to appropriate specialized exploit agents | High |
| FR-AN-007 | The system SHALL support multiple LLM providers (OpenAI GPT-4, Anthropic Claude-3) | High |
| FR-AN-008 | The system SHALL produce structured analysis output following defined schema | High |
| FR-AN-009 | The system SHALL generate remediation summaries | Medium |
| FR-AN-010 | The system SHALL cache analysis results to avoid redundant LLM calls | Medium |

#### 3.1.4 Exploit Generation Module

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-EG-001 | The system SHALL generate PoC exploit code for SQL Injection vulnerabilities | High |
| FR-EG-002 | The system SHALL generate PoC exploit code for Cross-Site Scripting (XSS) vulnerabilities | High |
| FR-EG-003 | The system SHALL generate PoC exploit code for Command Injection vulnerabilities | High |
| FR-EG-004 | The system SHALL generate PoC exploit code for Path Traversal vulnerabilities | High |
| FR-EG-005 | The system SHALL generate PoC exploit code for SSRF vulnerabilities | High |
| FR-EG-006 | The system SHALL generate PoC exploit code for Authentication Bypass vulnerabilities | High |
| FR-EG-007 | The system SHALL generate PoC exploit code for Deserialization vulnerabilities | High |
| FR-EG-008 | The system SHALL provide a generic fallback generator for unclassified vulnerability types | Medium |
| FR-EG-009 | The system SHALL support both template-based and LLM-powered generation strategies | High |
| FR-EG-010 | The system SHALL output exploit code in multiple languages (Python, JavaScript, Bash) | Medium |
| FR-EG-011 | The system SHALL validate generated code syntax before submission for validation | Medium |
| FR-EG-012 | The system SHALL store all generated exploit attempts in the database | High |

#### 3.1.5 Validation Module

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-VA-001 | The system SHALL create isolated Docker containers for exploit execution | High |
| FR-VA-002 | The system SHALL execute generated exploit code within sandbox environments | High |
| FR-VA-003 | The system SHALL capture execution logs, stdout, stderr, and exit codes | High |
| FR-VA-004 | The system SHALL detect success indicators (flag files, specific HTTP responses) | High |
| FR-VA-005 | The system SHALL enforce resource limits on containers (CPU, memory, disk) | High |
| FR-VA-006 | The system SHALL implement network isolation for sandbox containers | High |
| FR-VA-007 | The system SHALL automatically cleanup containers after validation | High |
| FR-VA-008 | The system SHALL support multiple environment templates (SQLi, XSS, RCE, etc.) | High |
| FR-VA-009 | The system SHALL implement environment caching for performance optimization | Medium |
| FR-VA-010 | The system SHALL record validation evidence including screenshots and logs | High |
| FR-VA-011 | The system SHALL enforce execution timeouts (default 300 seconds) | High |
| FR-VA-012 | The system SHALL run containers as non-root users | High |

#### 3.1.6 Feedback Loop Module

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-FL-001 | The system SHALL analyze validation failure logs to identify error causes | High |
| FR-FL-002 | The system SHALL distinguish between syntax errors, logic errors, and environment issues | Medium |
| FR-FL-003 | The system SHALL generate refinement suggestions based on failure analysis | High |
| FR-FL-004 | The system SHALL support iterative exploit regeneration (up to configurable max attempts) | High |
| FR-FL-005 | The system SHALL track refinement history for each exploit attempt | Medium |
| FR-FL-006 | The system SHALL learn from successful patterns for future generation | Medium |

#### 3.1.7 Reporting Module

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-RE-001 | The system SHALL generate comprehensive security reports in Markdown format | High |
| FR-RE-002 | The system SHALL generate reports in PDF format | Medium |
| FR-RE-003 | The system SHALL generate interactive HTML reports | Medium |
| FR-RE-004 | The system SHALL include executive summary in reports | High |
| FR-RE-005 | The system SHALL include vulnerability details (CVE, CVSS, CWE) in reports | High |
| FR-RE-006 | The system SHALL include verified PoC code in reports | High |
| FR-RE-007 | The system SHALL include validation evidence and logs in reports | High |
| FR-RE-008 | The system SHALL include remediation guidance in reports | High |
| FR-RE-009 | The system SHALL include syntax-highlighted code snippets | Medium |
| FR-RE-010 | The system SHALL store generated reports in the database | High |

#### 3.1.8 API Module

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-AP-001 | The system SHALL expose RESTful API endpoints for workflow management | High |
| FR-AP-002 | The system SHALL support API key authentication | High |
| FR-AP-003 | The system SHALL implement tiered rate limiting (100-10,000 requests/hour) | High |
| FR-AP-004 | The system SHALL provide OpenAPI/Swagger documentation | Medium |
| FR-AP-005 | The system SHALL support batch workflow submission | Medium |
| FR-AP-006 | The system SHALL expose health check endpoints | High |
| FR-AP-007 | The system SHALL expose Prometheus metrics endpoint | Medium |
| FR-AP-008 | The system SHALL support workflow status polling | High |
| FR-AP-009 | The system SHALL support report download via API | High |
| FR-AP-010 | The system SHALL provide system statistics endpoints | Medium |

### 3.2 Data Requirements

#### 3.2.1 Vulnerability Data Model

| Field | Type | Description | Required |
|-------|------|-------------|----------|
| id | Integer | Auto-incrementing primary key | Yes |
| cve_id | String(50) | CVE identifier (e.g., CVE-2024-1234) | Yes |
| summary | Text | Short vulnerability summary | No |
| description | Text | Full vulnerability description | No |
| description_embedding | Vector(1536) | Semantic embedding for similarity search | No |
| vulnerability_type | String(100) | Classification (SQLi, XSS, RCE, etc.) | No |
| cwe_id | String(50) | CWE identifier | No |
| cwe_name | String(255) | CWE name | No |
| cvss_version | String(10) | CVSS version (2.0, 3.0, 3.1) | No |
| cvss_score | Float | Severity score (0-10) | No |
| cvss_vector | String(255) | CVSS vector string | No |
| severity | String(20) | Severity category (CRITICAL, HIGH, MEDIUM, LOW) | No |
| affected_product | String(255) | Affected software product | No |
| affected_vendor | String(255) | Vendor name | No |
| affected_versions | JSONB | Affected version ranges | No |
| references | JSONB | Reference URLs and metadata | No |
| published_date | DateTime | CVE publication date | No |
| exploitation_status | String(50) | Status (not_attempted, in_progress, successful, failed) | No |

#### 3.2.2 Source Code Data Model

| Field | Type | Description | Required |
|-------|------|-------------|----------|
| id | Integer | Auto-incrementing primary key | Yes |
| cve_id | String(50) | Associated CVE identifier | Yes |
| repository_url | String(500) | Source repository URL | No |
| commit_hash | String(100) | Specific commit reference | No |
| file_path | String(500) | Path to vulnerable file | No |
| language | String(50) | Programming language | No |
| source_code | Text | Full source code content | No |
| vulnerable_function | String(255) | Name of vulnerable function | No |
| line_number | Integer | Line number of vulnerability | No |
| code_snippet | Text | Relevant code excerpt | No |
| is_patched | Boolean | Whether this is patched version | Yes |
| patch_diff | Text | Diff showing the fix | No |

#### 3.2.3 Exploit Attempt Data Model

| Field | Type | Description | Required |
|-------|------|-------------|----------|
| id | Integer | Auto-incrementing primary key | Yes |
| cve_id | String(50) | Target CVE identifier | Yes |
| attempt_number | Integer | Iteration number | Yes |
| exploit_code | Text | Generated exploit code | No |
| exploit_language | String(50) | Code language | No |
| exploit_type | String(100) | Exploit category | No |
| generated_by_agent | String(100) | Agent that created exploit | No |
| llm_provider | String(50) | LLM provider used | No |
| llm_model | String(100) | Specific model used | No |
| validation_status | String(50) | Status (pending, running, success, failed) | No |
| validation_evidence | JSONB | Evidence of successful exploitation | No |
| validation_logs | Text | Execution logs | No |
| is_successful | Boolean | Final success indicator | Yes |
| container_id | String(100) | Docker container ID | No |
| execution_time_seconds | Float | Validation duration | No |

#### 3.2.4 Report Data Model

| Field | Type | Description | Required |
|-------|------|-------------|----------|
| id | Integer | Auto-incrementing primary key | Yes |
| cve_id | String(50) | Subject CVE identifier | Yes |
| report_type | String(50) | Format (markdown, html, pdf) | Yes |
| title | String(500) | Report title | Yes |
| executive_summary | Text | High-level summary | No |
| vulnerability_details | Text | Detailed vulnerability info | No |
| exploit_documentation | Text | PoC explanation | No |
| validation_evidence | Text | Proof of exploitation | No |
| remediation_guidance | Text | Fix recommendations | No |
| file_path | String(500) | Stored file location | No |
| generated_at | DateTime | Creation timestamp | Yes |

#### 3.2.5 Audit Log Data Model

| Field | Type | Description | Required |
|-------|------|-------------|----------|
| id | Integer | Auto-incrementing primary key | Yes |
| event_type | String(100) | Type of event | Yes |
| event_category | String(50) | Category (scraping, analysis, exploitation, reporting) | Yes |
| event_description | Text | Detailed description | Yes |
| cve_id | String(50) | Related CVE if applicable | No |
| agent_id | String(100) | Responsible agent | No |
| event_data | JSONB | Additional structured data | No |
| severity | String(20) | Log level (debug, info, warning, error, critical) | Yes |
| success | Boolean | Whether operation succeeded | Yes |
| timestamp | DateTime | Event timestamp | Yes |

---

## 4. External Interface Requirements

### 4.1 User Interfaces

#### 4.1.1 Command Line Interface (CLI)

The system SHALL provide a CLI for direct interaction:

```bash
# Generate PoC for a specific CVE
poc-gen CVE-2024-12345

# With options
poc-gen CVE-2024-12345 --output ./reports --priority high --provider anthropic

# Skip validation step
poc-gen CVE-2024-12345 --no-validate
```

#### 4.1.2 REST API Interface

The system SHALL expose RESTful endpoints:

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/workflows` | POST | Create new workflow |
| `/api/v1/workflows/{id}` | GET | Get workflow status |
| `/api/v1/workflows/{id}` | DELETE | Cancel workflow |
| `/api/v1/workflows/{id}/report` | GET | Download report |
| `/api/v1/workflows/batch` | POST | Submit multiple workflows |
| `/api/v1/metrics` | GET | System metrics |
| `/health` | GET | Health check |
| `/metrics` | GET | Prometheus metrics |

#### 4.1.3 Web Dashboard

The system SHALL provide a web-based dashboard for:
- Real-time workflow monitoring
- System health visualization
- Report viewing and download

### 4.2 Hardware Interfaces

No direct hardware interfaces required. System operates on standard computing infrastructure.

### 4.3 Software Interfaces

#### 4.3.1 External APIs

| Interface | Protocol | Purpose |
|-----------|----------|---------|
| NVD API 2.0 | HTTPS/REST | CVE data retrieval |
| GitHub GraphQL API | HTTPS/GraphQL | Security advisory data |
| OpenAI API | HTTPS/REST | GPT-4 model access |
| Anthropic API | HTTPS/REST | Claude-3 model access |

#### 4.3.2 Database Interface

- **PostgreSQL 15+**: Primary data storage
- **pgvector extension**: Vector similarity search
- **Connection**: SQLAlchemy ORM with async support

#### 4.3.3 Message Broker Interface

- **Redis Streams**: Inter-agent communication
- **Consumer Groups**: Load distribution and fault tolerance

#### 4.3.4 Container Interface

- **Docker SDK for Python**: Container lifecycle management
- **Docker Compose**: Multi-container orchestration

### 4.4 Communication Interfaces

| Protocol | Port | Purpose |
|----------|------|---------|
| HTTP/HTTPS | 8000 | REST API and dashboard |
| PostgreSQL | 5432 | Database connections |
| Redis | 6379 | Message broker and cache |
| Prometheus | 9090 | Metrics collection |
| Jaeger | 14268 | Distributed tracing |

---

## 5. Non-Functional Requirements

### 5.1 Performance Requirements

| ID | Requirement | Target |
|----|-------------|--------|
| NFR-PE-001 | CVE data scraping SHALL complete within 30 seconds | < 30s |
| NFR-PE-002 | LLM analysis SHALL complete within 60 seconds | < 60s |
| NFR-PE-003 | Exploit generation SHALL complete within 120 seconds | < 120s |
| NFR-PE-004 | Validation execution SHALL complete within 300 seconds | < 300s |
| NFR-PE-005 | API response time for status queries SHALL be under 500ms | < 500ms |
| NFR-PE-006 | System SHALL support 5 concurrent workflows | >= 5 |
| NFR-PE-007 | Environment cache SHALL provide 50-100x speedup for repeated environments | 50-100x |
| NFR-PE-008 | Database queries SHALL complete within 100ms for indexed fields | < 100ms |

### 5.2 Safety Requirements

| ID | Requirement |
|----|-------------|
| NFR-SA-001 | Exploit validation SHALL only execute in isolated sandbox environments |
| NFR-SA-002 | Sandbox containers SHALL be network-isolated by default |
| NFR-SA-003 | Generated exploits SHALL NOT be automatically executed against production systems |
| NFR-SA-004 | System SHALL enforce resource limits on all containers |
| NFR-SA-005 | System SHALL automatically cleanup containers after validation |

### 5.3 Security Requirements

| ID | Requirement |
|----|-------------|
| NFR-SE-001 | API endpoints SHALL require authentication via API keys |
| NFR-SE-002 | API keys SHALL be stored using SHA-256 hashing |
| NFR-SE-003 | Database connections SHALL use encrypted channels |
| NFR-SE-004 | Sensitive data SHALL be redacted from logs |
| NFR-SE-005 | Container processes SHALL run as non-root users |
| NFR-SE-006 | System SHALL maintain comprehensive audit logs |
| NFR-SE-007 | Rate limiting SHALL prevent API abuse |
| NFR-SE-008 | Secrets SHALL be managed via environment variables, not code |

### 5.4 Software Quality Attributes

#### 5.4.1 Reliability

| ID | Requirement | Target |
|----|-------------|--------|
| NFR-RE-001 | System uptime SHALL meet target availability | >= 99% |
| NFR-RE-002 | Agent failures SHALL not crash the entire system | Graceful degradation |
| NFR-RE-003 | Database transactions SHALL use proper error handling | ACID compliance |

#### 5.4.2 Availability

| ID | Requirement |
|----|-------------|
| NFR-AV-001 | System SHALL support Kubernetes deployment for high availability |
| NFR-AV-002 | System SHALL provide health check endpoints for orchestration |
| NFR-AV-003 | Critical components SHALL support horizontal scaling |

#### 5.4.3 Maintainability

| ID | Requirement |
|----|-------------|
| NFR-MA-001 | Code SHALL follow PEP 8 style guidelines |
| NFR-MA-002 | All modules SHALL include type annotations |
| NFR-MA-003 | Test coverage SHALL exceed 85% |
| NFR-MA-004 | System SHALL include comprehensive API documentation |

#### 5.4.4 Portability

| ID | Requirement |
|----|-------------|
| NFR-PO-001 | System SHALL run on Linux, macOS, and Windows (WSL2) |
| NFR-PO-002 | System SHALL be deployable via Docker containers |
| NFR-PO-003 | Configuration SHALL be externalized via environment variables |

#### 5.4.5 Scalability

| ID | Requirement |
|----|-------------|
| NFR-SC-001 | System SHALL support horizontal scaling of worker agents |
| NFR-SC-002 | Database design SHALL support partitioning for large datasets |
| NFR-SC-003 | Message broker design SHALL support multiple consumer groups |

### 5.5 Observability Requirements

| ID | Requirement |
|----|-------------|
| NFR-OB-001 | System SHALL expose 40+ Prometheus metrics |
| NFR-OB-002 | System SHALL support distributed tracing via OpenTelemetry |
| NFR-OB-003 | System SHALL provide Grafana dashboard configurations |
| NFR-OB-004 | System SHALL support multi-channel notifications (Email, Slack, Teams) |

---

## 6. System Constraints

### 6.1 Regulatory Constraints

- System usage MUST comply with applicable computer fraud and abuse laws
- Users MUST have explicit authorization before testing target systems
- Generated exploits MUST NOT be used for malicious purposes
- System MUST include responsible use disclaimers

### 6.2 Technical Constraints

- LLM API costs may limit usage for high-volume operations
- NVD API rate limits restrict data collection frequency
- Docker daemon must be available on host system
- PostgreSQL with pgvector extension required for semantic search
- Python 3.11+ required for modern async features

### 6.3 Business Constraints

- System designed for authorized security testing only
- Not intended for automated attack operations
- Requires valid API keys for full functionality

---

## 7. Appendices

### 7.1 Appendix A: Supported Vulnerability Types

| Type | CWE Reference | Agent |
|------|---------------|-------|
| SQL Injection | CWE-89 | SQLi Agent |
| Cross-Site Scripting | CWE-79 | XSS Agent |
| Command Injection | CWE-78 | Command Injection Agent |
| Path Traversal | CWE-22 | Path Traversal Agent |
| SSRF | CWE-918 | SSRF Agent |
| Authentication Bypass | CWE-287 | Auth Bypass Agent |
| Deserialization | CWE-502 | Deserialization Agent |
| Other | Various | Generic Fallback Agent |

### 7.2 Appendix B: Environment Templates

| Template | Technology Stack | Use Case |
|----------|------------------|----------|
| SQLi Template | PostgreSQL + Flask | SQL Injection validation |
| XSS Template | Node.js + Express | XSS vulnerability validation |
| RCE Template | Python application | Command injection validation |
| PostgreSQL Template | PostgreSQL standalone | Database-specific exploits |
| Redis Template | Redis standalone | Cache-related exploits |

### 7.3 Appendix C: API Rate Limiting Tiers

| Tier | Requests/Hour | Description |
|------|---------------|-------------|
| Free | 100 | Basic access |
| Standard | 1,000 | Regular users |
| Premium | 10,000 | Power users |

### 7.4 Appendix D: Workflow State Diagram

```
    ┌─────────┐
    │  IDLE   │
    └────┬────┘
         │ submit_workflow()
         ▼
    ┌─────────┐
    │SCRAPING │
    └────┬────┘
         │ scrape_complete()
         ▼
    ┌──────────┐
    │ANALYZING │
    └────┬─────┘
         │ analysis_complete()
         ▼
    ┌───────────┐
    │GENERATING │
    └────┬──────┘
         │ generation_complete()
         ▼
    ┌───────────┐
    │VALIDATING │◄───────┐
    └────┬──────┘        │
         │               │ retry (if failed && attempts < max)
         ├───────────────┘
         │ validation_complete()
         ▼
    ┌──────────┐
    │REPORTING │
    └────┬─────┘
         │ report_complete()
         ▼
    ┌──────────┐
    │ COMPLETE │
    └──────────┘
```

---

**Document Control**

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | December 2025 | Development Team | Initial release |

