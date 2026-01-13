# Autonomous CVE-to-Report System

This document describes the fully autonomous end-to-end pipeline that automatically generates security reports from CVE IDs.

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Components](#components)
- [Usage](#usage)
- [Configuration](#configuration)
- [Pipeline Phases](#pipeline-phases)
- [Advanced Features](#advanced-features)
- [Troubleshooting](#troubleshooting)

## Overview

The Autonomous System provides a **zero-intervention pipeline** that transforms a CVE identifier into a comprehensive security report with working exploit code.

### Key Features

✅ **Fully Autonomous**: From CVE ID input to final report generation
✅ **Advanced Analysis**: VFFinder integration with LLM-based entity extraction
✅ **Intelligent Generation**: LLM-powered exploit generation with domain knowledge
✅ **Iterative Refinement**: Feedback loop system for exploit improvement
✅ **Isolated Validation**: Docker-based execution in sandboxed environments
✅ **Professional Reporting**: Comprehensive markdown reports with remediation guidance

### What Makes It Autonomous?

1. **No Manual Intervention**: Single command execution from start to finish
2. **Automatic Agent Discovery**: Components find and communicate with each other
3. **Intelligent Routing**: Requests automatically routed to appropriate specialized agents
4. **Self-Healing**: Automatic fallbacks when components fail or are unavailable
5. **State Management**: Workflow state persisted and recoverable
6. **Complete Lifecycle**: Handles all phases from data collection to final reporting

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        Autonomous Pipeline                           │
│                    (autonomous_pipeline.py)                          │
└────────────────────────────────┬────────────────────────────────────┘
                                 │
                    ┌────────────▼────────────┐
                    │   Main Orchestrator     │
                    │  (orchestrator.py)      │
                    │                         │
                    │ • Workflow coordination │
                    │ • State management      │
                    │ • Phase transitions     │
                    │ • Error handling        │
                    └────────────┬────────────┘
                                 │
         ┌───────────────────────┼───────────────────────┐
         │                       │                       │
┌────────▼────────┐    ┌────────▼────────┐    ┌────────▼────────┐
│  Phase 1: CVE   │    │  Phase 2:       │    │  Phase 3:       │
│  Scraping       │───▶│  Analysis       │───▶│  Generation     │
│                 │    │                 │    │                 │
│ • NVD/CVE data  │    │ • VFFinder OR   │    │ • ExploitOrch.  │
│ • Source code   │    │ • Basic class.  │    │ • LLM agents    │
│ • References    │    │ • Vuln. type    │    │ • Feedback loop │
└─────────────────┘    └─────────────────┘    └────────┬────────┘
                                                         │
                              ┌──────────────────────────┘
                              │
                 ┌────────────▼────────┐    ┌────────────────────┐
                 │  Phase 4:           │───▶│  Phase 5:          │
                 │  Validation         │    │  Reporting         │
                 │                     │    │                    │
                 │ • ValidatorAgent    │    │ • ReportingAgent   │
                 │ • Docker execution  │    │ • Markdown report  │
                 │ • Evidence collect. │    │ • Database storage │
                 └─────────────────────┘    └────────────────────┘
```

### Component Integration

```
┌──────────────────────────────────────────────────────────────────┐
│                         Communication Layer                       │
├──────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌───────────┐    ┌──────────────┐    ┌──────────────┐         │
│  │   Redis   │◀───│ MessageBroker│◀───│AgentRegistry │         │
│  │           │    │              │    │              │         │
│  │ • State   │    │ • Pub/Sub    │    │ • Discovery  │         │
│  │ • Cache   │    │ • Routing    │    │ • Capability │         │
│  └───────────┘    └──────────────┘    └──────────────┘         │
│                                                                   │
└──────────────────────────────────────────────────────────────────┘

                              │
                              │ Hub-and-Spoke Pattern
                              │
                 ┌────────────▼────────────┐
                 │   Orchestrator (Hub)    │
                 └────────────┬────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        │                     │                     │
┌───────▼───────┐    ┌────────▼────────┐    ┌──────▼──────┐
│ ValidatorAgent│    │ ReportingAgent  │    │   (Future)  │
│   (Spoke)     │    │    (Spoke)      │    │   Agents    │
└───────────────┘    └─────────────────┘    └─────────────┘
```

## Components

### 1. Main Orchestrator (`src/orchestration/orchestrator.py`)

**Enhanced with Full Autonomy**

- **Phase Management**: Coordinates all 5 pipeline phases
- **Component Integration**:
  - VFFinder analyzer for advanced analysis
  - ExploitOrchestrator for intelligent generation
  - ValidatorAgent for execution testing
  - ReportingAgent for documentation
- **State Machine**: Manages workflow lifecycle
- **Error Recovery**: Automatic retries and fallbacks
- **Message Routing**: Discovers and communicates with agents

**Key Changes:**
```python
# New initialization with autonomous components
def __init__(
    self,
    enable_vffinder: bool = True,
    enable_feedback_loop: bool = True,
    llm_provider: str = "anthropic",
):
    # Initializes VFFinder analyzer
    # Initializes ExploitOrchestrator
    # Configures automatic agent discovery
```

### 2. Autonomous Pipeline Script (`autonomous_pipeline.py`)

**New Entry Point for Full Automation**

- **Single Command Execution**: `python autonomous_pipeline.py CVE-2024-12345`
- **Component Initialization**: Sets up all required agents
- **Workflow Monitoring**: Tracks progress and completion
- **Result Reporting**: Displays comprehensive results
- **Graceful Shutdown**: Cleans up resources

**Usage:**
```bash
# Basic usage (all features enabled)
python autonomous_pipeline.py CVE-2024-12345

# Skip validation
python autonomous_pipeline.py CVE-2024-12345 --skip-validation

# Use OpenAI instead of Anthropic
python autonomous_pipeline.py CVE-2024-12345 --llm-provider openai

# Disable VFFinder
python autonomous_pipeline.py CVE-2024-12345 --no-vffinder

# Set custom target
python autonomous_pipeline.py CVE-2024-12345 --target http://target.com:8080

# Verbose logging
python autonomous_pipeline.py CVE-2024-12345 --verbose
```

### 3. Configuration System (`autonomous_config.yaml`)

**Centralized Configuration**

All pipeline behavior can be customized through the configuration file:

```yaml
orchestrator:
  enable_vffinder: true
  enable_feedback_loop: true
  llm_provider: "anthropic"

analysis:
  use_few_shot: true
  use_call_graph: true
  confidence_threshold: 0.5

generation:
  prefer_llm_agents: true
  auto_detect_tech: true

validation:
  enabled: true
  execution_timeout: 300

reporting:
  output_format: "markdown"
  include_exploit_code: true
```

## Usage

### Quick Start

1. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

2. **Start Redis** (if not already running)
   ```bash
   redis-server
   ```

3. **Set API Keys**
   ```bash
   export ANTHROPIC_API_KEY=your_key_here
   # OR
   export OPENAI_API_KEY=your_key_here
   ```

4. **Run Autonomous Pipeline**
   ```bash
   python autonomous_pipeline.py CVE-2024-12345
   ```

### Advanced Usage

#### Custom Configuration

```bash
# Use custom config file
python autonomous_pipeline.py CVE-2024-12345 --config my_config.yaml
```

#### Programmatic Usage

```python
from autonomous_pipeline import AutonomousPipeline

async def main():
    pipeline = AutonomousPipeline(
        enable_vffinder=True,
        enable_feedback_loop=True,
        llm_provider="anthropic",
    )

    await pipeline.initialize()
    result = await pipeline.run("CVE-2024-12345")

    if result["success"]:
        print(f"Report generated: {result['report_path']}")

    await pipeline.shutdown()
```

## Pipeline Phases

### Phase 1: CVE Scraping

**Automatic Data Collection via ScraperAgent**

The ScraperAgent is fully integrated and automatically:
- Fetches CVE data from NVD API
- Scrapes GitHub Security Advisories (if GitHub token provided)
- Extracts vulnerability details (CVSS, CWE, affected versions)
- Identifies source code repositories
- Collects vendor references and metadata
- Stores all data in the database for persistence

**Output:**
- CVE description and detailed information
- CVSS score, severity rating, and CVSS vector
- CWE classification and vulnerability type
- Affected products, vendors, and version ranges
- Source code location (if available in GitHub advisory)
- Vendor references and external links
- GitHub advisory data (security details, patches, workarounds)

### Phase 2: Vulnerability Analysis

**Intelligent Analysis with VFFinder**

If source code is available:
- **ICL-Enhanced Extraction**: Uses few-shot learning with example CVEs
- **Entity Extraction**: Identifies attack vectors, root causes, impacts
- **Call Graph Analysis**: Traces vulnerability propagation
- **Function Matching**: Maps CVE descriptions to code functions

Fallback (no source code):
- Keyword-based classification
- Vulnerability type detection
- Subcategory identification

**Output:**
- Vulnerability type
- Confidence score
- Attack vectors
- Exploitable functions
- Exploit strategy

### Phase 3: Exploit Generation

**LLM-Powered Generation**

- **Agent Selection**: Routes to specialized agent based on vuln type
- **Context-Aware**: Uses analysis results and source code
- **LLM Generation**: Generates exploit with domain-specific prompting
- **Template Fallback**: Uses pre-built templates if LLM fails

**Feedback Loop** (if enabled):
- Initial exploit generation
- Execution and failure analysis
- Iterative refinement (up to 5 iterations)
- Best attempt selection

**Output:**
- Working exploit code
- Usage instructions
- Dependencies
- Configuration notes

### Phase 4: Validation

**Isolated Execution Testing**

- **Docker Containerization**: Creates isolated environment
- **Resource Limits**: CPU, memory, network constraints
- **Execution**: Runs exploit in sandbox
- **Evidence Collection**: Captures output, exit codes
- **Success Detection**: Identifies successful exploitation

**Output:**
- Validation status (success/failure)
- Execution logs
- Success indicators
- Evidence artifacts

### Phase 5: Reporting

**Comprehensive Documentation**

- **Executive Summary**: High-level findings
- **Vulnerability Details**: Full CVE information
- **Analysis Results**: Detailed vulnerability analysis
- **Exploit Documentation**: Code and usage instructions
- **Validation Evidence**: Execution results
- **Remediation Guidance**: Type-specific mitigation steps

**Output:**
- Markdown report in `reports/` directory
- Database record
- File path for reference

## Advanced Features

### 1. VFFinder Integration

**Research-Based Analysis** (ASE'24)

- 14.2% accuracy improvement from ICL-enhanced extraction
- 10.8% accuracy improvement from call graph analysis
- Multi-file vulnerability analysis
- Entity propagation through code dependencies

**Configuration:**
```python
orchestrator = Orchestrator(
    enable_vffinder=True,  # Enable VFFinder
)
```

### 2. Feedback Loop System

**Iterative Exploit Refinement**

- **Failure Analysis**: Classifies 8 error types
  - Syntax errors
  - Connection errors
  - Authentication failures
  - Timeout errors
  - Permission errors
  - Logic errors
  - Environment errors
  - Unknown errors

- **Technique Tracking**: Prevents repeated failed approaches
- **Prompt Builder**: Generates refinement prompts from failures
- **Convergence Detection**: Stops when no improvement

**Configuration:**
```python
orchestrator = Orchestrator(
    enable_feedback_loop=True,
    max_feedback_iterations=5,
)
```

### 3. Agent Discovery & Routing

**Automatic Component Discovery**

- Agents register capabilities on startup
- Orchestrator discovers available agents
- Requests routed based on action type
- Automatic fallback if agent unavailable

### 4. State Persistence

**Workflow Recovery**

- State stored in Redis
- Survives orchestrator restarts
- 24-hour TTL for workflows
- Resumable from any phase

### 5. Multi-LLM Support

**Flexible LLM Providers**

- **Anthropic Claude**: Default, recommended
  - Claude Sonnet 3.5/4: Best performance
  - High-quality code generation

- **OpenAI GPT**: Alternative option
  - GPT-4: Good performance
  - GPT-4 Turbo: Faster, lower cost

**Configuration:**
```bash
python autonomous_pipeline.py CVE-2024-12345 --llm-provider openai
```

## Configuration

### Environment Variables

```bash
# Required (choose one)
export ANTHROPIC_API_KEY=sk-ant-...
export OPENAI_API_KEY=sk-...

# Optional
export REDIS_HOST=localhost
export REDIS_PORT=6379
export DATABASE_URL=postgresql://...
```

### Configuration File

Edit `autonomous_config.yaml` to customize:

- Analysis parameters
- Generation settings
- Validation constraints
- Reporting options
- Performance tuning

## Troubleshooting

### Common Issues

#### 1. "No validator agents found"

**Problem**: ValidatorAgent not started

**Solution**:
```bash
# Validator requires Docker
docker --version  # Ensure Docker is installed

# Check Docker daemon
docker ps  # Should connect without errors
```

#### 2. "VFFinder initialization failed"

**Problem**: Missing LLM API keys

**Solution**:
```bash
# Set API key
export ANTHROPIC_API_KEY=your_key_here

# Or disable VFFinder
python autonomous_pipeline.py CVE-2024-12345 --no-vffinder
```

#### 3. "Workflow timeout"

**Problem**: Pipeline taking too long

**Solution**:
```bash
# Increase timeout
python autonomous_pipeline.py CVE-2024-12345 --timeout 1200

# Or skip validation
python autonomous_pipeline.py CVE-2024-12345 --skip-validation
```

#### 4. "Redis connection failed"

**Problem**: Redis not running

**Solution**:
```bash
# Start Redis
redis-server

# Or use custom Redis
export REDIS_HOST=custom-host
export REDIS_PORT=6380
```

### Debug Mode

Enable verbose logging:

```bash
python autonomous_pipeline.py CVE-2024-12345 --verbose
```

### Checking Workflow Status

```python
# Get status programmatically
status = await orchestrator.get_workflow_status(workflow_id)
print(f"State: {status['state']}")
print(f"Progress: {status['progress']}%")
```

## Performance Considerations

### Resource Requirements

- **CPU**: 4+ cores recommended
- **Memory**: 8GB+ RAM
- **Storage**: 10GB+ free space
- **Network**: Internet connection for CVE data and LLM APIs

### Optimization Tips

1. **Enable Caching**: Reduces repeated LLM calls
2. **Skip Validation**: For testing or when environment unavailable
3. **Disable VFFinder**: If source code not available
4. **Parallel Processing**: Enable in config for multiple CVEs

### Cost Considerations

**LLM API Costs** (approximate per CVE):

- **Anthropic Claude Sonnet**: $0.10 - $0.30
  - Analysis: ~1K tokens
  - Generation: ~2K tokens
  - Feedback loop: ~1K tokens/iteration

- **OpenAI GPT-4**: $0.15 - $0.40
  - Similar token usage
  - Slightly more expensive per token

**Cost Reduction:**
- Disable feedback loop: Saves ~50%
- Use templates only: $0 (no LLM calls)
- Cache results: Saves on repeated CVEs

## Examples

### Example 1: Full Autonomous Run

```bash
python autonomous_pipeline.py CVE-2024-1086

# Output:
# ===========================================================
# Autonomous CVE-to-Report Pipeline
# ===========================================================
# CVE ID: CVE-2024-1086
# Target: http://localhost:8080
# LLM Provider: anthropic
# VFFinder: Enabled
# Feedback Loop: Enabled
# Validation: Enabled
# ===========================================================
#
# Starting autonomous workflow...
#
# [INFO] Workflow started (ID: abc-123-def)
# [INFO] Phase 1: Scraping - ✓ (5.2s)
# [INFO] Phase 2: Analysis - ✓ (12.3s)
# [INFO] Phase 3: Generation - ✓ (8.7s)
# [INFO] Phase 4: Validation - ✓ (45.1s)
# [INFO] Phase 5: Reporting - ✓ (3.2s)
#
# ===========================================================
# Pipeline Results
# ===========================================================
# ✓ Status: SUCCESS
# ✓ Workflow ID: abc-123-def
# ✓ Total Time: 74.5 seconds
#
# Workflow completed all phases:
#   1. Scraping - ✓
#   2. Analysis - ✓
#   3. Generation - ✓
#   4. Validation - ✓
#   5. Reporting - ✓
#
# Check the 'reports/' directory for the generated security report.
# ===========================================================
```

### Example 2: Quick Test Run

```bash
# Skip validation for faster testing
python autonomous_pipeline.py CVE-2024-1086 \
    --skip-validation \
    --no-feedback-loop \
    --timeout 300
```

### Example 3: Production Run

```bash
# Full features with extended timeout
python autonomous_pipeline.py CVE-2024-1086 \
    --target https://production-target.com:443 \
    --timeout 1800 \
    --llm-provider anthropic \
    --verbose
```

## Future Enhancements

### Planned Features

- [ ] Parallel CVE processing
- [ ] Web UI for monitoring
- [ ] Custom agent plugins
- [ ] Distributed execution
- [ ] Advanced caching strategies
- [ ] Real-time notifications
- [ ] Metrics dashboard
- [ ] API endpoints for external integration

## Contributing

See `CONTRIBUTING.md` for guidelines on extending the autonomous system.

## License

See `LICENSE` file for details.

## Support

For issues or questions:
- Open an issue on GitHub
- Check existing documentation
- Review troubleshooting section

---

**Note**: This autonomous system is designed for security research and authorized testing only. Always obtain proper authorization before testing exploits against systems you don't own.
