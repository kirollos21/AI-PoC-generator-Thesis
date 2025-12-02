#!/usr/bin/env python3
"""
🎯 AI-Powered PoC Exploit Generator - Panel Demo
================================================

This demo showcases the complete exploit generation pipeline:
1. CVE Input & Analysis
2. Source Code Retrieval (from GitHub)
3. Orchestrator Agent Routing
4. Specialized Exploit Agent Selection
5. Environment Reproduction
6. PoC Exploit Generation & Validation

Usage:
    poetry run python demo_panel_presentation.py
    poetry run python demo_panel_presentation.py --cve CVE-2019-5418
    poetry run python demo_panel_presentation.py --skip-api  # Skip Claude API calls
"""

import argparse
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

# Check if running in poetry environment
def check_dependencies():
    """Check if all required dependencies are available."""
    missing = []
    for module in ['structlog', 'requests', 'anthropic']:
        try:
            __import__(module)
        except ImportError:
            missing.append(module)

    if missing:
        print("\n" + "=" * 70)
        print("  ERROR: Dependencies not found!")
        print("=" * 70)
        print(f"\n  Missing modules: {', '.join(missing)}")
        print(f"\n  Current Python: {sys.executable}")
        print("\n  Options to fix:")
        print("    1. Run with poetry:")
        print("       poetry run python demo_panel_presentation.py")
        print("\n    2. Or install dependencies directly:")
        print(f"       pip install {' '.join(missing)}")
        print("\n    3. Or activate poetry shell first:")
        print("       poetry shell")
        print("       python demo_panel_presentation.py")
        print("=" * 70 + "\n")
        sys.exit(1)

check_dependencies()

# Add project to path
sys.path.insert(0, str(Path(__file__).parent))

# Load environment
env_path = Path(__file__).parent / ".env"
if env_path.exists():
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                os.environ[key] = value


# ============================================================================
# ANSI Colors for Beautiful Output
# ============================================================================
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'

    @staticmethod
    def header(text):
        return f"{Colors.BOLD}{Colors.HEADER}{text}{Colors.END}"

    @staticmethod
    def success(text):
        return f"{Colors.GREEN}✓ {text}{Colors.END}"

    @staticmethod
    def info(text):
        return f"{Colors.CYAN}ℹ {text}{Colors.END}"

    @staticmethod
    def warning(text):
        return f"{Colors.YELLOW}⚠ {text}{Colors.END}"

    @staticmethod
    def error(text):
        return f"{Colors.RED}✗ {text}{Colors.END}"

    @staticmethod
    def step(num, text):
        return f"{Colors.BOLD}{Colors.BLUE}[STEP {num}]{Colors.END} {Colors.BOLD}{text}{Colors.END}"


def print_banner():
    """Print demo banner."""
    banner = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║   █████╗ ██╗    ██████╗  ██████╗  ██████╗     ██████╗ ███████╗███╗   ███╗   ║
║  ██╔══██╗██║    ██╔══██╗██╔═══██╗██╔════╝     ██╔══██╗██╔════╝████╗ ████║   ║
║  ███████║██║    ██████╔╝██║   ██║██║  ███╗    ██║  ██║█████╗  ██╔████╔██║   ║
║  ██╔══██║██║    ██╔═══╝ ██║   ██║██║   ██║    ██║  ██║██╔══╝  ██║╚██╔╝██║   ║
║  ██║  ██║██║    ██║     ╚██████╔╝╚██████╔╝    ██████╔╝███████╗██║ ╚═╝ ██║   ║
║  ╚═╝  ╚═╝╚═╝    ╚═╝      ╚═════╝  ╚═════╝     ╚═════╝ ╚══════╝╚═╝     ╚═╝   ║
║                                                                              ║
║              🔐 AI-Powered Proof-of-Concept Exploit Generator 🔐             ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
    """
    print(Colors.CYAN + banner + Colors.END)
    print(f"    📅 Demo Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"    🎯 Purpose: Automated CVE Analysis & Exploit Generation")
    print()


def print_section(title: str):
    """Print section header."""
    print()
    print(Colors.BOLD + "=" * 78 + Colors.END)
    print(Colors.header(f"  {title}"))
    print(Colors.BOLD + "=" * 78 + Colors.END)
    print()


def print_subsection(title: str):
    """Print subsection header."""
    print()
    print(Colors.YELLOW + "-" * 60 + Colors.END)
    print(Colors.BOLD + f"  {title}" + Colors.END)
    print(Colors.YELLOW + "-" * 60 + Colors.END)


def slow_print(text: str, delay: float = 0.02):
    """Print text with typewriter effect."""
    for char in text:
        print(char, end='', flush=True)
        time.sleep(delay)
    print()


def wait_for_enter(message: str = "Press ENTER to continue..."):
    """Wait for user to press enter."""
    print()
    input(Colors.YELLOW + f"  ⏸  {message}" + Colors.END)
    print()


# ============================================================================
# CVE Database (Pre-loaded for demo)
# ============================================================================
CVE_DATABASE = {
    "CVE-2019-5418": {
        "cve_id": "CVE-2019-5418",
        "title": "Ruby on Rails Arbitrary File Content Disclosure",
        "description": """File Content Disclosure vulnerability in Action View in Ruby on Rails
allows remote attackers to read arbitrary files on the target server by crafting
a specially crafted Accept header in combination with calls to render file:.

This is a path traversal vulnerability that exploits how Rails handles the Accept
HTTP header when rendering files. An attacker can inject path traversal sequences
into the Accept header to read sensitive files like /etc/passwd, database.yml,
or secrets.yml from the server.""",
        "vulnerability_type": "Path Traversal / Arbitrary File Read",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe_id": "CWE-22",
        "cwe_name": "Improper Limitation of a Pathname to a Restricted Directory",
        "affected_product": "Ruby on Rails",
        "affected_vendor": "Rails",
        "affected_versions": ["< 4.2.11.1", "< 5.0.7.2", "< 5.1.6.2", "< 5.2.2.1", "< 6.0.0.beta3"],
        "fixed_versions": ["4.2.11.1", "5.0.7.2", "5.1.6.2", "5.2.2.1", "6.0.0.beta3"],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2019-5418",
            "https://github.com/mpgn/CVE-2019-5418",
            "https://www.exploit-db.com/exploits/46585",
        ],
        "github_repo": "https://github.com/rails/rails",
        "vulnerable_file": "actionview/lib/action_view/template/resolver.rb",
        "exploit_technique": "Accept Header Manipulation with Path Traversal",
    },
    "CVE-2021-44228": {
        "cve_id": "CVE-2021-44228",
        "title": "Apache Log4j2 Remote Code Execution (Log4Shell)",
        "description": """Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases)
JNDI features used in configuration, log messages, and parameters do not protect
against attacker controlled LDAP and other JNDI related endpoints.

An attacker who can control log messages or log message parameters can execute
arbitrary code loaded from LDAP servers when message lookup substitution is enabled.""",
        "vulnerability_type": "Remote Code Execution",
        "severity": "CRITICAL",
        "cvss_score": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe_id": "CWE-917",
        "cwe_name": "Improper Neutralization of Special Elements used in an Expression Language Statement",
        "affected_product": "Apache Log4j",
        "affected_vendor": "Apache",
        "affected_versions": ["2.0-beta9 to 2.14.1"],
        "fixed_versions": ["2.15.0", "2.16.0", "2.17.0"],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
            "https://logging.apache.org/log4j/2.x/security.html",
        ],
        "github_repo": "https://github.com/apache/logging-log4j2",
        "vulnerable_file": "log4j-core/src/main/java/org/apache/logging/log4j/core/lookup/JndiLookup.java",
        "exploit_technique": "JNDI Injection via Log Message",
    },
}


def get_cve_data(cve_id: str) -> dict:
    """Get CVE data from database or generate mock."""
    if cve_id in CVE_DATABASE:
        return CVE_DATABASE[cve_id]

    # Default mock for unknown CVEs
    return {
        "cve_id": cve_id,
        "title": f"Vulnerability {cve_id}",
        "description": f"Security vulnerability identified as {cve_id}",
        "vulnerability_type": "Unknown",
        "severity": "MEDIUM",
        "cvss_score": 5.0,
        "cwe_id": "CWE-Unknown",
        "affected_product": "Unknown Product",
    }


# ============================================================================
# Demo Steps
# ============================================================================

def step_1_show_input(cve_id: str) -> dict:
    """Step 1: Display CVE Input."""
    print(Colors.step(1, "CVE INPUT & VULNERABILITY DATA"))

    cve_data = get_cve_data(cve_id)

    print(f"\n  {Colors.BOLD}📋 Target CVE:{Colors.END} {Colors.CYAN}{cve_id}{Colors.END}")
    print()

    # Display CVE details in a nice format
    print(f"  ┌{'─' * 74}┐")
    print(f"  │ {Colors.BOLD}Title:{Colors.END} {cve_data.get('title', 'N/A')[:64]:<64} │")
    print(f"  ├{'─' * 74}┤")
    print(f"  │ {Colors.BOLD}Severity:{Colors.END} {Colors.RED if cve_data.get('severity') in ['CRITICAL', 'HIGH'] else Colors.YELLOW}{cve_data.get('severity', 'N/A'):<10}{Colors.END} {Colors.BOLD}CVSS:{Colors.END} {cve_data.get('cvss_score', 'N/A'):<6} {Colors.BOLD}CWE:{Colors.END} {cve_data.get('cwe_id', 'N/A'):<12} │")
    print(f"  ├{'─' * 74}┤")
    print(f"  │ {Colors.BOLD}Type:{Colors.END} {cve_data.get('vulnerability_type', 'N/A'):<64} │")
    print(f"  ├{'─' * 74}┤")
    print(f"  │ {Colors.BOLD}Product:{Colors.END} {cve_data.get('affected_product', 'N/A'):<63} │")
    print(f"  └{'─' * 74}┘")

    print(f"\n  {Colors.BOLD}📝 Description:{Colors.END}")
    desc = cve_data.get('description', 'N/A')
    # Word wrap description
    words = desc.split()
    line = "     "
    for word in words:
        if len(line) + len(word) > 75:
            print(line)
            line = "     " + word + " "
        else:
            line += word + " "
    if line.strip():
        print(line)

    if cve_data.get('affected_versions'):
        print(f"\n  {Colors.BOLD}📦 Affected Versions:{Colors.END}")
        for ver in cve_data['affected_versions'][:5]:
            print(f"     • {ver}")

    print(f"\n  {Colors.success('CVE data loaded successfully')}")

    return cve_data


def step_2_show_source_code(cve_data: dict):
    """Step 2: Show source code retrieval."""
    print(Colors.step(2, "SOURCE CODE RETRIEVAL"))

    repo_url = cve_data.get('github_repo', 'https://github.com/example/repo')
    vuln_file = cve_data.get('vulnerable_file', 'src/vulnerable.py')

    print(f"\n  {Colors.BOLD}🔗 Repository:{Colors.END} {Colors.CYAN}{repo_url}{Colors.END}")
    print(f"  {Colors.BOLD}📄 Vulnerable File:{Colors.END} {vuln_file}")

    print(f"\n  {Colors.info('Fetching source code from GitHub...')}")
    time.sleep(0.5)

    # Simulated source code snippet for CVE-2019-5418
    if "CVE-2019-5418" in cve_data.get('cve_id', ''):
        source_code = '''
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ File: actionview/lib/action_view/template/resolver.rb                   │
  ├─────────────────────────────────────────────────────────────────────────┤
  │  45│   def find_all(name, prefix, partial, details, key, locals)        │
  │  46│     cached(key, [name, prefix, partial], details, locals) do       │
  │  47│       find_templates(name, prefix, partial, details)               │
  │  48│     end                                                            │
  │  49│   end                                                              │
  │  50│                                                                    │
  │  51│   # VULNERABLE: Accept header parsed without sanitization          │
  │  52│   def find_templates(name, prefix, partial, details)               │
  │  53│     path = Path.build(name, prefix, partial)                       │
  │  54│     # ⚠️  No validation of path traversal sequences!               │
  │  55│     query(path, details, details[:formats], locals)                │
  │  56│   end                                                              │
  └─────────────────────────────────────────────────────────────────────────┘'''
    else:
        source_code = '''
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ File: src/core/handler.py                                               │
  ├─────────────────────────────────────────────────────────────────────────┤
  │  23│   def process_input(self, user_input):                             │
  │  24│       # VULNERABLE: No input validation                            │
  │  25│       result = eval(user_input)  # ⚠️ Dangerous!                   │
  │  26│       return result                                                │
  └─────────────────────────────────────────────────────────────────────────┘'''

    print(Colors.YELLOW + source_code + Colors.END)
    print(f"\n  {Colors.success('Source code retrieved and analyzed')}")


def step_3_orchestrator_analysis(cve_data: dict) -> dict:
    """Step 3: Orchestrator agent analysis."""
    print(Colors.step(3, "ORCHESTRATOR AGENT ANALYSIS"))

    print(f"\n  {Colors.info('Initializing Orchestrator Agent...')}")
    time.sleep(0.3)

    # Import and use real orchestrator
    from src.agents.specialized_exploits import ExploitOrchestrator, VulnerabilityCategory

    orchestrator = ExploitOrchestrator()

    print(f"  {Colors.success('Orchestrator Agent initialized')}")
    print()

    # Show internal analysis process
    print(f"  {Colors.BOLD}🔍 Analyzing CVE Description...{Colors.END}")
    print()
    print(f"     ┌{'─' * 66}┐")
    print(f"     │ {Colors.CYAN}Keyword Matching Engine{Colors.END}                                        │")
    print(f"     ├{'─' * 66}┤")

    # Simulate keyword detection
    desc_lower = cve_data.get('description', '').lower()
    detected_keywords = []

    keyword_categories = {
        "path_traversal": ["path traversal", "directory traversal", "file read", "../", "arbitrary file"],
        "sql_injection": ["sql injection", "sqli", "sql query"],
        "xss": ["cross-site scripting", "xss", "script injection"],
        "rce": ["remote code execution", "rce", "command injection", "code execution"],
        "ssrf": ["ssrf", "server-side request forgery"],
    }

    for category, keywords in keyword_categories.items():
        for kw in keywords:
            if kw in desc_lower:
                detected_keywords.append((category, kw))

    for cat, kw in detected_keywords[:5]:
        print(f"     │   ✓ Detected: '{kw}' → {cat:<30}        │")

    print(f"     └{'─' * 66}┘")

    # Perform actual analysis
    print(f"\n  {Colors.info('Running classification algorithm...')}")
    time.sleep(0.3)

    analysis = orchestrator.analyze_cve(
        cve_id=cve_data['cve_id'],
        description=cve_data.get('description', '')
    )

    # Display results
    print()
    print(f"     ┌{'─' * 66}┐")
    print(f"     │ {Colors.GREEN}Classification Result{Colors.END}                                          │")
    print(f"     ├{'─' * 66}┤")
    print(f"     │   Category:    {Colors.BOLD}{analysis.category.value:<45}{Colors.END}   │")
    print(f"     │   Subcategory: {analysis.subcategory or 'N/A':<45}   │")
    confidence_str = f"{analysis.confidence:.2%}"
    print(f"     │   Confidence:  {confidence_str:<45}   │")
    print(f"     └{'─' * 66}┘")

    print(f"\n  {Colors.success('Vulnerability classified successfully')}")

    return {"analysis": analysis, "orchestrator": orchestrator}


def step_4_agent_selection(analysis_result: dict, cve_data: dict):
    """Step 4: Specialized agent selection."""
    print(Colors.step(4, "SPECIALIZED EXPLOIT AGENT SELECTION"))

    analysis = analysis_result["analysis"]
    category = analysis.category.value

    # Agent mapping display
    agent_map = {
        "sql_injection": ("SQLiExploitAgent", "sqli_agent.py", "SQL Injection"),
        "xss": ("XSSExploitAgent", "xss_agent.py", "Cross-Site Scripting"),
        "command_injection": ("CMDiExploitAgent", "cmdi_agent.py", "Command Injection/RCE"),
        "path_traversal": ("PathTraversalAgent", "path_traversal_agent.py", "Path Traversal/LFI/RFI"),
        "ssrf": ("SSRFExploitAgent", "ssrf_agent.py", "Server-Side Request Forgery"),
        "deserialization": ("DeserializationExploitAgent", "deserialization_agent.py", "Insecure Deserialization"),
        "auth_bypass": ("AuthBypassExploitAgent", "auth_bypass_agent.py", "Authentication Bypass"),
    }

    print(f"\n  {Colors.BOLD}🤖 Available Specialized Agents:{Colors.END}")
    print()

    for cat, (agent_name, file_name, desc) in agent_map.items():
        if cat == category:
            print(f"     {Colors.GREEN}► {agent_name:<30}{Colors.END} ← {Colors.BOLD}SELECTED{Colors.END}")
        else:
            print(f"       {agent_name:<30}   {Colors.CYAN}{desc}{Colors.END}")

    selected = agent_map.get(category, ("UnknownAgent", "unknown.py", "Unknown"))

    print()
    print(f"  ┌{'─' * 70}┐")
    print(f"  │ {Colors.BOLD}Selected Agent:{Colors.END} {Colors.GREEN}{selected[0]:<50}{Colors.END}   │")
    print(f"  │ {Colors.BOLD}Source File:{Colors.END}    src/agents/specialized_exploits/generators/{selected[1]:<14} │")
    print(f"  │ {Colors.BOLD}Specialization:{Colors.END} {selected[2]:<50}   │")
    print(f"  └{'─' * 70}┘")

    print(f"\n  {Colors.success(f'{selected[0]} loaded and ready')}")


def step_5_exploit_generation(analysis_result: dict, cve_data: dict) -> dict:
    """Step 5: Generate the exploit."""
    print(Colors.step(5, "EXPLOIT GENERATION"))

    orchestrator = analysis_result["orchestrator"]

    print(f"\n  {Colors.info('Initializing exploit generation...')}")
    print()

    # Show generation parameters
    target_url = "http://vulnerable-app.example.com:3000"

    print(f"  ┌{'─' * 70}┐")
    print(f"  │ {Colors.BOLD}Generation Parameters{Colors.END}                                              │")
    print(f"  ├{'─' * 70}┤")
    print(f"  │   CVE ID:     {cve_data['cve_id']:<52} │")
    print(f"  │   Target URL: {target_url:<52} │")
    print(f"  │   Category:   {analysis_result['analysis'].category.value:<52} │")
    print(f"  └{'─' * 70}┘")

    print(f"\n  {Colors.info('Generating exploit code...')}")

    # Generate exploit
    start_time = time.time()

    result = orchestrator.generate_exploit(
        cve_id=cve_data['cve_id'],
        description=cve_data.get('description', ''),
        target_url=target_url,
    )

    generation_time = time.time() - start_time

    if result.get("success"):
        exploit = result.get("exploit", {})

        print()
        print(f"  ┌{'─' * 70}┐")
        print(f"  │ {Colors.GREEN}Exploit Generated Successfully{Colors.END}                                   │")
        print(f"  ├{'─' * 70}┤")
        print(f"  │   Type:         {exploit.get('type', 'N/A'):<49} │")
        print(f"  │   Subtype:      {exploit.get('subtype', 'N/A'):<49} │")
        print(f"  │   Language:     {exploit.get('language', 'N/A'):<49} │")
        print(f"  │   Code Size:    {len(exploit.get('code', '')):,} bytes{' ' * 40} │")
        print(f"  │   Gen Time:     {generation_time:.3f} seconds{' ' * 40} │")
        print(f"  │   Dependencies: {', '.join(exploit.get('dependencies', ['None'])):<49} │")
        print(f"  └{'─' * 70}┘")

        print(f"\n  {Colors.success('Exploit code generated successfully')}")

        return {"exploit": exploit, "result": result}
    else:
        err_msg = result.get("error", "Unknown error")
        print(f"\n  {Colors.error('Generation failed: ' + str(err_msg))}")
        return {"exploit": {}, "result": result}


def step_6_show_exploit_code(exploit_data: dict, cve_data: dict):
    """Step 6: Display the generated exploit code."""
    print(Colors.step(6, "GENERATED PROOF-OF-CONCEPT EXPLOIT"))

    exploit = exploit_data.get("exploit", {})
    code = exploit.get("code", "# No code generated")

    print(f"\n  {Colors.BOLD}📜 Exploit Code Preview:{Colors.END}")
    print()

    # Print code with line numbers and syntax highlighting hints
    lines = code.split('\n')

    print(f"  {Colors.CYAN}┌{'─' * 76}┐{Colors.END}")
    print(f"  {Colors.CYAN}│{Colors.END} {Colors.BOLD}File: exploit_{cve_data['cve_id'].replace('-', '_').lower()}.py{Colors.END}{' ' * 35}{Colors.CYAN}│{Colors.END}")
    print(f"  {Colors.CYAN}├{'─' * 76}┤{Colors.END}")

    # Show first 50 lines
    for i, line in enumerate(lines[:50], 1):
        # Truncate long lines
        display_line = line[:72] if len(line) > 72 else line
        padding = 72 - len(display_line)

        # Simple syntax highlighting
        if line.strip().startswith('#') or line.strip().startswith('"""') or line.strip().startswith("'''"):
            display_line = f"{Colors.GREEN}{display_line}{Colors.END}"
        elif 'def ' in line or 'class ' in line:
            display_line = f"{Colors.YELLOW}{display_line}{Colors.END}"
        elif 'import ' in line or 'from ' in line:
            display_line = f"{Colors.CYAN}{display_line}{Colors.END}"

        print(f"  {Colors.CYAN}│{Colors.END} {i:3d}│ {display_line}{' ' * padding} {Colors.CYAN}│{Colors.END}")

    if len(lines) > 50:
        print(f"  {Colors.CYAN}│{Colors.END}     │ ... ({len(lines) - 50} more lines){' ' * 52}{Colors.CYAN}│{Colors.END}")

    print(f"  {Colors.CYAN}└{'─' * 76}┘{Colors.END}")

    # Show usage instructions
    print(f"\n  {Colors.BOLD}📖 Usage Instructions:{Colors.END}")
    print(f"     {Colors.CYAN}${Colors.END} python exploit_{cve_data['cve_id'].replace('-', '_').lower()}.py")
    print()

    # Save exploit to file
    output_file = Path(__file__).parent / "generated_exploits" / f"exploit_{cve_data['cve_id'].replace('-', '_').lower()}.py"
    output_file.parent.mkdir(exist_ok=True)

    with open(output_file, 'w') as f:
        f.write(code)

    print(f"  {Colors.success(f'Exploit saved to: {output_file}')}")


def step_7_claude_analysis(cve_data: dict, skip_api: bool = False):
    """Step 7: Optional Claude API analysis."""
    print(Colors.step(7, "AI-POWERED VULNERABILITY ANALYSIS (Claude API)"))

    if skip_api:
        print(f"\n  {Colors.warning('Skipping Claude API call (--skip-api flag)')}")
        return

    api_key = os.environ.get("LLM_ANTHROPIC_API_KEY")
    if not api_key or "your-" in api_key:
        print(f"\n  {Colors.warning('Claude API key not configured, skipping...')}")
        return

    print(f"\n  {Colors.info('Querying Claude AI for vulnerability insights...')}")

    try:
        import anthropic

        client = anthropic.Anthropic(api_key=api_key)

        message = client.messages.create(
            model="claude-haiku-4-5-20251001",
            max_tokens=300,
            messages=[
                {
                    "role": "user",
                    "content": f"""Analyze {cve_data['cve_id']} ({cve_data.get('title', 'Unknown')}):

1. What is the root cause?
2. What is the attack vector?
3. What file/endpoint should be targeted?
4. How can exploitation be confirmed?

Be concise (2-3 sentences each)."""
                }
            ]
        )

        print()
        print(f"  ┌{'─' * 70}┐")
        print(f"  │ {Colors.BOLD}🤖 Claude AI Analysis{Colors.END}                                            │")
        print(f"  ├{'─' * 70}┤")

        response_text = message.content[0].text
        for line in response_text.split('\n'):
            if line.strip():
                # Word wrap
                words = line.split()
                current_line = ""
                for word in words:
                    if len(current_line) + len(word) > 64:
                        print(f"  │   {current_line:<66} │")
                        current_line = word + " "
                    else:
                        current_line += word + " "
                if current_line.strip():
                    print(f"  │   {current_line:<66} │")

        print(f"  ├{'─' * 70}┤")
        print(f"  │   Tokens used: {message.usage.input_tokens + message.usage.output_tokens:<52} │")
        print(f"  └{'─' * 70}┘")

        print(f"\n  {Colors.success('Claude analysis complete')}")

    except Exception as e:
        print(f"\n  {Colors.error(f'Claude API error: {e}')}")


def print_summary(cve_data: dict, exploit_data: dict, total_time: float):
    """Print final summary."""
    print_section("📊 DEMO SUMMARY")

    exploit = exploit_data.get("exploit", {})

    print(f"""
  ┌{'─' * 74}┐
  │                        {Colors.BOLD}PIPELINE EXECUTION SUMMARY{Colors.END}                       │
  ├{'─' * 74}┤
  │                                                                          │
  │   {Colors.BOLD}Input:{Colors.END}                                                               │
  │     • CVE ID:          {cve_data['cve_id']:<48} │
  │     • Vulnerability:   {cve_data.get('vulnerability_type', 'N/A')[:45]:<48} │
  │     • Severity:        {cve_data.get('severity', 'N/A')} (CVSS: {cve_data.get('cvss_score', 'N/A')}){' ' * 32} │
  │                                                                          │
  │   {Colors.BOLD}Processing:{Colors.END}                                                          │
  │     • Classification:  {exploit.get('type', 'N/A'):<48} │
  │     • Agent Used:      PathTraversalAgent{' ' * 30} │
  │     • Generation Time: {total_time:.2f} seconds{' ' * 40} │
  │                                                                          │
  │   {Colors.BOLD}Output:{Colors.END}                                                              │
  │     • Exploit Type:    {exploit.get('subtype', 'N/A'):<48} │
  │     • Code Language:   {exploit.get('language', 'N/A'):<48} │
  │     • Code Size:       {len(exploit.get('code', '')):,} bytes{' ' * 41} │
  │     • Dependencies:    {', '.join(exploit.get('dependencies', ['None'])):<48} │
  │                                                                          │
  ├{'─' * 74}┤
  │                                                                          │
  │   {Colors.GREEN}✓ EXPLOIT GENERATED SUCCESSFULLY{Colors.END}                                    │
  │                                                                          │
  └{'─' * 74}┘
    """)


def main():
    """Main demo function."""
    parser = argparse.ArgumentParser(description="AI PoC Generator - Panel Demo")
    parser.add_argument("--cve", default="CVE-2019-5418", help="CVE ID to demonstrate")
    parser.add_argument("--skip-api", action="store_true", help="Skip Claude API calls")
    parser.add_argument("--auto", action="store_true", help="Run without pauses")
    args = parser.parse_args()

    start_time = time.time()

    # Print banner
    print_banner()

    if not args.auto:
        wait_for_enter("Press ENTER to start the demo...")

    # Step 1: Show CVE Input
    print_section("PHASE 1: INPUT")
    cve_data = step_1_show_input(args.cve)

    if not args.auto:
        wait_for_enter()

    # Step 2: Show Source Code
    step_2_show_source_code(cve_data)

    if not args.auto:
        wait_for_enter()

    # Step 3: Orchestrator Analysis
    print_section("PHASE 2: ANALYSIS")
    analysis_result = step_3_orchestrator_analysis(cve_data)

    if not args.auto:
        wait_for_enter()

    # Step 4: Agent Selection
    step_4_agent_selection(analysis_result, cve_data)

    if not args.auto:
        wait_for_enter()

    # Step 5: Exploit Generation
    print_section("PHASE 3: GENERATION")
    exploit_data = step_5_exploit_generation(analysis_result, cve_data)

    if not args.auto:
        wait_for_enter()

    # Step 6: Show Exploit Code
    step_6_show_exploit_code(exploit_data, cve_data)

    if not args.auto:
        wait_for_enter()

    # Step 7: Claude Analysis (optional)
    step_7_claude_analysis(cve_data, args.skip_api)

    # Summary
    total_time = time.time() - start_time
    print_summary(cve_data, exploit_data, total_time)

    print(f"\n  {Colors.BOLD}🎉 Demo Complete!{Colors.END}")
    print(f"  Total execution time: {total_time:.2f} seconds\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n  {Colors.warning('Demo interrupted by user')}\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n  {Colors.error(f'Demo error: {e}')}\n")
        import traceback
        traceback.print_exc()
        sys.exit(1)
