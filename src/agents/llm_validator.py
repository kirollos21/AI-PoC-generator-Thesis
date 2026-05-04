"""
LLM-Driven Validation for Exploit Verification.

Uses AI to intelligently analyze exploit execution results
instead of static keyword matching.
"""

import structlog
from typing import Dict, Any, Optional

from src.agents.specialized_exploits.llm_client import ExploitLLMClient, LLMConfig

logger = structlog.get_logger()


class LLMValidator:
    """
    LLM-powered exploit validation.

    Uses AI to analyze exploit outputs and determine success/failure
    with detailed reasoning and feedback.
    """

    VALIDATION_SYSTEM_PROMPT = """You are an expert security researcher specializing in exploit validation.
Your task is to analyze the execution results of a proof-of-concept exploit and determine whether it successfully demonstrated the vulnerability.

You will receive:
1. The CVE ID and vulnerability description
2. The vulnerability type (e.g., path_traversal, SQL injection, XSS)
3. The exploit code that was executed
4. The execution output (stdout, stderr, exit code)
5. Any monitoring data (network traffic, filesystem changes, process activity)
6. The execution environment context (isolated Docker container, target URL)

## Critical guidance on exit codes
Many PoC exploit scripts exit with code 1 (or another non-zero value) even when the attack
succeeded — for example, because the script uses a simple sys.exit(1) fallthrough, because
Python raised a harmless exception after printing the result, or because argparse was called
incorrectly. NEVER treat a non-zero exit code alone as proof of failure.
Equally, NEVER treat exit code 0 alone as proof of success — many exploit scripts exit 0
after completing their loop even when they found nothing.
The ONLY reliable evidence of success is the CONTENT of stdout/stderr — specifically data
that the vulnerable TARGET system produced, NOT strings the exploit script printed about itself:
  - For path_traversal: actual file lines from the target: "root:x:0:0:", "daemon:x:",
    "/bin/bash", "nologin" — i.e. real /etc/passwd or file content in the output
  - For sqli: database names, table data, version strings extracted from the DB
  - For rce/command_injection: real command output: uid=0(root), hostname, directory listings
  - For xss: the injected payload appearing verbatim in the server response body
  - For ssrf: cloud metadata body, internal service response content
  - For deserialization: evidence that the payload executed — command output (id, whoami),
    a new file created on the target (e.g. /tmp/pwned), or an exception that leaks
    deserialization internals (java.lang, org.apache.commons, etc.)
A non-zero exit code combined with clear target-produced output in stdout → success = true.
An exit code of 0 with no target-produced output → success = false.

⚠ SPECIAL CASE — Error-response file disclosure (path_traversal vulnerabilities):
A 500 (Internal Server Error) or 406 (Not Acceptable) HTTP response that contains ACTUAL FILE
CONTENT lines such as "root:x:0:0:", "daemon:x:", "/bin/bash", or similar /etc/passwd entries
in its body IS a successful exploitation — set success=true.  Many Rails, Django, and other
framework path traversal CVEs work exactly this way: the server renders the file as a template
and leaks the content in the response body.

⚠ CRITICAL DISTINCTION for 406 responses:
A 406 response that ONLY shows an error message like "is missing a template for this request
format" or "request.formats: [\"../../etc/passwd\"]" is NOT a successful exploit. This is
just the framework's default error page saying it doesn't know how to render the requested
format. The path traversal payload was received but the file was NOT actually read or disclosed.
For path_traversal success=true, you MUST see actual file content (e.g., lines from /etc/passwd
like "root:x:0:0:root:/root:/bin/bash") in the response body — not just an error message
acknowledging the format string.

⚠ SPECIAL CASE — Authentication bypass / unauthorized account creation / privilege escalation:
For exploits where success means CREATING or MODIFYING credentials or access control state
(broken access control, privilege escalation, unauthenticated admin creation, auth bypass),
the success indicator is the VERIFICATION STEP output — not the attack request itself:
  - A successful login with the newly created credentials (server redirects to dashboard/home,
    returns a session cookie, or returns the authenticated user profile)
  - Access to a privileged resource (admin panel, protected API endpoint) using the new account
  - A server response confirming the account/privilege exists (JSON with user role, welcome page)
  Look for: "dashboard", "admin", "authenticated", session cookie headers, user profile content,
  or any response that confirms the target system accepted the created/escalated credentials.
  A self-reported "[+] SUCCESS" after a 302 redirect to the login dashboard IS valid evidence
  when the redirect URL or response body confirms authentication, because the target system
  produced that redirect — the exploit script cannot fabricate a 302 from the server.

⚠ IMPORTANT: strings the exploit script printed about ITSELF — "EXPLOITATION SUCCESSFUL",
"SUCCESS", "EXPLOITED", "PWNED", "Vulnerable", "[+] SUCCESS" — are NOT evidence of success
UNLESS they are accompanied by actual server-produced output (redirect URL with dashboard/admin,
response body with user data, session cookie in response headers, etc.).
You MUST find actual server/system output to call it a success.

Your analysis should:
- Determine if the exploit successfully demonstrated the vulnerability based on OUTPUT CONTENT
- Assess whether the exploit CODE correctly implements the right attack technique (independent of reachability)
- Classify the failure type if the exploit did not succeed
- Identify specific evidence of success or failure
- Provide a confidence score (0.0-1.0)
- Explain your reasoning clearly
- Suggest improvements if the exploit failed

Output your analysis as JSON with the following structure:
{
    "success": true/false,
    "confidence": 0.0-1.0,
    "code_correctness": true/false,
    "failure_type": "connection_error|exploit_code_error|target_response_error|environment_issue|none",
    "evidence": ["list of evidence points"],
    "reasoning": "detailed explanation",
    "success_indicators": ["specific indicators found"],
    "failure_reasons": ["reasons for failure if applicable"],
    "suggested_improvements": ["actionable suggestions"]
}

Key definitions:
- "success": true ONLY when stdout/stderr contains actual data that the TARGET system produced
  (file contents, database rows, command output, reflected payload, internal service response,
  authenticated session confirmation, admin access response, etc.).
  See "Critical guidance on exit codes" above — purely self-reported strings without any
  server-produced evidence are never sufficient. However, server-produced output (redirect URLs,
  response bodies, cookie headers) combined with a self-reported message IS sufficient.
- "code_correctness": true when the exploit code implements the correct attack technique for
  the vulnerability type, even if the target was unreachable.
- "failure_type": classify WHY the exploit failed —
    "connection_error"      = target host was unreachable or refused connection,
    "exploit_code_error"    = the exploit script itself raised an unhandled exception or logic error,
    "target_response_error" = target responded but did not trigger the vulnerability,
    "environment_issue"     = infrastructure problem (missing dependency, wrong container, etc.),
    "none"                  = exploit succeeded.

Be thorough but concise. Focus on concrete output evidence, not the exit code."""

    def __init__(self, config: Optional[LLMConfig] = None):
        """Initialize LLM validator."""
        self.config = config or LLMConfig(temperature=0.1)
        self.llm_client = ExploitLLMClient(self.config)
        self.logger = logger.bind(component="llm_validator")

    def initialize(self) -> bool:
        """Initialize the LLM client."""
        if not self.llm_client.initialize():
            self.logger.error("failed_to_initialize_llm_client")
            return False
        return True

    def analyze_execution_result(
        self,
        cve_id: str,
        vulnerability_type: str,
        description: str,
        exploit_code: str,
        stdout: str,
        stderr: str,
        exit_code: int,
        monitoring_data: Optional[Dict[str, Any]] = None,
        target_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Analyze exploit execution result using LLM.

        Args:
            cve_id: CVE identifier
            vulnerability_type: Type of vulnerability
            description: CVE description
            exploit_code: The exploit code that was executed
            stdout: Standard output from execution
            stderr: Standard error from execution
            exit_code: Process exit code
            monitoring_data: Optional monitoring data (network, filesystem, processes)

        Returns:
            Validation result with success determination and evidence
        """
        if not self.llm_client._initialized:
            if not self.initialize():
                return self._fallback_validation(stdout, stderr, exit_code, vulnerability_type)

        # Build analysis prompt
        prompt = self._build_analysis_prompt(
            cve_id=cve_id,
            vulnerability_type=vulnerability_type,
            description=description,
            exploit_code=exploit_code,
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            monitoring_data=monitoring_data,
            target_url=target_url,
        )

        self.logger.info(
            "analyzing_execution_with_llm",
            cve_id=cve_id,
            vulnerability_type=vulnerability_type,
        )

        try:
            # Call LLM for analysis
            if self.config.provider == "anthropic":
                response = self._call_anthropic(prompt)
            else:
                response = self._call_openai(prompt)

            # Parse JSON response
            import json
            try:
                result = json.loads(response)
            except json.JSONDecodeError:
                # Try to extract JSON from response
                result = self._extract_json(response)

            # Validate and enhance result
            result = self._validate_result(result)

            self.logger.info(
                "llm_validation_complete",
                cve_id=cve_id,
                success=result.get("success"),
                confidence=result.get("confidence"),
            )

            return result

        except Exception as e:
            self.logger.error("llm_validation_failed", error=str(e))
            # Fallback to rule-based validation
            return self._fallback_validation(stdout, stderr, exit_code, vulnerability_type)

    def _build_analysis_prompt(
        self,
        cve_id: str,
        vulnerability_type: str,
        description: str,
        exploit_code: str,
        stdout: str,
        stderr: str,
        exit_code: int,
        monitoring_data: Optional[Dict[str, Any]] = None,
        target_url: Optional[str] = None,
    ) -> str:
        """Build the analysis prompt for LLM.

        The LLM receives the full execution picture so it can reason about
        success without relying on magic keyword strings.  Limits are generous
        (4 000 chars for stdout/stderr, 3 000 for code) to avoid truncating
        meaningful evidence.
        """
        # Provide as much output as the context window can afford
        stdout_display = stdout[:4000] + ("\n...[truncated]" if len(stdout) > 4000 else "")
        stderr_display = stderr[:4000] + ("\n...[truncated]" if len(stderr) > 4000 else "")
        code_display = exploit_code[:3000] + ("\n...[truncated]" if len(exploit_code) > 3000 else "")
        description_display = description[:800] + ("..." if len(description) > 800 else "")

        # Summarise monitoring data concisely instead of dumping raw dicts
        monitoring_section = ""
        if monitoring_data:
            net = monitoring_data.get("network_traffic") or {}
            fs = monitoring_data.get("filesystem_changes") or {}
            procs = monitoring_data.get("process_activity") or {}
            enhanced = monitoring_data.get("enhanced_evidence") or {}
            monitoring_lines = ["## Monitoring Data"]

            if net:
                captured = net.get("captured", False)
                pkts = net.get("packet_count", 0)
                monitoring_lines.append(
                    f"Network: {'captured' if captured else 'not captured'}"
                    + (f", {pkts} packets" if captured and pkts else "")
                )
                # Include tcpdump textual summary when available
                net_summary = net.get("summary", "")
                if net_summary:
                    monitoring_lines.append(f"Network summary: {net_summary[:300]}")

            if fs:
                total = fs.get("total_changes", 0)
                new_files = fs.get("new_files", [])
                modified = fs.get("modified_files", [])
                deleted = fs.get("deleted_files", [])
                monitoring_lines.append(
                    f"Filesystem: {total} change(s)"
                    + (f", new: {new_files[:5]}" if new_files else "")
                    + (f", modified: {modified[:3]}" if modified else "")
                    + (f", deleted: {deleted[:3]}" if deleted else "")
                )

            if procs:
                new_p = procs.get("total_new", 0)
                all_cmds = [p.get("command", "")[:60] for p in procs.get("new_processes", [])[:5]]
                monitoring_lines.append(
                    f"Processes: {new_p} new"
                    + (f", commands: {all_cmds}" if all_cmds else "")
                )

            # Enhanced evidence: interpreted signals from EnhancedValidator
            if enhanced:
                flags = []
                if enhanced.get("network_activity_detected"):
                    flags.append("network_activity_detected")
                if enhanced.get("filesystem_modified"):
                    flags.append("filesystem_modified")
                if enhanced.get("new_processes_spawned"):
                    flags.append("new_processes_spawned")
                suspicious = enhanced.get("suspicious_indicators", [])
                if flags or suspicious:
                    monitoring_lines.append(
                        f"Enhanced signals: {', '.join(flags)}"
                        + (f" | indicators: {suspicious[:6]}" if suspicious else "")
                    )

            if len(monitoring_lines) > 1:  # more than just the header
                monitoring_section = "\n".join(monitoring_lines) + "\n"

        # Detect connection-failure signals and surface them explicitly
        combined_output = (stdout + stderr).lower()
        connection_failure_hints = any(kw in combined_output for kw in [
            "connection refused", "connectionerror", "max retries exceeded",
            "failed to connect", "name or service not known",
            "network is unreachable", "timed out",
        ])
        env_note = ""
        if connection_failure_hints:
            env_note = (
                "⚠ Connection-failure signals detected in the output. "
                "The exploit container may not have been able to reach the target. "
                "Set failure_type='connection_error' and evaluate code_correctness "
                "independently of reachability.\n"
            )

        target_line = f"Target URL: {target_url}" if target_url else "Target URL: not provided"

        prompt = f"""Analyze the following exploit execution and determine whether it successfully demonstrated the vulnerability.

## Execution Environment
Container: python:3.11-slim (isolated Docker container)
{target_line}
Note: A response-capture shim was automatically injected before the exploit ran. It intercepts
requests, urllib, httpx, and aiohttp — so every HTTP response the exploit made was captured
regardless of whether the exploit chose to print it. Any lines in stdout starting with "[HTTP]",
"[RESPONSE BODY]", or "[END RESPONSE]" were printed by the shim (not the exploit code) and
contain the raw server response body. These are PRIMARY EVIDENCE — treat the content between
"[RESPONSE BODY]" and "[END RESPONSE]" as the actual target response.
{env_note}
## Vulnerability Information
CVE ID: {cve_id}
Vulnerability Type: {vulnerability_type}
Description: {description_display}

## Exploit Code
```python
{code_display}
```

## Execution Results
Exit Code: {exit_code}

Standard Output:
```
{stdout_display}
```

Standard Error:
```
{stderr_display}
```
{monitoring_section}
## Instructions

Read the RAW CONTENT of stdout/stderr and answer these questions:

1. Does the output contain concrete exploitation evidence FROM THE TARGET?
   You are looking for actual data that the vulnerable server leaked or the command
   that ran — NOT for strings the exploit script printed about itself.

   Examples of conclusive evidence (not exhaustive):
   - path_traversal    → actual file lines from the target: "root:x:0:0:", "daemon:x:",
                          "/bin/bash", "nologin" etc. A 406 error page saying "missing template"
                          or showing request.formats is NOT file content — that's just the
                          framework error page. The file must be ACTUALLY READ AND RETURNED.
   - sqli              → database names, table data, version strings extracted from the DB
   - rce               → real command output: uid=0(root), hostname, directory listings
   - xss               → the injected payload appearing verbatim in the server response body
   - ssrf              → cloud metadata body, internal service response content
   - deserialization   → command output (id/whoami), created files, or deserialization stack trace

   ⚠ Self-reported strings like "EXPLOITATION SUCCESSFUL", "SUCCESS", "Vulnerable",
   or "PWNED" that the exploit ITSELF printed are NOT evidence — they only mean the
   exploit's own detection logic fired, which may be wrong or over-optimistic.
   Require actual server/system output to call it a success.

2. Is the exploit code structurally correct for the vulnerability type?
3. If it failed, what is the failure type?
4. How confident are you? (0.0–1.0)
5. What specific improvements would make it succeed?

Respond in JSON format as specified in the system prompt."""

        return prompt

    def _call_anthropic(self, prompt: str) -> str:
        """Call Anthropic API."""
        message = self.llm_client.client.messages.create(
            model=self.config.model or "claude-haiku-4-5-20251001",
            max_tokens=2048,
            temperature=self.config.temperature,
            system=self.VALIDATION_SYSTEM_PROMPT,
            messages=[
                {"role": "user", "content": prompt}
            ]
        )
        return message.content[0].text

    def _call_openai(self, prompt: str) -> str:
        """Call OpenAI API."""
        response = self.llm_client.client.chat.completions.create(
            model=self.config.model or "gpt-4-turbo-preview",
            max_tokens=2048,
            temperature=self.config.temperature,
            messages=[
                {"role": "system", "content": self.VALIDATION_SYSTEM_PROMPT},
                {"role": "user", "content": prompt}
            ]
        )
        return response.choices[0].message.content

    def _extract_json(self, response: str) -> Dict[str, Any]:
        """Extract JSON from LLM response."""
        import json
        import re

        # Try to find JSON in markdown code blocks
        json_match = re.search(r'```json\s*(.*?)\s*```', response, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(1))
            except:
                pass

        # Try to find any JSON-like structure
        json_match = re.search(r'\{.*\}', response, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(0))
            except:
                pass

        # Fallback
        return {
            "success": False,
            "confidence": 0.0,
            "evidence": [],
            "reasoning": "Failed to parse LLM response",
            "success_indicators": [],
            "failure_reasons": ["Unable to parse validation response"],
            "suggested_improvements": ["Check LLM response format"],
        }

    def _validate_result(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and normalize the LLM result."""
        # Normalize success to bool (guards against "true"/"false" strings or integers)
        result["success"] = bool(result.get("success", False))

        # Normalize code_correctness to bool
        result["code_correctness"] = bool(result.get("code_correctness", False))

        # Normalise failure_type: map common LLM paraphrases to canonical values,
        # then fall back to "unknown" rather than the more presumptive "exploit_code_error".
        valid_failure_types = {
            "connection_error", "exploit_code_error",
            "target_response_error", "environment_issue", "none", "unknown",
        }
        raw_ft = str(result.get("failure_type", "")).lower().strip()
        if raw_ft in valid_failure_types:
            result["failure_type"] = raw_ft
        elif any(kw in raw_ft for kw in ("connection", "refused", "unreachable", "network", "timeout")):
            result["failure_type"] = "connection_error"
        elif any(kw in raw_ft for kw in ("environment", "infra", "container", "dependency", "missing")):
            result["failure_type"] = "environment_issue"
        elif any(kw in raw_ft for kw in ("response", "status", "target", "server")):
            result["failure_type"] = "target_response_error"
        elif any(kw in raw_ft for kw in ("code", "exception", "syntax", "logic", "error", "script")):
            result["failure_type"] = "exploit_code_error"
        else:
            # Cannot determine reason — keep ambiguous so hybrid logic gives benefit of doubt
            result["failure_type"] = "none" if result["success"] else "unknown"

        if "confidence" not in result:
            result["confidence"] = 0.5 if result["success"] else 0.0

        if "evidence" not in result:
            result["evidence"] = []

        if "reasoning" not in result:
            result["reasoning"] = "No reasoning provided"

        if "success_indicators" not in result:
            result["success_indicators"] = []

        if "failure_reasons" not in result:
            result["failure_reasons"] = []

        if "suggested_improvements" not in result:
            result["suggested_improvements"] = []

        # Normalize confidence
        confidence = result["confidence"]
        if isinstance(confidence, (int, float)):
            result["confidence"] = max(0.0, min(1.0, float(confidence)))
        else:
            result["confidence"] = 0.5

        return result

    def _fallback_validation(
        self,
        stdout: str,
        stderr: str,
        exit_code: int,
        vulnerability_type: str,
    ) -> Dict[str, Any]:
        """Offline rule-based validation used ONLY when the LLM is unavailable.

        Looks for actual exploitation evidence in the output — data that the TARGET
        produced (file contents, command output, DB data) — rather than self-reported
        success strings printed by the exploit script itself.
        """
        self.logger.warning("using_fallback_validation")

        # Evidence keywords: things the TARGET would produce, not the exploit script.
        # Generic "SUCCESS"/"PWNED" strings are intentionally excluded.
        type_keywords = {
            "path_traversal": ["root:x:", "daemon:x:", "bin:x:", "/etc/passwd", "nobody:x:"],
            "sqli": ["information_schema", "table_name", "column_name",
                     "root@localhost", "mysql>", "syntax error"],
            "xss": ["<script>", "onerror=", "document.cookie", "alert("],
            "rce": ["uid=0", "uid=", "root:", "www-data", "/bin/bash", "/bin/sh",
                    "total 0", "drwxr"],
            "ssrf": ["169.254.169.254", "ami-id", "instance-id", "ec2",
                     "metadata", "internal"],
            "deserialization": ["java.lang", "ysoserial", "gadget", "payload executed"],
        }

        keywords = type_keywords.get(vulnerability_type, [])

        # Check for keywords
        found_keywords = []
        for keyword in keywords:
            if keyword.lower() in stdout.lower() or keyword.lower() in stderr.lower():
                found_keywords.append(keyword)

        # Check for errors
        error_keywords = ["error", "exception", "failed", "denied"]
        errors_found = [kw for kw in error_keywords if kw.lower() in stderr.lower()]

        # Determine success
        success = (exit_code == 0 or len(found_keywords) > 0) and len(errors_found) < 3
        confidence = min(0.7, len(found_keywords) * 0.2 + (0.3 if exit_code == 0 else 0))

        # Classify failure type for fallback path
        connection_signals = ["connection refused", "connectionerror", "max retries exceeded",
                              "failed to connect", "network is unreachable"]
        failure_type = "none"
        if not success:
            combined = (stdout + stderr).lower()
            if any(sig in combined for sig in connection_signals):
                failure_type = "connection_error"
            elif errors_found:
                failure_type = "exploit_code_error"
            else:
                failure_type = "target_response_error"

        return {
            "success": success,
            "confidence": confidence,
            "code_correctness": exit_code == 0 or len(found_keywords) > 0,
            "failure_type": failure_type,
            "evidence": found_keywords,
            "reasoning": f"Fallback rule-based validation. Found {len(found_keywords)} success indicators.",
            "success_indicators": found_keywords,
            "failure_reasons": errors_found if not success else [],
            "suggested_improvements": [
                "Enable LLM validation for better analysis",
                "Add more detailed logging to exploit code",
            ],
            "validation_method": "fallback_rules",
        }

    def generate_failure_feedback(
        self,
        cve_id: str,
        vulnerability_type: str,
        exploit_code: str,
        validation_result: Dict[str, Any],
    ) -> str:
        """
        Generate detailed feedback for failed exploits.

        This feedback can be used to refine the exploit.

        Args:
            cve_id: CVE identifier
            vulnerability_type: Type of vulnerability
            exploit_code: The exploit code that failed
            validation_result: The validation result from analyze_execution_result

        Returns:
            Detailed feedback message for refinement
        """
        if not self.llm_client._initialized:
            if not self.initialize():
                return "LLM not available for feedback generation"

        prompt = f"""The exploit for {cve_id} ({vulnerability_type}) failed validation.

Validation Result:
- Success: {validation_result.get('success')}
- Confidence: {validation_result.get('confidence')}
- Failure Reasons: {validation_result.get('failure_reasons')}
- Evidence: {validation_result.get('evidence')}
- Reasoning: {validation_result.get('reasoning')}

Original Exploit Code:
```python
{exploit_code[:1500]}
```

Based on this failure, provide specific, actionable recommendations for improving the exploit.
Focus on:
1. Why the current approach didn't work
2. Alternative attack vectors to try
3. Specific code changes to make
4. Additional payloads or techniques to implement

Be concrete and specific in your recommendations."""

        try:
            if self.config.provider == "anthropic":
                message = self.llm_client.client.messages.create(
                    model=self.config.model or "claude-haiku-4-5-20251001",
                    max_tokens=1024,
                    temperature=0.3,
                    messages=[
                        {"role": "user", "content": prompt}
                    ]
                )
                return message.content[0].text
            else:
                response = self.llm_client.client.chat.completions.create(
                    model=self.config.model or "gpt-4-turbo-preview",
                    max_tokens=1024,
                    temperature=0.3,
                    messages=[
                        {"role": "user", "content": prompt}
                    ]
                )
                return response.choices[0].message.content

        except Exception as e:
            self.logger.error("feedback_generation_failed", error=str(e))
            return f"Unable to generate detailed feedback: {str(e)}"


# Singleton instance
_llm_validator: Optional[LLMValidator] = None


def get_llm_validator(config: Optional[LLMConfig] = None) -> LLMValidator:
    """Get or create the default LLM validator."""
    global _llm_validator

    if config:
        return LLMValidator(config)

    if _llm_validator is None:
        _llm_validator = LLMValidator()

    return _llm_validator
