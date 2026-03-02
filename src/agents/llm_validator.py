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

Your analysis should:
- Determine if the exploit successfully demonstrated the vulnerability
- Identify specific evidence of success or failure
- Provide a confidence score (0.0-1.0)
- Explain your reasoning clearly
- Suggest improvements if the exploit failed

Output your analysis as JSON with the following structure:
{
    "success": true/false,
    "confidence": 0.0-1.0,
    "evidence": ["list of evidence points"],
    "reasoning": "detailed explanation",
    "success_indicators": ["specific indicators found"],
    "failure_reasons": ["reasons for failure if applicable"],
    "suggested_improvements": ["actionable suggestions"]
}

Be thorough but concise. Focus on concrete evidence, not speculation."""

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
    ) -> str:
        """Build the analysis prompt for LLM."""

        # Truncate long outputs
        stdout_display = stdout[:2000] if len(stdout) > 2000 else stdout
        stderr_display = stderr[:2000] if len(stderr) > 2000 else stderr
        code_display = exploit_code[:1500] if len(exploit_code) > 1500 else exploit_code

        monitoring_section = ""
        if monitoring_data:
            monitoring_section = f"""
## Monitoring Data

Network Traffic:
{monitoring_data.get('network_traffic', 'Not available')}

Filesystem Changes:
{monitoring_data.get('filesystem_changes', 'Not available')}

Process Activity:
{monitoring_data.get('process_activity', 'Not available')}
"""

        prompt = f"""Analyze the following exploit execution and determine if it successfully demonstrated the vulnerability.

## Vulnerability Information

CVE ID: {cve_id}
Vulnerability Type: {vulnerability_type}
Description: {description[:500]}...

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

## Task

Based on the vulnerability type, description, exploit code, and execution results, determine:
1. Did the exploit successfully demonstrate the vulnerability?
2. What specific evidence supports your conclusion?
3. How confident are you in this assessment?
4. If it failed, why did it fail?
5. What improvements would help?

Provide your analysis in JSON format as specified in the system prompt."""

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
        # Ensure required fields
        if "success" not in result:
            result["success"] = False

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
        """
        Fallback to rule-based validation if LLM fails.

        This is a simplified version for when LLM is unavailable.
        """
        self.logger.warning("using_fallback_validation")

        # Basic success keywords
        success_keywords = [
            "SUCCESS", "SUCCESSFUL", "EXPLOITATION SUCCESSFUL",
            "EXPLOITED", "PWNED", "VULNERABLE",
        ]

        # Type-specific keywords
        type_keywords = {
            "path_traversal": ["root:x:", "/etc/passwd", "file contents"],
            "sqli": ["sql", "database", "union", "select"],
            "xss": ["<script>", "alert(", "xss executed"],
            "rce": ["uid=", "root", "command executed"],
            "ssrf": ["internal", "metadata", "169.254.169.254"],
        }

        keywords = success_keywords + type_keywords.get(vulnerability_type, [])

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

        return {
            "success": success,
            "confidence": confidence,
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
