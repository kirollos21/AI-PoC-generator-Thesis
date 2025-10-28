"""
HTML report generator for POC Generator.

Creates interactive HTML reports with syntax highlighting,
collapsible sections, and modern styling.
"""

from typing import Optional
from datetime import datetime
from pathlib import Path
from pygments import highlight
from pygments.lexers import PythonLexer, get_lexer_by_name
from pygments.formatters import HtmlFormatter

from ..utils.logging import get_logger

logger = get_logger(__name__)


class HTMLReportGenerator:
    """
    Generate interactive HTML reports for exploits and vulnerabilities.
    """

    def __init__(self):
        self.pygments_style = "monokai"

    def generate(
        self,
        cve_id: str,
        vulnerability_data: dict,
        analysis_result: dict,
        exploit_code: str,
        validation_result: dict,
        remediation: str,
        output_path: str,
    ) -> str:
        """
        Generate a complete HTML report.

        Args:
            cve_id: CVE identifier
            vulnerability_data: Vulnerability information
            analysis_result: Analysis results from analyzer
            exploit_code: Generated exploit code
            validation_result: Validation test results
            remediation: Remediation recommendations
            output_path: Path to save HTML

        Returns:
            Path to generated HTML file
        """
        logger.info(f"Generating HTML report for {cve_id}")

        # Build HTML content
        html = self._build_html(
            cve_id,
            vulnerability_data,
            analysis_result,
            exploit_code,
            validation_result,
            remediation,
        )

        # Write to file
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)

        logger.info(f"HTML report generated: {output_path}")
        return output_path

    def _build_html(
        self,
        cve_id: str,
        vulnerability_data: dict,
        analysis_result: dict,
        exploit_code: str,
        validation_result: dict,
        remediation: str,
    ) -> str:
        """Build complete HTML document."""
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerability Report - {cve_id}</title>
    {self._get_styles()}
    {self._get_javascript()}
</head>
<body>
    <div class="container">
        {self._build_header(cve_id, vulnerability_data)}
        {self._build_nav()}
        {self._build_executive_summary(cve_id, vulnerability_data, validation_result)}
        {self._build_vulnerability_details(cve_id, vulnerability_data)}
        {self._build_analysis_section(analysis_result)}
        {self._build_exploit_section(exploit_code)}
        {self._build_validation_section(validation_result)}
        {self._build_remediation_section(remediation)}
        {self._build_footer()}
    </div>
</body>
</html>
        """
        return html

    def _get_styles(self) -> str:
        """Get CSS styles."""
        # Get Pygments CSS
        formatter = HtmlFormatter(style=self.pygments_style)
        pygments_css = formatter.get_style_defs('.highlight')

        return f"""
<style>
    * {{
        margin: 0;
        padding: 0;
        box-sizing: border-box;
    }}

    body {{
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        line-height: 1.6;
        color: #333;
        background: #f5f5f5;
    }}

    .container {{
        max-width: 1200px;
        margin: 0 auto;
        background: white;
        box-shadow: 0 0 20px rgba(0,0,0,0.1);
    }}

    header {{
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        padding: 3rem 2rem;
        text-align: center;
    }}

    header h1 {{
        font-size: 2.5rem;
        margin-bottom: 0.5rem;
    }}

    header .cve-id {{
        font-size: 2rem;
        font-weight: bold;
        margin-bottom: 1rem;
    }}

    .severity-badge {{
        display: inline-block;
        padding: 0.5rem 1.5rem;
        border-radius: 25px;
        font-weight: bold;
        font-size: 1.1rem;
        margin-top: 1rem;
    }}

    .severity-critical {{ background: #d32f2f; }}
    .severity-high {{ background: #f57c00; }}
    .severity-medium {{ background: #fbc02d; color: #333; }}
    .severity-low {{ background: #388e3c; }}

    nav {{
        background: #2c3e50;
        padding: 1rem 2rem;
        position: sticky;
        top: 0;
        z-index: 100;
    }}

    nav a {{
        color: white;
        text-decoration: none;
        margin-right: 2rem;
        font-weight: 500;
        transition: color 0.3s;
    }}

    nav a:hover {{
        color: #3498db;
    }}

    section {{
        padding: 2rem;
        border-bottom: 1px solid #eee;
    }}

    section:last-of-type {{
        border-bottom: none;
    }}

    h2 {{
        font-size: 1.8rem;
        color: #2c3e50;
        margin-bottom: 1.5rem;
        padding-bottom: 0.5rem;
        border-bottom: 3px solid #667eea;
        display: inline-block;
    }}

    h3 {{
        font-size: 1.3rem;
        color: #34495e;
        margin: 1.5rem 0 1rem 0;
    }}

    .info-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
        gap: 1rem;
        margin: 1.5rem 0;
    }}

    .info-card {{
        background: #f8f9fa;
        padding: 1rem;
        border-radius: 8px;
        border-left: 4px solid #667eea;
    }}

    .info-card .label {{
        font-weight: bold;
        color: #555;
        font-size: 0.9rem;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }}

    .info-card .value {{
        font-size: 1.1rem;
        margin-top: 0.5rem;
        color: #2c3e50;
    }}

    .description {{
        background: #f8f9fa;
        padding: 1.5rem;
        border-radius: 8px;
        margin: 1rem 0;
        border-left: 4px solid #3498db;
    }}

    .code-section {{
        position: relative;
        margin: 1.5rem 0;
    }}

    .code-header {{
        background: #2c3e50;
        color: white;
        padding: 0.75rem 1rem;
        border-radius: 8px 8px 0 0;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }}

    .copy-btn {{
        background: #3498db;
        color: white;
        border: none;
        padding: 0.5rem 1rem;
        border-radius: 4px;
        cursor: pointer;
        font-size: 0.9rem;
        transition: background 0.3s;
    }}

    .copy-btn:hover {{
        background: #2980b9;
    }}

    .highlight {{
        margin: 0;
        border-radius: 0 0 8px 8px;
        overflow-x: auto;
    }}

    .highlight pre {{
        margin: 0;
        padding: 1.5rem;
        font-size: 0.9rem;
        line-height: 1.5;
    }}

    .status-success {{
        color: #27ae60;
        font-weight: bold;
        font-size: 1.2rem;
    }}

    .status-failure {{
        color: #e74c3c;
        font-weight: bold;
        font-size: 1.2rem;
    }}

    .validation-details {{
        background: #ecf0f1;
        padding: 1.5rem;
        border-radius: 8px;
        margin: 1rem 0;
    }}

    .validation-details table {{
        width: 100%;
        border-collapse: collapse;
    }}

    .validation-details td {{
        padding: 0.75rem;
        border-bottom: 1px solid #bdc3c7;
    }}

    .validation-details td:first-child {{
        font-weight: bold;
        width: 200px;
    }}

    .warning-box {{
        background: #fff3cd;
        border: 2px solid #ffc107;
        border-radius: 8px;
        padding: 1rem;
        margin: 1rem 0;
    }}

    .warning-box strong {{
        color: #856404;
    }}

    .collapsible {{
        background: #2c3e50;
        color: white;
        cursor: pointer;
        padding: 1rem;
        width: 100%;
        border: none;
        text-align: left;
        outline: none;
        font-size: 1.1rem;
        border-radius: 8px;
        margin: 0.5rem 0;
        transition: background 0.3s;
    }}

    .collapsible:hover {{
        background: #34495e;
    }}

    .collapsible:after {{
        content: '\\002B';
        float: right;
        font-size: 1.5rem;
    }}

    .collapsible.active:after {{
        content: '\\2212';
    }}

    .collapsible-content {{
        max-height: 0;
        overflow: hidden;
        transition: max-height 0.3s ease-out;
        background: #f8f9fa;
        border-radius: 0 0 8px 8px;
    }}

    .collapsible-content-inner {{
        padding: 1.5rem;
    }}

    footer {{
        background: #2c3e50;
        color: white;
        text-align: center;
        padding: 2rem;
    }}

    .bullet-list {{
        list-style: none;
        padding-left: 0;
    }}

    .bullet-list li {{
        padding: 0.5rem 0;
        padding-left: 1.5rem;
        position: relative;
    }}

    .bullet-list li:before {{
        content: "●";
        color: #667eea;
        font-weight: bold;
        position: absolute;
        left: 0;
    }}

    /* Pygments syntax highlighting */
    {pygments_css}
</style>
        """

    def _get_javascript(self) -> str:
        """Get JavaScript for interactivity."""
        return """
<script>
    // Copy to clipboard functionality
    function copyCode(elementId) {
        const codeElement = document.getElementById(elementId);
        const code = codeElement.textContent;

        navigator.clipboard.writeText(code).then(() => {
            const btn = event.target;
            const originalText = btn.textContent;
            btn.textContent = 'Copied!';
            setTimeout(() => {
                btn.textContent = originalText;
            }, 2000);
        });
    }

    // Collapsible sections
    document.addEventListener('DOMContentLoaded', () => {
        const collapsibles = document.getElementsByClassName('collapsible');

        for (let i = 0; i < collapsibles.length; i++) {
            collapsibles[i].addEventListener('click', function() {
                this.classList.toggle('active');
                const content = this.nextElementSibling;
                if (content.style.maxHeight) {
                    content.style.maxHeight = null;
                } else {
                    content.style.maxHeight = content.scrollHeight + 'px';
                }
            });
        }

        // Smooth scrolling for nav links
        document.querySelectorAll('nav a').forEach(anchor => {
            anchor.addEventListener('click', function(e) {
                e.preventDefault();
                const target = document.querySelector(this.getAttribute('href'));
                target.scrollIntoView({ behavior: 'smooth' });
            });
        });
    });
</script>
        """

    def _build_header(self, cve_id: str, vulnerability_data: dict) -> str:
        """Build header section."""
        severity = vulnerability_data.get('severity', 'UNKNOWN').upper()
        severity_class = f"severity-{severity.lower()}"

        return f"""
<header>
    <h1>Vulnerability Analysis Report</h1>
    <div class="cve-id">{cve_id}</div>
    <div class="severity-badge {severity_class}">
        SEVERITY: {severity}
    </div>
    <p style="margin-top: 1rem; opacity: 0.9;">
        Generated on {datetime.now().strftime("%B %d, %Y at %H:%M:%S")}
    </p>
</header>
        """

    def _build_nav(self) -> str:
        """Build navigation menu."""
        return """
<nav>
    <a href="#summary">Executive Summary</a>
    <a href="#details">Vulnerability Details</a>
    <a href="#analysis">Analysis</a>
    <a href="#exploit">Exploit Code</a>
    <a href="#validation">Validation</a>
    <a href="#remediation">Remediation</a>
</nav>
        """

    def _build_executive_summary(
        self,
        cve_id: str,
        vulnerability_data: dict,
        validation_result: dict,
    ) -> str:
        """Build executive summary section."""
        vuln_type = vulnerability_data.get('vulnerability_type', 'unknown')
        cvss_score = vulnerability_data.get('cvss_score', 'N/A')

        success_status = "successfully validated" if validation_result.get('success') else "encountered validation issues"
        status_class = "status-success" if validation_result.get('success') else "status-failure"

        return f"""
<section id="summary">
    <h2>Executive Summary</h2>
    <p>
        This report documents the analysis and proof-of-concept exploit development
        for vulnerability <strong>{cve_id}</strong>. The vulnerability was identified as a
        <strong>{vuln_type}</strong> vulnerability with a CVSS score of <strong>{cvss_score}</strong>.
    </p>
    <p style="margin-top: 1rem;">
        The exploit was <span class="{status_class}">{success_status}</span> in an isolated test environment.
    </p>

    <h3>Key Findings</h3>
    <div class="info-grid">
        <div class="info-card">
            <div class="label">Vulnerability Type</div>
            <div class="value">{vuln_type}</div>
        </div>
        <div class="info-card">
            <div class="label">Severity</div>
            <div class="value">{vulnerability_data.get('severity', 'N/A')}</div>
        </div>
        <div class="info-card">
            <div class="label">CVSS Score</div>
            <div class="value">{cvss_score}</div>
        </div>
        <div class="info-card">
            <div class="label">Exploit Success</div>
            <div class="value">{'Yes' if validation_result.get('success') else 'No'}</div>
        </div>
    </div>
</section>
        """

    def _build_vulnerability_details(
        self,
        cve_id: str,
        vulnerability_data: dict,
    ) -> str:
        """Build vulnerability details section."""
        description = vulnerability_data.get('description', 'No description available.')

        return f"""
<section id="details">
    <h2>Vulnerability Details</h2>

    <div class="info-grid">
        <div class="info-card">
            <div class="label">CVE ID</div>
            <div class="value">{cve_id}</div>
        </div>
        <div class="info-card">
            <div class="label">Published Date</div>
            <div class="value">{vulnerability_data.get('published_date', 'N/A')}</div>
        </div>
        <div class="info-card">
            <div class="label">Last Modified</div>
            <div class="value">{vulnerability_data.get('last_modified_date', 'N/A')}</div>
        </div>
        <div class="info-card">
            <div class="label">CWE ID</div>
            <div class="value">{vulnerability_data.get('cwe_id', 'N/A')}</div>
        </div>
    </div>

    <h3>Description</h3>
    <div class="description">
        {description}
    </div>
</section>
        """

    def _build_analysis_section(self, analysis_result: dict) -> str:
        """Build analysis section."""
        if not analysis_result:
            return """
<section id="analysis">
    <h2>Vulnerability Analysis</h2>
    <p>No analysis results available.</p>
</section>
            """

        attack_vectors_html = ""
        attack_vectors = analysis_result.get('attack_vectors', [])
        if attack_vectors:
            vectors_list = []
            for vector in attack_vectors[:5]:
                if isinstance(vector, dict):
                    vectors_list.append(f"<li>{vector.get('description', 'N/A')}</li>")
                else:
                    vectors_list.append(f"<li>{vector}</li>")
            attack_vectors_html = f"<ul class='bullet-list'>{''.join(vectors_list)}</ul>"

        return f"""
<section id="analysis">
    <h2>Vulnerability Analysis</h2>

    <div class="info-grid">
        <div class="info-card">
            <div class="label">Vulnerability Type</div>
            <div class="value">{analysis_result.get('vulnerability_type', 'N/A')}</div>
        </div>
        <div class="info-card">
            <div class="label">Confidence Score</div>
            <div class="value">{analysis_result.get('confidence_score', 0):.2f}</div>
        </div>
    </div>

    <h3>Attack Vectors</h3>
    {attack_vectors_html}
</section>
        """

    def _build_exploit_section(self, exploit_code: str) -> str:
        """Build exploit code section."""
        # Syntax highlight the code
        try:
            lexer = PythonLexer()
            formatter = HtmlFormatter(style=self.pygments_style, noclasses=False)
            highlighted_code = highlight(exploit_code, lexer, formatter)
        except:
            highlighted_code = f"<pre>{exploit_code}</pre>"

        return f"""
<section id="exploit">
    <h2>Proof-of-Concept Exploit</h2>

    <div class="warning-box">
        <strong>⚠️ Warning:</strong> This exploit code is provided for security research and
        testing purposes only. Unauthorized use against systems you do not own is illegal.
    </div>

    <div class="code-section">
        <div class="code-header">
            <span>exploit.py</span>
            <button class="copy-btn" onclick="copyCode('exploit-code')">Copy Code</button>
        </div>
        <div id="exploit-code" class="highlight">{highlighted_code}</div>
    </div>
</section>
        """

    def _build_validation_section(self, validation_result: dict) -> str:
        """Build validation section."""
        success = validation_result.get('success', False)
        status_text = "✓ SUCCESSFUL" if success else "✗ FAILED"
        status_class = "status-success" if success else "status-failure"

        output_html = ""
        if validation_result.get('output'):
            output = validation_result['output'][:2000]  # Limit length
            output_html = f"""
            <button class="collapsible">View Validation Output</button>
            <div class="collapsible-content">
                <div class="collapsible-content-inner">
                    <pre style="white-space: pre-wrap; word-wrap: break-word;">{output}</pre>
                </div>
            </div>
            """

        return f"""
<section id="validation">
    <h2>Validation Results</h2>

    <p class="{status_class}">Status: {status_text}</p>

    <div class="validation-details">
        <table>
            <tr>
                <td>Environment</td>
                <td>{validation_result.get('environment', 'N/A')}</td>
            </tr>
            <tr>
                <td>Duration</td>
                <td>{validation_result.get('duration', 0):.2f} seconds</td>
            </tr>
            <tr>
                <td>Attempts</td>
                <td>{validation_result.get('attempts', 1)}</td>
            </tr>
        </table>
    </div>

    {output_html}
</section>
        """

    def _build_remediation_section(self, remediation: str) -> str:
        """Build remediation section."""
        return f"""
<section id="remediation">
    <h2>Remediation Recommendations</h2>
    <div class="description">
        {remediation or "No specific remediation recommendations provided."}
    </div>
</section>
        """

    def _build_footer(self) -> str:
        """Build footer."""
        return """
<footer>
    <p><strong>POC Generator</strong> - Automated Exploit Generation System</p>
    <p style="margin-top: 0.5rem; opacity: 0.8;">
        This report is generated for security research and testing purposes only.
    </p>
</footer>
        """
