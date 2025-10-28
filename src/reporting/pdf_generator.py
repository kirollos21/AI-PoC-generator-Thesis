"""
PDF report generator for POC Generator.

Creates professional PDF reports with syntax highlighting,
charts, and comprehensive vulnerability information.
"""

from typing import Optional
from datetime import datetime
from pathlib import Path
import io

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    PageBreak,
    Table,
    TableStyle,
    KeepTogether,
    Image as RLImage,
)
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.pdfgen import canvas
from pygments import highlight
from pygments.lexers import PythonLexer, get_lexer_by_name
from pygments.formatters import HtmlFormatter
from reportlab.lib.colors import HexColor

from ..utils.logging import get_logger

logger = get_logger(__name__)


class PDFReportGenerator:
    """
    Generate professional PDF reports for exploits and vulnerabilities.
    """

    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()

    def _setup_custom_styles(self):
        """Set up custom paragraph styles."""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold',
        ))

        # Subtitle style
        self.styles.add(ParagraphStyle(
            name='Subtitle',
            parent=self.styles['Normal'],
            fontSize=14,
            textColor=colors.HexColor('#666666'),
            spaceAfter=20,
            alignment=TA_CENTER,
        ))

        # Section heading
        self.styles.add(ParagraphStyle(
            name='SectionHeading',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#2c3e50'),
            spaceBefore=20,
            spaceAfter=12,
            fontName='Helvetica-Bold',
        ))

        # Code style
        self.styles.add(ParagraphStyle(
            name='Code',
            parent=self.styles['Normal'],
            fontName='Courier',
            fontSize=9,
            leftIndent=20,
            rightIndent=20,
            textColor=colors.HexColor('#2c3e50'),
            backColor=colors.HexColor('#f5f5f5'),
            borderPadding=10,
        ))

        # Key-value style
        self.styles.add(ParagraphStyle(
            name='KeyValue',
            parent=self.styles['Normal'],
            fontSize=10,
            leftIndent=20,
        ))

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
        Generate a complete PDF report.

        Args:
            cve_id: CVE identifier
            vulnerability_data: Vulnerability information
            analysis_result: Analysis results from analyzer
            exploit_code: Generated exploit code
            validation_result: Validation test results
            remediation: Remediation recommendations
            output_path: Path to save PDF

        Returns:
            Path to generated PDF file
        """
        logger.info(f"Generating PDF report for {cve_id}")

        # Create document
        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=18,
        )

        # Build content
        story = []

        # Cover page
        story.extend(self._build_cover_page(cve_id, vulnerability_data))
        story.append(PageBreak())

        # Table of contents
        # story.append(Paragraph("Table of Contents", self.styles['CustomTitle']))
        # story.append(Spacer(1, 20))
        # story.append(PageBreak())

        # Executive summary
        story.extend(self._build_executive_summary(
            cve_id,
            vulnerability_data,
            validation_result
        ))
        story.append(PageBreak())

        # Vulnerability details
        story.extend(self._build_vulnerability_details(
            cve_id,
            vulnerability_data
        ))
        story.append(Spacer(1, 20))

        # Analysis results
        story.extend(self._build_analysis_section(analysis_result))
        story.append(Spacer(1, 20))

        # Exploit code
        story.extend(self._build_exploit_section(exploit_code))
        story.append(PageBreak())

        # Validation results
        story.extend(self._build_validation_section(validation_result))
        story.append(Spacer(1, 20))

        # Remediation
        story.extend(self._build_remediation_section(remediation))
        story.append(PageBreak())

        # References
        story.extend(self._build_references_section(vulnerability_data))

        # Build PDF
        doc.build(story, onFirstPage=self._add_page_number, onLaterPages=self._add_page_number)

        logger.info(f"PDF report generated: {output_path}")
        return output_path

    def _build_cover_page(
        self,
        cve_id: str,
        vulnerability_data: dict
    ) -> list:
        """Build cover page."""
        elements = []

        # Spacer
        elements.append(Spacer(1, 2*inch))

        # Title
        elements.append(Paragraph(
            "Vulnerability Analysis Report",
            self.styles['CustomTitle']
        ))

        # CVE ID
        elements.append(Paragraph(
            f"<b>{cve_id}</b>",
            self.styles['CustomTitle']
        ))

        elements.append(Spacer(1, 0.5*inch))

        # Severity badge
        severity = vulnerability_data.get('severity', 'UNKNOWN').upper()
        severity_color = self._get_severity_color(severity)

        severity_text = f'''
        <para align="center" textColor="{severity_color}">
            <b>SEVERITY: {severity}</b>
        </para>
        '''
        elements.append(Paragraph(severity_text, self.styles['Subtitle']))

        elements.append(Spacer(1, inch))

        # Metadata table
        metadata = [
            ['Generated', datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
            ['CVE ID', cve_id],
            ['Vulnerability Type', vulnerability_data.get('vulnerability_type', 'N/A')],
            ['CVSS Score', str(vulnerability_data.get('cvss_score', 'N/A'))],
        ]

        table = Table(metadata, colWidths=[2*inch, 3*inch])
        table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 12),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
        ]))
        elements.append(table)

        elements.append(Spacer(1, inch))

        # Footer
        elements.append(Paragraph(
            "POC Generator - Automated Exploit Generation System",
            self.styles['Subtitle']
        ))

        return elements

    def _build_executive_summary(
        self,
        cve_id: str,
        vulnerability_data: dict,
        validation_result: dict
    ) -> list:
        """Build executive summary section."""
        elements = []

        elements.append(Paragraph(
            "Executive Summary",
            self.styles['SectionHeading']
        ))

        # Summary text
        summary = f"""
        This report documents the analysis and proof-of-concept exploit development
        for vulnerability {cve_id}. The vulnerability was identified as a
        {vulnerability_data.get('vulnerability_type', 'unknown')} vulnerability with
        a CVSS score of {vulnerability_data.get('cvss_score', 'N/A')}.
        """

        if validation_result.get('success'):
            summary += """
            <br/><br/>
            <b>The exploit was successfully validated</b> in an isolated test environment,
            demonstrating the exploitability of this vulnerability.
            """
        else:
            summary += """
            <br/><br/>
            The exploit validation encountered issues. Additional analysis may be required.
            """

        elements.append(Paragraph(summary, self.styles['Normal']))
        elements.append(Spacer(1, 20))

        # Key findings
        elements.append(Paragraph("<b>Key Findings:</b>", self.styles['Normal']))

        findings = [
            f"• Vulnerability Type: {vulnerability_data.get('vulnerability_type', 'N/A')}",
            f"• Severity: {vulnerability_data.get('severity', 'N/A')}",
            f"• CVSS Score: {vulnerability_data.get('cvss_score', 'N/A')}",
            f"• Exploit Success: {'Yes' if validation_result.get('success') else 'No'}",
        ]

        for finding in findings:
            elements.append(Paragraph(finding, self.styles['Normal']))

        return elements

    def _build_vulnerability_details(
        self,
        cve_id: str,
        vulnerability_data: dict
    ) -> list:
        """Build vulnerability details section."""
        elements = []

        elements.append(Paragraph(
            "Vulnerability Details",
            self.styles['SectionHeading']
        ))

        # Details table
        details = [
            ['CVE ID', cve_id],
            ['Published Date', vulnerability_data.get('published_date', 'N/A')],
            ['Last Modified', vulnerability_data.get('last_modified_date', 'N/A')],
            ['Vulnerability Type', vulnerability_data.get('vulnerability_type', 'N/A')],
            ['CVSS Score', str(vulnerability_data.get('cvss_score', 'N/A'))],
            ['Severity', vulnerability_data.get('severity', 'N/A')],
            ['CWE ID', vulnerability_data.get('cwe_id', 'N/A')],
        ]

        table = Table(details, colWidths=[2*inch, 4*inch])
        table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f0f0')),
            ('PADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(table)

        elements.append(Spacer(1, 20))

        # Description
        elements.append(Paragraph("<b>Description:</b>", self.styles['Normal']))
        elements.append(Spacer(1, 10))

        description = vulnerability_data.get('description', 'No description available.')
        elements.append(Paragraph(description, self.styles['Normal']))

        return elements

    def _build_analysis_section(self, analysis_result: dict) -> list:
        """Build analysis section."""
        elements = []

        elements.append(Paragraph(
            "Vulnerability Analysis",
            self.styles['SectionHeading']
        ))

        # Analysis summary
        if analysis_result:
            elements.append(Paragraph(
                f"<b>Vulnerability Type:</b> {analysis_result.get('vulnerability_type', 'N/A')}",
                self.styles['Normal']
            ))
            elements.append(Spacer(1, 10))

            elements.append(Paragraph(
                f"<b>Confidence Score:</b> {analysis_result.get('confidence_score', 0):.2f}",
                self.styles['Normal']
            ))
            elements.append(Spacer(1, 10))

            # Attack vectors
            attack_vectors = analysis_result.get('attack_vectors', [])
            if attack_vectors:
                elements.append(Paragraph("<b>Attack Vectors:</b>", self.styles['Normal']))
                for vector in attack_vectors[:5]:  # Limit to 5
                    if isinstance(vector, dict):
                        elements.append(Paragraph(
                            f"• {vector.get('description', 'N/A')}",
                            self.styles['Normal']
                        ))
                    else:
                        elements.append(Paragraph(f"• {vector}", self.styles['Normal']))

        return elements

    def _build_exploit_section(self, exploit_code: str) -> list:
        """Build exploit code section."""
        elements = []

        elements.append(Paragraph(
            "Proof-of-Concept Exploit",
            self.styles['SectionHeading']
        ))

        elements.append(Paragraph(
            "<b>Warning:</b> This exploit code is provided for security research and "
            "testing purposes only. Unauthorized use against systems you do not own is illegal.",
            self.styles['Normal']
        ))

        elements.append(Spacer(1, 20))

        # Split code into chunks to avoid overflow
        code_lines = exploit_code.split('\n')
        chunk_size = 50  # lines per chunk

        for i in range(0, len(code_lines), chunk_size):
            chunk = '\n'.join(code_lines[i:i+chunk_size])
            # Escape special characters
            chunk = chunk.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            elements.append(Paragraph(
                f"<font name='Courier' size='8'>{chunk}</font>",
                self.styles['Code']
            ))

            if i + chunk_size < len(code_lines):
                elements.append(Spacer(1, 10))

        return elements

    def _build_validation_section(self, validation_result: dict) -> list:
        """Build validation results section."""
        elements = []

        elements.append(Paragraph(
            "Validation Results",
            self.styles['SectionHeading']
        ))

        # Result summary
        success = validation_result.get('success', False)
        success_text = "✓ SUCCESSFUL" if success else "✗ FAILED"
        success_color = colors.green if success else colors.red

        elements.append(Paragraph(
            f"<font color='{success_color}'><b>Status: {success_text}</b></font>",
            self.styles['Normal']
        ))

        elements.append(Spacer(1, 20))

        # Validation details
        details = [
            ['Environment', validation_result.get('environment', 'N/A')],
            ['Duration', f"{validation_result.get('duration', 0):.2f}s"],
            ['Attempts', str(validation_result.get('attempts', 1))],
        ]

        table = Table(details, colWidths=[2*inch, 4*inch])
        table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('PADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(table)

        # Output if available
        if validation_result.get('output'):
            elements.append(Spacer(1, 20))
            elements.append(Paragraph("<b>Validation Output:</b>", self.styles['Normal']))
            elements.append(Spacer(1, 10))

            output = validation_result['output'][:1000]  # Limit length
            elements.append(Paragraph(
                f"<font name='Courier' size='8'>{output}</font>",
                self.styles['Code']
            ))

        return elements

    def _build_remediation_section(self, remediation: str) -> list:
        """Build remediation section."""
        elements = []

        elements.append(Paragraph(
            "Remediation Recommendations",
            self.styles['SectionHeading']
        ))

        elements.append(Paragraph(remediation or "No specific remediation provided.", self.styles['Normal']))

        return elements

    def _build_references_section(self, vulnerability_data: dict) -> list:
        """Build references section."""
        elements = []

        elements.append(Paragraph(
            "References",
            self.styles['SectionHeading']
        ))

        # CVE link
        cve_id = vulnerability_data.get('cve_id', '')
        elements.append(Paragraph(
            f"• NVD: https://nvd.nist.gov/vuln/detail/{cve_id}",
            self.styles['Normal']
        ))

        # Additional references
        references = vulnerability_data.get('references', [])
        for ref in references[:10]:  # Limit to 10 references
            if isinstance(ref, str):
                elements.append(Paragraph(f"• {ref}", self.styles['Normal']))
            elif isinstance(ref, dict):
                url = ref.get('url', '')
                elements.append(Paragraph(f"• {url}", self.styles['Normal']))

        return elements

    def _get_severity_color(self, severity: str) -> str:
        """Get color for severity level."""
        severity_colors = {
            'CRITICAL': '#d32f2f',
            'HIGH': '#f57c00',
            'MEDIUM': '#fbc02d',
            'LOW': '#388e3c',
        }
        return severity_colors.get(severity.upper(), '#757575')

    def _add_page_number(self, canvas_obj, doc):
        """Add page numbers to each page."""
        canvas_obj.saveState()
        canvas_obj.setFont('Helvetica', 9)
        page_num = f"Page {doc.page}"
        canvas_obj.drawRightString(
            letter[0] - 72,
            30,
            page_num
        )
        canvas_obj.restoreState()
