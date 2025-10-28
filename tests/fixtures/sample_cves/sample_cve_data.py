"""
Sample CVE data for testing.

This module provides mock CVE data for different vulnerability types
to be used in unit and integration tests.
"""

from datetime import datetime

# Sample SQL Injection CVE
SAMPLE_CVE_SQLI = {
    "cve_id": "CVE-2023-TEST-0001",
    "summary": "SQL injection vulnerability in login form allows authentication bypass",
    "description": "A SQL injection vulnerability exists in the login form of the application. "
                   "An attacker can bypass authentication by injecting SQL commands in the username field. "
                   "The application does not properly sanitize user input before constructing SQL queries.",
    "vulnerability_type": "SQLi",
    "cwe_id": "CWE-89",
    "cwe_name": "Improper Neutralization of Special Elements used in an SQL Command",
    "cvss_version": "3.1",
    "cvss_score": 9.8,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "severity": "CRITICAL",
    "affected_product": "webapp",
    "affected_vendor": "testvendor",
    "affected_versions": ["1.0.0", "1.1.0", "1.2.0"],
    "references": {
        "patches": ["https://github.com/testvendor/webapp/commit/abc123"],
        "exploits": ["https://exploit-db.com/exploits/12345"],
        "advisories": ["https://testvendor.com/security/advisory-001"],
        "technical": [],
        "other": [],
    },
    "published_date": datetime(2023, 1, 15, 10, 30, 0),
    "last_modified_date": datetime(2023, 1, 20, 14, 45, 0),
}

# Sample XSS CVE
SAMPLE_CVE_XSS = {
    "cve_id": "CVE-2023-TEST-0002",
    "summary": "Stored XSS vulnerability in comment section",
    "description": "A stored cross-site scripting (XSS) vulnerability exists in the comment section. "
                   "An attacker can inject malicious JavaScript code in comments that will be executed "
                   "when other users view the page. The application does not properly encode user input.",
    "vulnerability_type": "XSS",
    "cwe_id": "CWE-79",
    "cwe_name": "Improper Neutralization of Input During Web Page Generation",
    "cvss_version": "3.1",
    "cvss_score": 6.1,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "severity": "MEDIUM",
    "affected_product": "cms",
    "affected_vendor": "testvendor",
    "affected_versions": ["2.0.0", "2.1.0"],
    "references": {
        "patches": ["https://github.com/testvendor/cms/pull/456"],
        "exploits": [],
        "advisories": ["https://testvendor.com/security/advisory-002"],
        "technical": ["https://blog.security.com/xss-analysis"],
        "other": [],
    },
    "published_date": datetime(2023, 2, 10, 9, 15, 0),
    "last_modified_date": datetime(2023, 2, 15, 11, 20, 0),
}

# Sample RCE CVE
SAMPLE_CVE_RCE = {
    "cve_id": "CVE-2023-TEST-0003",
    "summary": "Remote code execution via file upload",
    "description": "A remote code execution vulnerability exists in the file upload functionality. "
                   "An attacker can upload a malicious file that gets executed on the server. "
                   "The application does not properly validate file types and does not restrict execution permissions.",
    "vulnerability_type": "RCE",
    "cwe_id": "CWE-94",
    "cwe_name": "Improper Control of Generation of Code",
    "cvss_version": "3.1",
    "cvss_score": 10.0,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "severity": "CRITICAL",
    "affected_product": "fileserver",
    "affected_vendor": "testvendor",
    "affected_versions": ["3.0.0"],
    "references": {
        "patches": ["https://github.com/testvendor/fileserver/commit/def456"],
        "exploits": ["https://packetstormsecurity.com/files/12345"],
        "advisories": [],
        "technical": [],
        "other": [],
    },
    "published_date": datetime(2023, 3, 5, 14, 0, 0),
    "last_modified_date": datetime(2023, 3, 10, 16, 30, 0),
}

# Sample SSRF CVE
SAMPLE_CVE_SSRF = {
    "cve_id": "CVE-2023-TEST-0004",
    "summary": "Server-Side Request Forgery in URL fetcher",
    "description": "A server-side request forgery vulnerability exists in the URL fetching feature. "
                   "An attacker can make the server send requests to internal resources "
                   "or external services, potentially accessing sensitive information.",
    "vulnerability_type": "SSRF",
    "cwe_id": "CWE-918",
    "cwe_name": "Server-Side Request Forgery",
    "cvss_version": "3.1",
    "cvss_score": 8.6,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    "severity": "HIGH",
    "affected_product": "api-gateway",
    "affected_vendor": "testvendor",
    "affected_versions": ["1.5.0", "1.6.0"],
    "references": {
        "patches": ["https://github.com/testvendor/api-gateway/commit/ghi789"],
        "exploits": [],
        "advisories": ["https://testvendor.com/security/advisory-004"],
        "technical": [],
        "other": [],
    },
    "published_date": datetime(2023, 4, 12, 10, 0, 0),
    "last_modified_date": datetime(2023, 4, 15, 12, 0, 0),
}

# Sample Path Traversal CVE
SAMPLE_CVE_PATH_TRAVERSAL = {
    "cve_id": "CVE-2023-TEST-0005",
    "summary": "Path traversal in file download feature",
    "description": "A path traversal vulnerability exists in the file download feature. "
                   "An attacker can access files outside the intended directory by using '../' sequences "
                   "in the filename parameter.",
    "vulnerability_type": "Path Traversal",
    "cwe_id": "CWE-22",
    "cwe_name": "Improper Limitation of a Pathname to a Restricted Directory",
    "cvss_version": "3.1",
    "cvss_score": 7.5,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "severity": "HIGH",
    "affected_product": "document-manager",
    "affected_vendor": "testvendor",
    "affected_versions": ["2.0.0", "2.1.0", "2.2.0"],
    "references": {
        "patches": ["https://github.com/testvendor/document-manager/commit/jkl012"],
        "exploits": [],
        "advisories": [],
        "technical": [],
        "other": [],
    },
    "published_date": datetime(2023, 5, 20, 8, 30, 0),
    "last_modified_date": datetime(2023, 5, 25, 10, 0, 0),
}

# Collection of all sample CVEs
SAMPLE_CVES = [
    SAMPLE_CVE_SQLI,
    SAMPLE_CVE_XSS,
    SAMPLE_CVE_RCE,
    SAMPLE_CVE_SSRF,
    SAMPLE_CVE_PATH_TRAVERSAL,
]

# Sample source code for SQL injection
SAMPLE_SOURCE_CODE_SQLI = {
    "cve_id": "CVE-2023-TEST-0001",
    "repository_url": "https://github.com/testvendor/webapp",
    "repository_type": "github",
    "commit_hash": "abc123def456",
    "branch": "main",
    "file_path": "src/auth/login.py",
    "file_name": "login.py",
    "language": "python",
    "source_code": '''
def login(username, password):
    """Authenticate user - VULNERABLE TO SQL INJECTION"""
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    result = db.execute(query)
    return result.fetchone() is not None
''',
    "vulnerable_function": "login",
    "line_number": 3,
    "code_snippet": "query = f\"SELECT * FROM users WHERE username='{username}' AND password='{password}'\"",
    "is_patched": False,
    "patch_diff": '''
@@ -1,5 +1,5 @@
 def login(username, password):
-    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
+    query = "SELECT * FROM users WHERE username=? AND password=?"
+    result = db.execute(query, (username, password))
-    result = db.execute(query)
     return result.fetchone() is not None
''',
}

# Mock NVD API response
MOCK_NVD_RESPONSE_SQLI = {
    "resultsPerPage": 1,
    "startIndex": 0,
    "totalResults": 1,
    "format": "NVD_CVE",
    "version": "2.0",
    "timestamp": "2023-01-15T10:30:00.000",
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2023-TEST-0001",
                "sourceIdentifier": "cve@mitre.org",
                "published": "2023-01-15T10:30:00.000",
                "lastModified": "2023-01-20T14:45:00.000",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": "A SQL injection vulnerability exists in the login form of the application. "
                                 "An attacker can bypass authentication by injecting SQL commands in the username field."
                    }
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "source": "nvd@nist.gov",
                            "type": "Primary",
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                "attackVector": "NETWORK",
                                "attackComplexity": "LOW",
                                "privilegesRequired": "NONE",
                                "userInteraction": "NONE",
                                "scope": "UNCHANGED",
                                "confidentialityImpact": "HIGH",
                                "integrityImpact": "HIGH",
                                "availabilityImpact": "HIGH",
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL"
                            }
                        }
                    ]
                },
                "weaknesses": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "description": [
                            {
                                "lang": "en",
                                "value": "CWE-89: Improper Neutralization of Special Elements used in an SQL Command"
                            }
                        ]
                    }
                ],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "operator": "OR",
                                "negate": False,
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:testvendor:webapp:1.0.0:*:*:*:*:*:*:*",
                                        "matchCriteriaId": "test-criteria-1"
                                    },
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:testvendor:webapp:1.1.0:*:*:*:*:*:*:*",
                                        "matchCriteriaId": "test-criteria-2"
                                    }
                                ]
                            }
                        ]
                    }
                ],
                "references": [
                    {
                        "url": "https://github.com/testvendor/webapp/commit/abc123",
                        "source": "cve@mitre.org",
                        "tags": ["Patch", "Vendor Advisory"]
                    },
                    {
                        "url": "https://exploit-db.com/exploits/12345",
                        "source": "cve@mitre.org",
                        "tags": ["Exploit", "Third Party Advisory"]
                    }
                ]
            }
        }
    ]
}


def get_sample_cve_by_type(vuln_type: str) -> dict:
    """Get sample CVE by vulnerability type."""
    type_map = {
        "sqli": SAMPLE_CVE_SQLI,
        "xss": SAMPLE_CVE_XSS,
        "rce": SAMPLE_CVE_RCE,
        "ssrf": SAMPLE_CVE_SSRF,
        "path_traversal": SAMPLE_CVE_PATH_TRAVERSAL,
    }
    return type_map.get(vuln_type.lower(), SAMPLE_CVE_SQLI)


def get_sample_cve_by_id(cve_id: str) -> dict | None:
    """Get sample CVE by CVE ID."""
    for cve in SAMPLE_CVES:
        if cve["cve_id"] == cve_id:
            return cve
    return None
