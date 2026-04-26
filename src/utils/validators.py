"""
Input validation utilities for the POC Generator application.

This module provides validation functions for various inputs like
CVE IDs, URLs, and other user-provided data.
"""

import re
from typing import Pattern
from urllib.parse import urlparse

from src.utils.exceptions import CVEValidationException, InputValidationException

# Regex patterns
CVE_PATTERN: Pattern[str] = re.compile(r"^CVE-\d{4}-[A-Z0-9][A-Z0-9-]*$", re.IGNORECASE)
GITHUB_REPO_PATTERN: Pattern[str] = re.compile(
    r"^https?://github\.com/[\w\-\.]+/[\w\-\.]+/?$",
    re.IGNORECASE,
)


def validate_cve_id(cve_id: str) -> str:
    """
    Validate CVE ID format.

    Args:
        cve_id: CVE identifier to validate

    Returns:
        Normalized CVE ID (uppercase)

    Raises:
        CVEValidationException: If CVE ID format is invalid
    """
    if not cve_id:
        raise CVEValidationException("CVE ID cannot be empty", details={"input": cve_id})

    # Normalize to uppercase
    cve_id = cve_id.strip().upper()

    # Validate format
    if not CVE_PATTERN.match(cve_id):
        raise CVEValidationException(
            "Invalid CVE ID format. Expected format: CVE-YYYY-NNNNN",
            details={"input": cve_id, "expected_format": "CVE-YYYY-NNNNN"},
        )

    # Extract and validate year (allow future/test years up to 9999)
    year_str = cve_id.split("-")[1]
    year = int(year_str)
    if year < 1999:
        raise CVEValidationException(
            "CVE year out of valid range (must be >= 1999)",
            details={"input": cve_id, "year": year},
        )

    return cve_id


def validate_url(url: str, allowed_schemes: list[str] | None = None) -> str:
    """
    Validate URL format and scheme.

    Args:
        url: URL to validate
        allowed_schemes: List of allowed schemes (default: ["http", "https"])

    Returns:
        Validated URL

    Raises:
        InputValidationException: If URL is invalid
    """
    if not url:
        raise InputValidationException("URL cannot be empty", details={"input": url})

    url = url.strip()
    allowed_schemes = allowed_schemes or ["http", "https"]

    try:
        parsed = urlparse(url)
    except Exception as e:
        raise InputValidationException(
            "Invalid URL format",
            details={"input": url, "error": str(e)},
        )

    # Validate scheme
    if parsed.scheme not in allowed_schemes:
        raise InputValidationException(
            f"URL scheme must be one of {allowed_schemes}",
            details={"input": url, "scheme": parsed.scheme, "allowed": allowed_schemes},
        )

    # Validate netloc (domain)
    if not parsed.netloc:
        raise InputValidationException(
            "URL must have a valid domain",
            details={"input": url},
        )

    return url


def validate_github_repo_url(url: str) -> str:
    """
    Validate GitHub repository URL.

    Args:
        url: GitHub repository URL to validate

    Returns:
        Validated GitHub repository URL

    Raises:
        InputValidationException: If URL is not a valid GitHub repository
    """
    url = validate_url(url, allowed_schemes=["http", "https"])

    if not GITHUB_REPO_PATTERN.match(url):
        raise InputValidationException(
            "Invalid GitHub repository URL format",
            details={
                "input": url,
                "expected_format": "https://github.com/owner/repo",
            },
        )

    return url


def validate_docker_image_name(image_name: str) -> str:
    """
    Validate Docker image name format.

    Args:
        image_name: Docker image name to validate

    Returns:
        Validated image name

    Raises:
        InputValidationException: If image name is invalid
    """
    if not image_name:
        raise InputValidationException(
            "Docker image name cannot be empty",
            details={"input": image_name},
        )

    image_name = image_name.strip()

    # Docker image name pattern (simplified)
    # Format: [registry/][namespace/]name[:tag][@digest]
    pattern = re.compile(
        r"^(?:[a-z0-9\-\.]+(?::[0-9]+)?/)?"  # Optional registry with port
        r"(?:[a-z0-9\-_\.]+/)?"  # Optional namespace
        r"[a-z0-9\-_\.]+"  # Image name (required)
        r"(?::[a-z0-9\-_\.]+)?"  # Optional tag
        r"(?:@sha256:[a-f0-9]{64})?$",  # Optional digest
        re.IGNORECASE,
    )

    if not pattern.match(image_name):
        raise InputValidationException(
            "Invalid Docker image name format",
            details={"input": image_name},
        )

    return image_name


def validate_port(port: int | str) -> int:
    """
    Validate port number.

    Args:
        port: Port number to validate

    Returns:
        Validated port number as integer

    Raises:
        InputValidationException: If port is invalid
    """
    try:
        port_int = int(port)
    except (ValueError, TypeError) as e:
        raise InputValidationException(
            "Port must be a valid integer",
            details={"input": port, "error": str(e)},
        )

    if port_int < 1 or port_int > 65535:
        raise InputValidationException(
            "Port must be between 1 and 65535",
            details={"input": port_int},
        )

    return port_int


def validate_severity(severity: str) -> str:
    """
    Validate vulnerability severity level.

    Args:
        severity: Severity level to validate

    Returns:
        Normalized severity level (uppercase)

    Raises:
        InputValidationException: If severity is invalid
    """
    valid_severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]

    if not severity:
        raise InputValidationException(
            "Severity cannot be empty",
            details={"input": severity},
        )

    severity = severity.strip().upper()

    if severity not in valid_severities:
        raise InputValidationException(
            f"Severity must be one of {valid_severities}",
            details={"input": severity, "valid_options": valid_severities},
        )

    return severity


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename to prevent path traversal and other attacks.

    Args:
        filename: Filename to sanitize

    Returns:
        Sanitized filename

    Raises:
        InputValidationException: If filename is invalid or dangerous
    """
    if not filename:
        raise InputValidationException(
            "Filename cannot be empty",
            details={"input": filename},
        )

    filename = filename.strip()

    # Check for path traversal attempts
    if ".." in filename or "/" in filename or "\\" in filename:
        raise InputValidationException(
            "Filename cannot contain path separators or parent directory references",
            details={"input": filename},
        )

    # Remove potentially dangerous characters
    sanitized = re.sub(r'[^\w\s\-\.]', '_', filename)

    # Ensure filename is not empty after sanitization
    if not sanitized or sanitized.isspace():
        raise InputValidationException(
            "Filename contains only invalid characters",
            details={"input": filename, "sanitized": sanitized},
        )

    return sanitized
