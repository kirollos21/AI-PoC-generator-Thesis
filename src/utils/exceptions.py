"""
Custom exceptions for the POC Generator application.

This module defines all custom exceptions used throughout the application
for better error handling and reporting.
"""


class POCGeneratorException(Exception):
    """Base exception for all POC Generator errors."""

    def __init__(self, message: str, details: dict | None = None) -> None:
        """
        Initialize exception.

        Args:
            message: Error message
            details: Additional error details
        """
        self.message = message
        self.details = details or {}
        super().__init__(self.message)


# Data Ingestion Exceptions
class ScraperException(POCGeneratorException):
    """Base exception for scraper errors."""


class NVDAPIException(ScraperException):
    """Exception for NVD API errors."""


class GitHubAPIException(ScraperException):
    """Exception for GitHub API errors."""


class RateLimitException(ScraperException):
    """Exception for API rate limit errors."""


class DataParseException(ScraperException):
    """Exception for data parsing errors."""


# Database Exceptions
class DatabaseException(POCGeneratorException):
    """Base exception for database errors."""


class ConnectionException(DatabaseException):
    """Exception for database connection errors."""


class QueryException(DatabaseException):
    """Exception for database query errors."""


# Agent Exceptions
class AgentException(POCGeneratorException):
    """Base exception for agent errors."""


class AgentTimeoutException(AgentException):
    """Exception for agent timeout errors."""


class AgentInitializationException(AgentException):
    """Exception for agent initialization errors."""


class AgentRegistryException(AgentException):
    """Exception for agent registry errors."""


class MessageRoutingException(AgentException):
    """Exception for message routing errors."""


class StateManagementException(AgentException):
    """Exception for state management errors."""


# LLM Exceptions
class LLMException(POCGeneratorException):
    """Base exception for LLM errors."""


class LLMAPIException(LLMException):
    """Exception for LLM API errors."""


class LLMRateLimitException(LLMException):
    """Exception for LLM rate limit errors."""


class LLMResponseException(LLMException):
    """Exception for invalid LLM responses."""


# Docker Exceptions
class DockerException(POCGeneratorException):
    """Base exception for Docker errors."""


class ContainerCreationException(DockerException):
    """Exception for container creation errors."""


class ContainerExecutionException(DockerException):
    """Exception for container execution errors."""


class ContainerTimeoutException(DockerException):
    """Exception for container timeout errors."""


class ContainerCleanupException(DockerException):
    """Exception for container cleanup errors."""


class ResourceLimitException(DockerException):
    """Exception for resource limit errors."""


# Analysis Exceptions
class AnalysisException(POCGeneratorException):
    """Base exception for analysis errors."""


# Exploit Generation Exceptions
class ExploitException(POCGeneratorException):
    """Base exception for exploit generation errors."""


class GenerationException(ExploitException):
    """Exception for general generation errors."""


class VulnerabilityIdentificationException(ExploitException):
    """Exception for vulnerability identification errors."""


class ExploitGenerationException(ExploitException):
    """Exception for exploit code generation errors."""


class ExploitValidationException(ExploitException):
    """Exception for exploit validation errors."""


class ExploitRefinementException(ExploitException):
    """Exception for exploit refinement errors."""


# Validation Exceptions
class ValidationException(POCGeneratorException):
    """Base exception for validation errors."""


class InputValidationException(ValidationException):
    """Exception for input validation errors."""


class CVEValidationException(ValidationException):
    """Exception for CVE validation errors."""


# Configuration Exceptions
class ConfigurationException(POCGeneratorException):
    """Base exception for configuration errors."""


class MissingConfigurationException(ConfigurationException):
    """Exception for missing configuration values."""


class InvalidConfigurationException(ConfigurationException):
    """Exception for invalid configuration values."""


# Communication Exceptions
class CommunicationException(POCGeneratorException):
    """Base exception for communication errors."""


class MessageBrokerException(CommunicationException):
    """Exception for message broker errors."""


class MessageQueueException(CommunicationException):
    """Exception for message queue errors."""


class RedisException(CommunicationException):
    """Exception for Redis errors."""


# Reporting Exceptions
class ReportingException(POCGeneratorException):
    """Base exception for reporting errors."""


class ReportGenerationException(ReportingException):
    """Exception for report generation errors."""


class TemplateRenderingException(ReportingException):
    """Exception for template rendering errors."""


# Orchestration Exceptions
class OrchestrationException(POCGeneratorException):
    """Base exception for orchestration errors."""


class WorkflowException(OrchestrationException):
    """Exception for workflow errors."""


# Environment Builder Exceptions
class EnvironmentException(POCGeneratorException):
    """Base exception for environment errors."""


class EnvironmentBuilderException(EnvironmentException):
    """Exception for environment builder errors."""


class EnvironmentCreationException(EnvironmentException):
    """Exception for environment creation errors."""


class EnvironmentCacheException(EnvironmentException):
    """Exception for environment cache errors."""


# Template Exceptions
class TemplateException(POCGeneratorException):
    """Base exception for template errors."""


class TemplateLoadException(TemplateException):
    """Exception for template loading errors."""
