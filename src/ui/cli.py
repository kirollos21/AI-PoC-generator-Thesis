"""
Command-line interface for POC Generator.

This module provides the main CLI entry point for the application.
"""

import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from src.config.settings import settings
from src.utils.logging import get_logger, setup_logging
from src.utils.validators import validate_cve_id, validate_github_repo_url

# Setup logging
setup_logging()
logger = get_logger(__name__)

# Rich console for beautiful output
console = Console()


@click.group()
@click.version_option(version=settings.app_version, prog_name=settings.app_name)
def cli() -> None:
    """
    POC Generator - AI-powered exploit generation and validation.

    Generate proof-of-concept exploits for CVE vulnerabilities using
    multi-agent AI system with automated validation.
    """
    pass


@cli.command()
@click.argument("cve_id", required=False)
@click.option(
    "--github",
    "-g",
    "github_repo",
    help="GitHub repository URL to analyze",
    type=str,
)
@click.option(
    "--output",
    "-o",
    "output_dir",
    help="Output directory for reports",
    type=click.Path(path_type=Path),
    default=None,
)
@click.option(
    "--no-validate",
    is_flag=True,
    help="Skip Docker validation (generate exploit only)",
    default=False,
)
@click.option(
    "--provider",
    "-p",
    help="LLM provider to use (openai, anthropic, ollama)",
    type=click.Choice(["openai", "anthropic", "ollama"], case_sensitive=False),
    default=None,
)
@click.option(
    "--debug",
    is_flag=True,
    help="Enable debug logging",
    default=False,
)
def generate(
    cve_id: Optional[str],
    github_repo: Optional[str],
    output_dir: Optional[Path],
    no_validate: bool,
    provider: Optional[str],
    debug: bool,
) -> None:
    """
    Generate a proof-of-concept exploit for a CVE or GitHub repository.

    Examples:

        poc-gen generate CVE-2023-12345

        poc-gen generate --github https://github.com/owner/repo

        poc-gen generate CVE-2023-12345 --output ./my-reports --debug
    """
    # Enable debug logging if requested
    if debug:
        settings.logging.level = "DEBUG"
        setup_logging()

    # Validate input
    if not cve_id and not github_repo:
        console.print("[red]Error: Must provide either CVE-ID or --github URL[/red]")
        sys.exit(1)

    if cve_id and github_repo:
        console.print("[red]Error: Cannot specify both CVE-ID and --github URL[/red]")
        sys.exit(1)

    # Display banner
    console.print(
        Panel.fit(
            f"[bold cyan]{settings.app_name}[/bold cyan] v{settings.app_version}\n"
            f"[dim]AI-Powered Exploit Generation & Validation[/dim]",
            border_style="cyan",
        )
    )

    try:
        # Validate and process CVE
        if cve_id:
            validated_cve = validate_cve_id(cve_id)
            console.print(f"\n[green]✓[/green] Target CVE: [bold]{validated_cve}[/bold]")
            logger.info("starting_cve_processing", cve_id=validated_cve)

            # TODO: Implement CVE processing
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
            ) as progress:
                progress.add_task(description="Fetching CVE data...", total=None)
                # Placeholder for actual implementation
                console.print("\n[yellow]⚠ CVE processing not yet implemented[/yellow]")

        # Validate and process GitHub repository
        elif github_repo:
            validated_url = validate_github_repo_url(github_repo)
            console.print(f"\n[green]✓[/green] Target Repository: [bold]{validated_url}[/bold]")
            logger.info("starting_github_analysis", repo_url=validated_url)

            # TODO: Implement GitHub repository processing
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
            ) as progress:
                progress.add_task(description="Analyzing repository...", total=None)
                # Placeholder for actual implementation
                console.print("\n[yellow]⚠ GitHub analysis not yet implemented[/yellow]")

        # Configuration summary
        console.print("\n[bold]Configuration:[/bold]")
        console.print(f"  LLM Provider: {provider or settings.llm.primary_provider}")
        console.print(f"  Validation: {'Disabled' if no_validate else 'Enabled'}")
        console.print(f"  Output Directory: {output_dir or settings.reports_dir}")

        console.print(
            "\n[bold green]✓ Setup complete![/bold green] "
            "[dim](Full implementation coming soon)[/dim]\n"
        )

    except Exception as e:
        logger.exception("cli_error", error=str(e))
        console.print(f"\n[bold red]Error:[/bold red] {e}\n")
        sys.exit(1)


@cli.command()
def init() -> None:
    """
    Initialize the POC Generator environment.

    This command:
    - Verifies database connection
    - Checks Docker availability
    - Validates configuration
    - Tests API connectivity
    """
    console.print(
        Panel.fit(
            "[bold cyan]POC Generator Initialization[/bold cyan]",
            border_style="cyan",
        )
    )

    # TODO: Implement initialization checks
    console.print("\n[yellow]⚠ Initialization not yet implemented[/yellow]\n")


@cli.command()
def status() -> None:
    """
    Show system status and health checks.

    Displays:
    - Database connection status
    - Redis connection status
    - Docker availability
    - LLM provider status
    """
    console.print(
        Panel.fit(
            "[bold cyan]System Status[/bold cyan]",
            border_style="cyan",
        )
    )

    # TODO: Implement status checks
    console.print("\n[yellow]⚠ Status check not yet implemented[/yellow]\n")


@cli.command()
@click.option(
    "--all",
    "show_all",
    is_flag=True,
    help="Show all configuration (including sensitive values)",
    default=False,
)
def config(show_all: bool) -> None:
    """
    Display current configuration.

    By default, sensitive values are hidden. Use --all to show everything.
    """
    console.print(
        Panel.fit(
            "[bold cyan]Configuration[/bold cyan]",
            border_style="cyan",
        )
    )

    console.print("\n[bold]Application:[/bold]")
    console.print(f"  Name: {settings.app_name}")
    console.print(f"  Version: {settings.app_version}")
    console.print(f"  Environment: {settings.environment}")
    console.print(f"  Debug: {settings.debug}")

    console.print("\n[bold]Database:[/bold]")
    console.print(f"  Host: {settings.database.host}:{settings.database.port}")
    console.print(f"  Database: {settings.database.db}")
    console.print(f"  User: {settings.database.user}")
    if show_all:
        console.print(f"  Password: {settings.database.password}")

    console.print("\n[bold]Redis:[/bold]")
    console.print(f"  Host: {settings.redis.host}:{settings.redis.port}")
    console.print(f"  Database: {settings.redis.db}")

    console.print("\n[bold]LLM:[/bold]")
    console.print(f"  Primary Provider: {settings.llm.primary_provider}")
    console.print(f"  Fallback Provider: {settings.llm.fallback_provider}")
    console.print(f"  OpenAI Model: {settings.llm.openai_model}")
    console.print(f"  Anthropic Model: {settings.llm.anthropic_model}")
    if show_all:
        console.print(f"  OpenAI API Key: {settings.llm.openai_api_key or 'Not set'}")
        console.print(f"  Anthropic API Key: {settings.llm.anthropic_api_key or 'Not set'}")

    console.print("\n[bold]Docker:[/bold]")
    console.print(f"  Max Containers: {settings.docker.max_concurrent_containers}")
    console.print(f"  CPU Limit: {settings.docker.cpu_limit} cores")
    console.print(f"  Memory Limit: {settings.docker.memory_limit}")
    console.print(f"  Timeout: {settings.docker.timeout}s")

    console.print()


def main() -> None:
    """Main entry point for CLI."""
    try:
        cli()
    except KeyboardInterrupt:
        console.print("\n\n[yellow]Interrupted by user[/yellow]")
        sys.exit(130)
    except Exception as e:
        logger.exception("unexpected_error", error=str(e))
        console.print(f"\n[bold red]Unexpected error:[/bold red] {e}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
