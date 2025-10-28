"""
Vector store for semantic search using pgvector.

This module provides semantic search capabilities for vulnerabilities
using OpenAI embeddings and pgvector for similarity search.
"""

from typing import Any, Optional

import openai
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from src.config.settings import settings
from src.data_ingestion.knowledge_module.models import Vulnerability
from src.utils.exceptions import LLMAPIException
from src.utils.logging import get_logger

logger = get_logger(__name__)


class VectorStore:
    """
    Vector store for semantic search.

    Uses OpenAI embeddings and pgvector for efficient similarity search
    over vulnerability descriptions.
    """

    def __init__(self, session: Session | AsyncSession, embedding_model: str = "text-embedding-ada-002") -> None:
        """
        Initialize vector store.

        Args:
            session: Database session (sync or async)
            embedding_model: OpenAI embedding model name
        """
        self.session = session
        self.is_async = isinstance(session, AsyncSession)
        self.embedding_model = embedding_model
        self.embedding_dimension = 1536  # ada-002 dimension

        # Configure OpenAI
        if settings.llm.openai_api_key:
            openai.api_key = settings.llm.openai_api_key
        else:
            logger.warning("openai_api_key_not_configured")

    async def generate_embedding(self, text: str) -> list[float]:
        """
        Generate embedding for text using OpenAI.

        Args:
            text: Text to embed

        Returns:
            List of floats representing the embedding vector

        Raises:
            LLMAPIException: If embedding generation fails
        """
        if not text:
            return [0.0] * self.embedding_dimension

        try:
            # Clean and truncate text (ada-002 supports 8191 tokens)
            clean_text = text.strip().replace("\n", " ")[:8000]

            response = await openai.Embedding.acreate(
                input=clean_text,
                model=self.embedding_model,
            )

            embedding = response["data"][0]["embedding"]
            logger.debug("embedding_generated", text_length=len(clean_text))
            return embedding

        except Exception as e:
            logger.exception("embedding_generation_failed", error=str(e))
            raise LLMAPIException(
                "Failed to generate embedding",
                details={"error": str(e), "text_length": len(text)},
            )

    async def add_vulnerability_embedding(self, vulnerability: Vulnerability) -> None:
        """
        Generate and store embedding for vulnerability description.

        Args:
            vulnerability: Vulnerability instance to embed
        """
        if not vulnerability.description:
            logger.warning("no_description_to_embed", cve_id=vulnerability.cve_id)
            return

        try:
            embedding = await self.generate_embedding(vulnerability.description)
            vulnerability.description_embedding = embedding

            if self.is_async:
                await self.session.flush()
            else:
                self.session.flush()

            logger.info("vulnerability_embedding_added", cve_id=vulnerability.cve_id)

        except Exception as e:
            logger.exception("embedding_addition_failed", cve_id=vulnerability.cve_id, error=str(e))
            # Don't fail the entire operation if embedding fails
            pass

    async def search_similar_vulnerabilities(
        self,
        query_text: str,
        limit: int = 10,
        threshold: float = 0.7,
        vulnerability_type: Optional[str] = None,
    ) -> list[tuple[Vulnerability, float]]:
        """
        Search for similar vulnerabilities using semantic search.

        Args:
            query_text: Query text to search for
            limit: Maximum number of results
            threshold: Minimum similarity threshold (0-1)
            vulnerability_type: Optional filter by vulnerability type

        Returns:
            List of (Vulnerability, similarity_score) tuples
        """
        try:
            # Generate embedding for query
            query_embedding = await self.generate_embedding(query_text)

            # Build similarity query using cosine distance
            # In pgvector, lower distance = more similar
            # cosine_distance range: 0 (identical) to 2 (opposite)
            # We convert to similarity score: 1 - (distance / 2)
            base_query = select(
                Vulnerability,
                (1 - (Vulnerability.description_embedding.cosine_distance(query_embedding) / 2)).label("similarity")
            ).where(
                Vulnerability.description_embedding.isnot(None)
            )

            # Add type filter if specified
            if vulnerability_type:
                base_query = base_query.where(Vulnerability.vulnerability_type == vulnerability_type)

            # Filter by similarity threshold and order by similarity
            query = (
                base_query
                .having(text(f"similarity >= {threshold}"))
                .order_by(text("similarity DESC"))
                .limit(limit)
            )

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            results = [(row[0], row[1]) for row in result.all()]

            logger.info(
                "similarity_search_completed",
                query_length=len(query_text),
                results_count=len(results),
            )

            return results

        except Exception as e:
            logger.exception("similarity_search_failed", error=str(e))
            return []

    async def find_related_cves(
        self,
        cve_id: str,
        limit: int = 10,
        threshold: float = 0.75,
    ) -> list[tuple[Vulnerability, float]]:
        """
        Find CVEs related to a given CVE using semantic similarity.

        Args:
            cve_id: CVE ID to find related vulnerabilities for
            limit: Maximum number of results
            threshold: Minimum similarity threshold

        Returns:
            List of (Vulnerability, similarity_score) tuples
        """
        try:
            # Get the vulnerability
            query = select(Vulnerability).where(Vulnerability.cve_id == cve_id)

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            vulnerability = result.scalar_one_or_none()

            if not vulnerability or not vulnerability.description:
                logger.warning("vulnerability_not_found_or_no_description", cve_id=cve_id)
                return []

            # Search using the vulnerability's description
            results = await self.search_similar_vulnerabilities(
                query_text=vulnerability.description,
                limit=limit + 1,  # +1 because we'll filter out the original
                threshold=threshold,
                vulnerability_type=vulnerability.vulnerability_type,
            )

            # Filter out the original vulnerability
            filtered_results = [
                (vuln, score) for vuln, score in results
                if vuln.cve_id != cve_id
            ][:limit]

            logger.info(
                "related_cves_found",
                cve_id=cve_id,
                related_count=len(filtered_results),
            )

            return filtered_results

        except Exception as e:
            logger.exception("related_cves_search_failed", cve_id=cve_id, error=str(e))
            return []

    async def update_all_embeddings(self, batch_size: int = 100) -> int:
        """
        Update embeddings for all vulnerabilities without embeddings.

        Args:
            batch_size: Number of vulnerabilities to process in each batch

        Returns:
            Number of embeddings generated
        """
        try:
            # Find vulnerabilities without embeddings
            query = select(Vulnerability).where(
                Vulnerability.description_embedding.is_(None),
                Vulnerability.description.isnot(None),
            ).limit(batch_size)

            if self.is_async:
                result = await self.session.execute(query)
            else:
                result = self.session.execute(query)

            vulnerabilities = list(result.scalars().all())

            count = 0
            for vulnerability in vulnerabilities:
                await self.add_vulnerability_embedding(vulnerability)
                count += 1

            if self.is_async:
                await self.session.commit()
            else:
                self.session.commit()

            logger.info("embeddings_updated", count=count)
            return count

        except Exception as e:
            logger.exception("embedding_update_failed", error=str(e))
            return 0


# Example usage
async def example_usage() -> None:
    """Example usage of VectorStore."""
    from src.data_ingestion.knowledge_module.database import db

    await db.init_async_db()

    async with db.get_async_session() as session:
        vector_store = VectorStore(session)

        # Search for similar vulnerabilities
        results = await vector_store.search_similar_vulnerabilities(
            query_text="SQL injection in login form",
            limit=5,
            threshold=0.7,
        )

        for vulnerability, score in results:
            print(f"{vulnerability.cve_id}: {score:.3f} - {vulnerability.summary}")

        # Find related CVEs
        related = await vector_store.find_related_cves(
            cve_id="CVE-2023-12345",
            limit=5,
        )

        for vulnerability, score in related:
            print(f"{vulnerability.cve_id}: {score:.3f} - {vulnerability.summary}")
