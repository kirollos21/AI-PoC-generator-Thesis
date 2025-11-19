#!/usr/bin/env python3
"""
Initialize the database with all required tables and extensions.
"""

import asyncio
from src.data_ingestion.knowledge_module.database import db
from src.utils.logging import get_logger

logger = get_logger(__name__)


def main():
    """Initialize database tables."""
    print("🔧 Initializing database...")

    try:
        # Initialize database connection
        print("  ► Connecting to database...")
        db.init_db(echo=False)

        # Create all tables
        print("  ► Creating tables...")
        db.create_tables()

        # Verify tables were created
        from sqlalchemy import inspect
        inspector = inspect(db._engine)
        tables = inspector.get_table_names()

        print(f"\n✅ Database initialized successfully!")
        print(f"\n📊 Created {len(tables)} tables:")
        for table in sorted(tables):
            print(f"  • {table}")

        # Close connection
        db.close()

    except Exception as e:
        print(f"\n❌ Error: {e}")
        logger.exception("database_initialization_failed", error=str(e))
        return 1

    return 0


if __name__ == "__main__":
    exit(main())
