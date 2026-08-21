#!/usr/bin/env python3
"""
Database initialization script for FakeRepoDetect-AI.
Run this script to initialize the database with migrations.
"""

import asyncio
import sys
from pathlib import Path

# Add the backend directory to the path
sys.path.insert(0, str(Path(__file__).parent.parent / "backend"))

from app.db.session import init_db
from app.core.config import settings


async def main():
    print(f"Initializing database: {settings.DATABASE_URL}")
    print(f"Environment: {settings.ENVIRONMENT}")
    
    try:
        await init_db()
        print("Database initialized successfully!")
    except Exception as e:
        print(f"Error initializing database: {e}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())