#!/usr/bin/env python3
"""Clean Python file - should not trigger findings."""

import os
import subprocess
import json
from pathlib import Path
from typing import List, Dict, Optional


def process_files(directory: str) -> List[str]:
    """Process files in a directory safely."""
    results = []
    for file_path in Path(directory).glob("*.txt"):
        with open(file_path, "r") as f:
            results.append(f.read())
    return results


def safe_subprocess_call(args: List[str]) -> str:
    """Safely run subprocess without shell=True."""
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=30
    )
    return result.stdout


def main():
    """Main entry point."""
    config = {
        "debug": False,
        "max_files": 100,
    }
    
    files = process_files("/tmp/data")
    output = safe_subprocess_call(["ls", "-la"])
    print(f"Processed {len(files)} files")
    print(json.dumps(config, indent=2))


if __name__ == "__main__":
    main()