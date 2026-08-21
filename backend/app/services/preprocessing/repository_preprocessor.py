import os
from pathlib import Path
from typing import List, Dict, Any, Set
from dataclasses import dataclass
import magic

from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class FileInfo:
    path: str
    relative_path: str
    size: int
    mime_type: str
    language: str
    extension: str
    is_binary: bool
    is_text: bool
    lines: int = 0
    encoding: str = "utf-8"


class RepositoryPreprocessor:
    SUPPORTED_LANGUAGES = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".go": "go",
        ".rs": "rust",
        ".java": "java",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".cxx": "cpp",
        ".c": "c",
        ".h": "c",
        ".hpp": "cpp",
        ".cs": "csharp",
        ".php": "php",
        ".rb": "ruby",
        ".swift": "swift",
        ".kt": "kotlin",
        ".scala": "scala",
        ".r": "r",
        ".m": "matlab",
        ".pl": "perl",
        ".sh": "shell",
        ".bash": "shell",
        ".zsh": "shell",
        ".ps1": "powershell",
        ".sql": "sql",
        ".html": "html",
        ".htm": "html",
        ".css": "css",
        ".scss": "scss",
        ".sass": "sass",
        ".less": "less",
        ".xml": "xml",
        ".json": "json",
        ".yaml": "yaml",
        ".yml": "yaml",
        ".toml": "toml",
        ".ini": "ini",
        ".cfg": "ini",
        ".conf": "ini",
        ".md": "markdown",
        ".rst": "rst",
        ".txt": "text",
        ".dockerfile": "dockerfile",
        ".tf": "terraform",
        ".hcl": "hcl",
    }

    IGNORE_DIRS = {
        ".git", ".github", ".gitlab", "__pycache__", "node_modules",
        "venv", "env", ".venv", ".env", "dist", "build", "target",
        ".next", ".nuxt", "coverage", ".nyc_output", ".pytest_cache",
        ".mypy_cache", ".ruff_cache", ".tox", ".eggs", "*.egg-info",
        "vendor", "bower_components", "jspm_packages", ".sass-cache",
        ".cache", ".parcel-cache", ".eslintcache", ".stylelintcache",
    }

    IGNORE_FILES = {
        ".gitignore", ".gitattributes", ".gitmodules", ".editorconfig",
        ".eslintrc", ".prettierrc", ".babelrc", ".stylelintrc",
        "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
        "requirements.txt", "Pipfile", "Pipfile.lock", "poetry.lock",
        "setup.py", "setup.cfg", "pyproject.toml", "tox.ini",
        "Makefile", "CMakeLists.txt", "configure.ac", "configure.in",
        "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
        ".dockerignore", "Jenkinsfile", ".travis.yml", ".circleci",
        "README.md", "README.rst", "README.txt", "CHANGELOG.md",
        "LICENSE", "LICENSE.txt", "LICENSE.md", "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md", "SECURITY.md", "SUPPORT.md",
    }

    MAX_FILE_SIZE = 1024 * 1024

    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.max_file_size = self.config.get("max_file_size", self.MAX_FILE_SIZE)
        self.ignore_dirs = self.config.get("ignore_dirs", self.IGNORE_DIRS)
        self.ignore_files = self.config.get("ignore_files", self.IGNORE_FILES)

    def preprocess(self, repo_path: str) -> Dict[str, Any]:
        repo_path = Path(repo_path).resolve()
        if not repo_path.exists():
            raise ValueError(f"Repository path does not exist: {repo_path}")

        files = self._scan_files(repo_path)
        file_infos = [self._analyze_file(f, repo_path) for f in files]
        file_infos = [fi for fi in file_infos if fi is not None]

        stats = self._compute_statistics(file_infos)

        return {
            "repository_path": str(repo_path),
            "files": file_infos,
            "statistics": stats,
            "languages": self._get_language_stats(file_infos),
        }

    def _scan_files(self, repo_path: Path) -> List[Path]:
        files = []
        for root, dirs, filenames in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in self.ignore_dirs and not d.startswith(".")]

            for filename in filenames:
                if filename in self.ignore_files:
                    continue
                if any(filename.endswith(ext) for ext in [".lock", ".log", ".tmp", ".temp", ".bak", ".swp"]):
                    continue

                filepath = Path(root) / filename
                try:
                    if filepath.stat().st_size <= self.max_file_size:
                        files.append(filepath)
                except OSError:
                    continue

        return files

    def _analyze_file(self, filepath: Path, repo_path: Path) -> FileInfo:
        try:
            stat = filepath.stat()
            relative_path = filepath.relative_to(repo_path)

            mime_type = magic.from_file(str(filepath), mime=True)
            is_binary = not mime_type.startswith("text/") and mime_type not in [
                "application/json", "application/xml", "application/yaml",
                "application/x-yaml", "application/toml", "application/x-sh",
            ]

            extension = filepath.suffix.lower()
            language = self.SUPPORTED_LANGUAGES.get(extension, "unknown")

            lines = 0
            encoding = "utf-8"
            if not is_binary:
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        lines = sum(1 for _ in f)
                except UnicodeDecodeError:
                    try:
                        with open(filepath, "r", encoding="latin-1") as f:
                            lines = sum(1 for _ in f)
                        encoding = "latin-1"
                    except Exception:
                        is_binary = True

            return FileInfo(
                path=str(filepath),
                relative_path=str(relative_path),
                size=stat.st_size,
                mime_type=mime_type,
                language=language,
                extension=extension,
                is_binary=is_binary,
                is_text=not is_binary,
                lines=lines,
                encoding=encoding,
            )
        except Exception as e:
            logger.warning("Failed to analyze file", file=str(filepath), error=str(e))
            return None

    def _compute_statistics(self, files: List[FileInfo]) -> Dict[str, Any]:
        total_files = len(files)
        total_size = sum(f.size for f in files)
        total_lines = sum(f.lines for f in files)
        text_files = sum(1 for f in files if f.is_text)
        binary_files = sum(1 for f in files if f.is_binary)

        return {
            "total_files": total_files,
            "total_size_bytes": total_size,
            "total_lines": total_lines,
            "text_files": text_files,
            "binary_files": binary_files,
            "average_file_size": total_size / total_files if total_files > 0 else 0,
            "average_lines_per_file": total_lines / text_files if text_files > 0 else 0,
        }

    def _get_language_stats(self, files: List[FileInfo]) -> Dict[str, Dict[str, Any]]:
        languages = {}
        for f in files:
            if f.language not in languages:
                languages[f.language] = {"files": 0, "lines": 0, "size": 0}
            languages[f.language]["files"] += 1
            languages[f.language]["lines"] += f.lines
            languages[f.language]["size"] += f.size
        return languages

    def get_files_by_language(self, files: List[FileInfo], language: str) -> List[FileInfo]:
        return [f for f in files if f.language == language]

    def get_text_files(self, files: List[FileInfo]) -> List[FileInfo]:
        return [f for f in files if f.is_text]