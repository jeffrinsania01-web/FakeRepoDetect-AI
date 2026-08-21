import os
import re
import shutil
import tempfile
import asyncio
from pathlib import Path
from typing import Optional, List, Dict, Any
from urllib.parse import urlparse
from contextlib import asynccontextmanager

import git
from github import Github, Auth
from github.GithubException import (
    GithubException,
    RateLimitExceededException,
    UnknownObjectException,
    BadCredentialsException,
)
from github.Repository import Repository as GitHubRepository

from app.core.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)


class GitHubCollectorError(Exception):
    """Base exception for GitHub collector errors."""
    pass


class InvalidRepositoryURLError(GitHubCollectorError):
    """Raised when the repository URL is invalid."""
    pass


class RepositoryNotFoundError(GitHubCollectorError):
    """Raised when the repository does not exist or is not accessible."""
    pass


class RepositoryPrivateError(GitHubCollectorError):
    """Raised when the repository is private and cannot be accessed."""
    pass


class RepositoryTooLargeError(GitHubCollectorError):
    """Raised when the repository exceeds the maximum allowed size."""
    pass


class GitHubRateLimitError(GitHubCollectorError):
    """Raised when GitHub API rate limit is exceeded."""
    pass


class GitHubAuthenticationError(GitHubCollectorError):
    """Raised when GitHub authentication fails."""
    pass


class CloneError(GitHubCollectorError):
    """Raised when repository cloning fails."""
    pass


GITHUB_URL_PATTERN = re.compile(
    r"^https?://(?:www\.)?github\.com/([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)/"
    r"([a-zA-Z0-9_.-]+)(?:\.git)?/?(?:\?.*)?$"
)

VALID_GITHUB_HOSTS = {"github.com", "www.github.com"}


class GitHubCollector:
    def __init__(self, token: Optional[str] = None):
        self.token = token or settings.GITHUB_TOKEN
        self._github = Github(auth=Auth.Token(self.token)) if self.token else Github()
        self.temp_dir = Path(settings.LOCAL_STORAGE_PATH) / "repos"
        self.temp_dir.mkdir(parents=True, exist_ok=True)
        self._max_repo_size_bytes = settings.MAX_REPO_SIZE_MB * 1024 * 1024
        self._clone_timeout = settings.ANALYSIS_TIMEOUT_SECONDS

    @property
    def github(self) -> Github:
        return self._github

    def validate_repository_url(self, repo_url: str) -> tuple[str, str]:
        """
        Validate a GitHub repository URL and extract owner and name.
        
        Args:
            repo_url: The GitHub repository URL to validate
            
        Returns:
            Tuple of (owner, name)
            
        Raises:
            InvalidRepositoryURLError: If the URL is invalid
        """
        if not repo_url or not isinstance(repo_url, str):
            raise InvalidRepositoryURLError("Repository URL cannot be empty")
        
        parsed = urlparse(repo_url.strip())
        
        if parsed.scheme not in ("http", "https"):
            raise InvalidRepositoryURLError(f"Invalid URL scheme: {parsed.scheme}. Must be http or https")
        
        if parsed.netloc.lower() not in VALID_GITHUB_HOSTS:
            raise InvalidRepositoryURLError(f"Invalid host: {parsed.netloc}. Must be github.com")
        
        match = GITHUB_URL_PATTERN.match(repo_url.strip())
        if not match:
            raise InvalidRepositoryURLError(
                f"Invalid GitHub repository URL format: {repo_url}. "
                f"Expected format: https://github.com/owner/repo"
            )
        
        owner, name = match.groups()
        
        if not owner or not name:
            raise InvalidRepositoryURLError("Owner and repository name cannot be empty")
        
        if name.endswith(".git"):
            name = name[:-4]
        
        return owner, name

    def _check_rate_limit(self) -> None:
        """Check GitHub API rate limit and raise if exceeded."""
        try:
            rate_limit = self._github.get_rate_limit()
            if rate_limit.core.remaining == 0:
                reset_time = rate_limit.core.reset
                raise GitHubRateLimitError(
                    f"GitHub API rate limit exceeded. Resets at {reset_time}"
                )
        except GithubException:
            pass

    def _check_repository_access(self, repo: GitHubRepository) -> None:
        """Check if repository is accessible and not private without auth."""
        if repo.private and not self.token:
            raise RepositoryPrivateError(
                f"Repository {repo.full_name} is private. "
                f"Provide a GitHub token to access private repositories."
            )

    def _check_repository_size(self, repo: GitHubRepository) -> None:
        """Check if repository size is within limits."""
        size_bytes = repo.size * 1024
        if size_bytes > self._max_repo_size_bytes:
            raise RepositoryTooLargeError(
                f"Repository size ({repo.size} KB) exceeds maximum allowed size "
                f"({settings.MAX_REPO_SIZE_MB} MB)"
            )

    async def _run_in_executor(self, func, *args, **kwargs):
        """Run a blocking function in the thread pool executor."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, lambda: func(*args, **kwargs))

    @asynccontextmanager
    async def _temporary_repository(self, owner: str, name: str):
        """Context manager for temporary repository with automatic cleanup."""
        local_path = self.temp_dir / f"{owner}_{name}"
        try:
            yield local_path
        except Exception:
            if local_path.exists():
                shutil.rmtree(local_path, ignore_errors=True)
            raise

    async def collect_repository(
        self,
        repo_url: str,
        commit_sha: Optional[str] = None,
        branch: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Collect a GitHub repository for analysis.
        
        Args:
            repo_url: GitHub repository URL (public)
            commit_sha: Optional specific commit SHA to checkout
            branch: Optional branch name to checkout
            
        Returns:
            Dictionary with repository metadata and local path
            
        Raises:
            InvalidRepositoryURLError: If URL is invalid
            RepositoryNotFoundError: If repository doesn't exist
            RepositoryPrivateError: If repository is private and no token provided
            RepositoryTooLargeError: If repository exceeds size limit
            GitHubRateLimitError: If GitHub API rate limit exceeded
            GitHubAuthenticationError: If authentication fails
            CloneError: If cloning fails
        """
        self._check_rate_limit()
        
        owner, name = self.validate_repository_url(repo_url)
        logger.info("Collecting repository", owner=owner, name=name, url=repo_url)
        
        try:
            repo = await self._run_in_executor(self._github.get_repo, f"{owner}/{name}")
        except UnknownObjectException:
            raise RepositoryNotFoundError(f"Repository not found: {owner}/{name}")
        except BadCredentialsException:
            raise GitHubAuthenticationError("Invalid GitHub credentials")
        except RateLimitExceededException as e:
            raise GitHubRateLimitError(f"GitHub API rate limit exceeded: {e}")
        except GithubException as e:
            if e.status == 403 and "rate limit" in str(e).lower():
                raise GitHubRateLimitError(f"GitHub API rate limit exceeded: {e}")
            raise RepositoryNotFoundError(f"Failed to access repository: {e}")
        except Exception as e:
            logger.error("Unexpected error accessing repository", error=str(e))
            raise RepositoryNotFoundError(f"Failed to access repository: {e}")
        
        self._check_repository_access(repo)
        self._check_repository_size(repo)
        
        async with self._temporary_repository(owner, name) as local_path:
            clone_url = repo.clone_url
            if self.token:
                clone_url = clone_url.replace("https://", f"https://{self.token}@")
            
            logger.info("Cloning repository", repo=repo.full_name, path=str(local_path))
            
            try:
                repo_obj = await self._run_in_executor(
                    git.Repo.clone_from,
                    clone_url,
                    local_path,
                    depth=1,
                    timeout=self._clone_timeout,
                )
            except git.GitCommandError as e:
                raise CloneError(f"Failed to clone repository: {e}")
            except Exception as e:
                raise CloneError(f"Unexpected error during clone: {e}")
            
            if commit_sha:
                try:
                    await self._run_in_executor(repo_obj.git.checkout, commit_sha)
                except git.GitCommandError as e:
                    raise CloneError(f"Failed to checkout commit {commit_sha}: {e}")
            elif branch:
                try:
                    await self._run_in_executor(repo_obj.git.checkout, branch)
                except git.GitCommandError as e:
                    raise CloneError(f"Failed to checkout branch {branch}: {e}")
            
            commit_sha_result = repo_obj.head.commit.hexsha
            
            repo_info = {
                "github_id": repo.id,
                "full_name": repo.full_name,
                "owner": repo.owner.login,
                "name": repo.name,
                "description": repo.description,
                "html_url": repo.html_url,
                "clone_url": repo.clone_url,
                "ssh_url": repo.ssh_url,
                "default_branch": repo.default_branch,
                "language": repo.language,
                "stars": repo.stargazers_count,
                "forks": repo.forks_count,
                "size_kb": repo.size,
                "is_private": repo.private,
                "is_fork": repo.fork,
                "is_archived": repo.archived,
                "topics": repo.get_topics(),
                "license": repo.license.name if repo.license else None,
                "created_at": repo.created_at.isoformat() if repo.created_at else None,
                "updated_at": repo.updated_at.isoformat() if repo.updated_at else None,
                "pushed_at": repo.pushed_at.isoformat() if repo.pushed_at else None,
                "local_path": str(local_path),
                "commit_sha": commit_sha_result,
            }
            
            logger.info("Repository collected successfully", repo=repo.full_name, path=str(local_path))
            return repo_info

    async def get_repository_info(self, owner: str, name: str) -> Dict[str, Any]:
        """
        Get repository metadata without cloning.
        
        Args:
            owner: Repository owner
            name: Repository name
            
        Returns:
            Dictionary with repository metadata
        """
        self._check_rate_limit()
        
        try:
            repo = await self._run_in_executor(self._github.get_repo, f"{owner}/{name}")
        except UnknownObjectException:
            raise RepositoryNotFoundError(f"Repository not found: {owner}/{name}")
        except BadCredentialsException:
            raise GitHubAuthenticationError("Invalid GitHub credentials")
        except RateLimitExceededException as e:
            raise GitHubRateLimitError(f"GitHub API rate limit exceeded: {e}")
        except GithubException as e:
            raise RepositoryNotFoundError(f"Failed to access repository: {e}")
        
        self._check_repository_access(repo)
        
        return {
            "github_id": repo.id,
            "full_name": repo.full_name,
            "owner": repo.owner.login,
            "name": repo.name,
            "description": repo.description,
            "html_url": repo.html_url,
            "clone_url": repo.clone_url,
            "ssh_url": repo.ssh_url,
            "default_branch": repo.default_branch,
            "language": repo.language,
            "stars": repo.stargazers_count,
            "forks": repo.forks_count,
            "size_kb": repo.size,
            "is_private": repo.private,
            "is_fork": repo.fork,
            "is_archived": repo.archived,
            "topics": repo.get_topics(),
            "license": repo.license.name if repo.license else None,
            "created_at": repo.created_at.isoformat() if repo.created_at else None,
            "updated_at": repo.updated_at.isoformat() if repo.updated_at else None,
            "pushed_at": repo.pushed_at.isoformat() if repo.pushed_at else None,
        }

    async def search_repositories(
        self,
        query: str,
        sort: str = "stars",
        order: str = "desc",
        per_page: int = 30,
    ) -> List[Dict[str, Any]]:
        """
        Search for repositories on GitHub.
        
        Args:
            query: Search query
            sort: Sort field (stars, forks, updated)
            order: Sort order (asc, desc)
            per_page: Number of results per page
            
        Returns:
            List of repository metadata dictionaries
        """
        self._check_rate_limit()
        
        try:
            results = await self._run_in_executor(
                self._github.search_repositories,
                query,
                sort=sort,
                order=order,
            )
        except RateLimitExceededException as e:
            raise GitHubRateLimitError(f"GitHub API rate limit exceeded: {e}")
        except GithubException as e:
            raise RepositoryNotFoundError(f"Search failed: {e}")
        
        repos = []
        for repo in results[:per_page]:
            repos.append({
                "github_id": repo.id,
                "full_name": repo.full_name,
                "owner": repo.owner.login,
                "name": repo.name,
                "description": repo.description,
                "html_url": repo.html_url,
                "language": repo.language,
                "stars": repo.stargazers_count,
                "forks": repo.forks_count,
            })
        return repos

    def cleanup_repository(self, local_path: str) -> None:
        """
        Clean up a cloned repository.
        
        Args:
            local_path: Path to the repository to clean up
        """
        path = Path(local_path)
        if path.exists() and path.is_relative_to(self.temp_dir):
            shutil.rmtree(path, ignore_errors=True)
            logger.info("Cleaned up repository", path=str(path))

    def get_rate_limit(self) -> Dict[str, Any]:
        """Get current GitHub API rate limit status."""
        try:
            rate_limit = self._github.get_rate_limit()
            return {
                "core": {
                    "limit": rate_limit.core.limit,
                    "remaining": rate_limit.core.remaining,
                    "reset": rate_limit.core.reset.timestamp() if rate_limit.core.reset else None,
                },
                "search": {
                    "limit": rate_limit.search.limit,
                    "remaining": rate_limit.search.remaining,
                    "reset": rate_limit.search.reset.timestamp() if rate_limit.search.reset else None,
                },
            }
        except Exception as e:
            logger.warning("Failed to get rate limit", error=str(e))
            return {"core": {}, "search": {}}

    def close(self) -> None:
        """Close the GitHub client connection."""
        if hasattr(self._github, '_Github__requester'):
            self._github._Github__requester._Requester__connection_pool.close()