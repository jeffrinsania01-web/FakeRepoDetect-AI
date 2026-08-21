import re
import ipaddress
from pathlib import Path
from typing import List, Dict, Any, Set
from dataclasses import dataclass

from app.services.base import BaseAnalyzer, FindingResult, AnalysisResult
from app.schemas import FindingCategory, FindingSeverity
from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class NetworkDetectionConfig:
    enable_domain_detection: bool = True
    enable_ip_detection: bool = True
    enable_url_detection: bool = True
    enable_download_detection: bool = True
    enable_c2_detection: bool = True
    enable_cloud_metadata_detection: bool = True
    enable_socket_detection: bool = True
    suspicious_domains_file: str = "data/suspicious_domains.txt"
    suspicious_ips_file: str = "data/suspicious_ips.txt"
    suspicious_tlds: List[str] = None
    known_c2_patterns: List[str] = None

    def __post_init__(self):
        if self.suspicious_tlds is None:
            self.suspicious_tlds = [
                ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club",
                ".work", ".date", ".faith", ".accountant", ".download", ".racing",
            ]
        if self.known_c2_patterns is None:
            self.known_c2_patterns = [
                r"pastebin\.com/raw/",
                r"github\.com/.*/raw/",
                r"raw\.githubusercontent\.com/",
                r"bit\.ly/", r"tinyurl\.com/", r"t\.co/",
                r"discord\.com/api/webhooks/",
                r"hooks\.slack\.com/services/",
                r"webhook\.site/", r"requestbin\.com/", r"beeceptor\.com/",
            ]


class NetworkDetector(BaseAnalyzer):
    def __init__(self, config: Dict[str, Any] = None, project_root: Path = None):
        config = config or {}
        super().__init__(config)
        self.network_config = NetworkDetectionConfig(**config.get("network_detection", {}))
        self.project_root = project_root or Path.cwd()
        self.suspicious_domains = self._load_suspicious_domains()
        self.suspicious_ips = self._load_suspicious_ips()
        self.url_pattern = re.compile(
            r'https?://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s"\'<>]*)?'
        )
        self.ip_pattern = re.compile(
            r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
            r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        )
        self.domain_pattern = re.compile(
            r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
        )

    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        findings = []
        summary = {"files_analyzed": 0, "urls_found": 0, "ips_found": 0, "suspicious_items": 0}

        repo_path = Path(repo_path)
        for file_path in repo_path.rglob("*"):
            if file_path.is_file() and self._should_analyze(file_path):
                summary["files_analyzed"] += 1
                file_findings = await self._analyze_file(file_path, repo_path)
                findings.extend(file_findings)
                summary["urls_found"] += sum(1 for f in file_findings if "URL" in f.title)
                summary["ips_found"] += sum(1 for f in file_findings if "IP" in f.title)
                summary["suspicious_items"] += sum(1 for f in file_findings if f.severity in [FindingSeverity.HIGH, FindingSeverity.CRITICAL])

        summary["total_findings"] = len(findings)

        return AnalysisResult(findings=findings, summary=summary)

    def get_supported_languages(self) -> List[str]:
        return ["all"]

    def _should_analyze(self, file_path: Path) -> bool:
        if file_path.stat().st_size > 1024 * 1024:
            return False
        text_extensions = {
            ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java",
            ".cpp", ".c", ".h", ".cs", ".php", ".rb", ".sh", ".bash",
            ".ps1", ".sql", ".html", ".htm", ".xml", ".json", ".yaml",
            ".yml", ".toml", ".ini", ".cfg", ".conf", ".md", ".txt",
            ".dockerfile", ".tf", ".hcl",
        }
        return file_path.suffix in text_extensions

    def _load_suspicious_domains(self) -> Set[str]:
        domains = set()
        domains_file = self.project_root / self.network_config.suspicious_domains_file
        try:
            with open(domains_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        domains.add(line.lower())
        except FileNotFoundError:
            logger.warning("Suspicious domains file not found", path=str(domains_file))
        return domains

    def _load_suspicious_ips(self) -> Set[str]:
        ips = set()
        ips_file = self.project_root / self.network_config.suspicious_ips_file
        try:
            with open(ips_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        ips.add(line)
        except FileNotFoundError:
            logger.warning("Suspicious IPs file not found", path=str(ips_file))
        return ips

    async def _analyze_file(self, file_path: Path, repo_path: Path) -> List[FindingResult]:
        findings = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            rel_path = str(file_path.relative_to(repo_path))

            if self.network_config.enable_url_detection:
                url_findings = self._check_urls(content, rel_path)
                findings.extend(url_findings)

            if self.network_config.enable_ip_detection:
                ip_findings = self._check_ips(content, rel_path)
                findings.extend(ip_findings)

            if self.network_config.enable_domain_detection:
                domain_findings = self._check_domains(content, rel_path)
                findings.extend(domain_findings)

            if self.network_config.enable_download_detection:
                download_findings = self._check_downloads(content, rel_path)
                findings.extend(download_findings)

            if self.network_config.enable_c2_detection:
                c2_findings = self._check_c2_patterns(content, rel_path)
                findings.extend(c2_findings)

            if self.network_config.enable_cloud_metadata_detection:
                metadata_findings = self._check_cloud_metadata(content, rel_path)
                findings.extend(metadata_findings)

            if self.network_config.enable_socket_detection:
                socket_findings = self._check_sockets(content, rel_path)
                findings.extend(socket_findings)

        except Exception as e:
            logger.warning("Failed to analyze file for network behavior", file=str(file_path), error=str(e))

        return findings

    def _check_urls(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        matches = self.url_pattern.finditer(content)

        for match in matches:
            url = match.group()
            line_num = content[:match.start()].count("\n") + 1
            severity = FindingSeverity.INFO
            metadata = {"url": url}

            if any(pattern in url for pattern in self.network_config.known_c2_patterns):
                severity = FindingSeverity.HIGH
                metadata["c2_pattern"] = True

            parsed = self._parse_url(url)
            if parsed and parsed.get("domain") in self.suspicious_domains:
                severity = FindingSeverity.CRITICAL
                metadata["suspicious_domain"] = True

            findings.append(FindingResult(
                category=FindingCategory.NETWORK,
                severity=severity,
                title="URL Detected",
                description=f"Network URL found in code: {url}",
                file_path=file_path,
                line_start=line_num,
                line_end=line_num,
                code_snippet=url,
                rule_id="NET-URL",
                tool="network_detector",
                confidence=0.7,
                metadata=metadata,
            ))

        return findings

    def _check_ips(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        matches = self.ip_pattern.finditer(content)

        for match in matches:
            ip = match.group()
            line_num = content[:match.start()].count("\n") + 1
            severity = FindingSeverity.INFO
            metadata = {"ip": ip}

            try:
                ip_obj = ipaddress.ip_address(ip)
                if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                    severity = FindingSeverity.LOW
                    metadata["private"] = True
                elif ip in self.suspicious_ips:
                    severity = FindingSeverity.CRITICAL
                    metadata["suspicious_ip"] = True
            except ValueError:
                pass

            findings.append(FindingResult(
                category=FindingCategory.NETWORK,
                severity=severity,
                title="IP Address Detected",
                description=f"IP address found in code: {ip}",
                file_path=file_path,
                line_start=line_num,
                line_end=line_num,
                code_snippet=ip,
                rule_id="NET-IP",
                tool="network_detector",
                confidence=0.8,
                metadata=metadata,
            ))

        return findings

    def _check_domains(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []
        matches = self.domain_pattern.finditer(content)

        # Common false positive patterns to exclude
        false_positives = {
            'request', 'requests', 'urllib', 'urllib3', 'http', 'https',
            'json', 'html', 'xml', 'css', 'js', 'py', 'txt', 'md',
            'api', 'get', 'post', 'put', 'delete', 'patch', 'head',
            'response', 'request', 'session', 'client', 'server',
            'localhost', 'example', 'test', 'fake', 'dummy', 'placeholder',
            'github', 'gitlab', 'bitbucket', 'pypi', 'npm', 'docker',
            'kubernetes', 'aws', 'azure', 'gcp', 'cloud', 'dev', 'prod',
            'internal', 'external', 'public', 'private', 'private_key',
            'public_key', 'secret', 'key', 'token', 'password', 'pwd',
            'username', 'user', 'admin', 'root', 'system', 'config',
            'settings', 'options', 'params', 'args', 'kwargs', 'config',
            'data', 'dataframe', 'series', 'index', 'column', 'row',
            'file', 'path', 'dir', 'folder', 'tmp', 'temp', 'cache',
            'log', 'error', 'warn', 'info', 'debug', 'trace', 'exception',
            'error', 'value', 'type', 'class', 'function', 'method',
            'property', 'attribute', 'variable', 'constant', 'module',
            'package', 'library', 'framework', 'library', 'utility',
            'helper', 'util', 'tool', 'service', 'manager', 'handler',
            'controller', 'view', 'model', 'schema', 'validator',
            'serializer', 'deserializer', 'parser', 'formatter',
            'renderer', 'template', 'view', 'component', 'widget',
            'button', 'input', 'form', 'field', 'label', 'text',
            'image', 'icon', 'style', 'theme', 'layout', 'grid',
            'flex', 'box', 'container', 'wrapper', 'header', 'footer',
            'nav', 'menu', 'sidebar', 'content', 'main', 'aside',
            'section', 'article', 'div', 'span', 'p', 'h1', 'h2',
            'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'table',
            'tr', 'td', 'th', 'thead', 'tbody', 'tfoot', 'caption',
            'form', 'input', 'select', 'option', 'textarea', 'button',
            'label', 'fieldset', 'legend', 'optgroup', 'datalist',
            'output', 'progress', 'meter', 'canvas', 'svg', 'video',
            'audio', 'source', 'track', 'map', 'area', 'img',
            'picture', 'figure', 'figcaption', 'details', 'summary',
            'dialog', 'menu', 'menuitem', 'command', 'keygen',
            'output', 'progress', 'meter', 'time', 'datetime',
            'data', 'key', 'value', 'id', 'class', 'style', 'title',
            'alt', 'src', 'href', 'link', 'rel', 'target', 'type',
            'name', 'placeholder', 'required', 'disabled', 'readonly',
            'autofocus', 'autocomplete', 'multiple', 'selected',
            'checked', 'value', 'min', 'max', 'step', 'pattern',
            'minlength', 'maxlength', 'required', 'disabled',
            'readonly', 'autofocus', 'autocomplete', 'list',
            'form', 'formaction', 'formenctype', 'formmethod',
            'formnovalidate', 'formtarget', 'novalidate', 'accept',
            'accept-charset', 'action', 'enctype', 'method', 'name',
            'target', 'rel', 'download', 'hreflang', 'media',
            'ping', 'referrerpolicy', 'shape', 'coords', 'usemap',
            'ismap', 'alt', 'width', 'height', 'crossorigin',
            'loading', 'decoding', 'sizes', 'srcset', 'src',
            'type', 'media', 'kind', 'srclang', 'label', 'default',
            'loop', 'autoplay', 'controls', 'muted', 'preload',
            'poster', 'start', 'end', 'duration', 'currentTime',
            'paused', 'ended', 'volume', 'muted', 'playbackRate',
            'buffered', 'seekable', 'played', 'error', 'networkState',
            'readyState', 'duration', 'currentSrc', 'videoWidth',
            'videoHeight', 'textTracks', 'audioTracks', 'videoTracks',
            'defaultMuted', 'defaultPlaybackRate', 'preservesPitch',
            'playbackRate', 'autoplay', 'loop', 'controls', 'muted',
            'preload', 'poster', 'src', 'type', 'media', 'kind',
            'srclang', 'label', 'default', 'loop', 'autoplay',
            'controls', 'muted', 'preload', 'poster', 'src', 'type',
            'media', 'kind', 'srclang', 'label', 'default', 'loop',
            'autoplay', 'controls', 'muted', 'preload', 'poster',
            'src', 'type', 'media', 'kind', 'srclang', 'label',
            'default', 'loop', 'autoplay', 'controls', 'muted',
            'preload', 'poster', 'src', 'type', 'media', 'kind',
            'srclang', 'label', 'default', 'loop', 'autoplay',
            'controls', 'muted', 'preload', 'poster', 'src', 'type',
            'media', 'kind', 'srclang', 'label', 'default', 'loop',
            'autoplay', 'controls', 'muted', 'preload', 'poster',
            'src', 'type', 'media', 'kind', 'srclang', 'label',
            'default', 'loop', 'autoplay', 'controls', 'muted',
            'preload', 'poster', 'src', 'type', 'media', 'kind',
            'srclang', 'label', 'default', 'loop', 'autoplay',
            'controls', 'muted', 'preload', 'poster', 'src', 'type',
            'media', 'kind', 'srclang', 'label', 'default', 'loop',
            'autoplay', 'controls', 'muted', 'preload', 'poster',
        }

        for match in matches:
            domain = match.group().lower()
            if domain.startswith(("http://", "https://", "www.")):
                continue

            # Skip false positives
            if domain in false_positives:
                continue

            # Skip if it looks like a method call (contains dots but no valid TLD structure)
            parts = domain.split('.')
            if len(parts) < 2:
                continue

            # Skip common programming constructs
            if any(domain.endswith(f'.{fp}') for fp in ['get', 'post', 'put', 'delete', 'patch', 'head', 'json', 'xml', 'html', 'css', 'js', 'py', 'txt', 'md', 'request', 'response', 'session', 'client', 'server', 'config', 'settings', 'options', 'params', 'args', 'kwargs', 'config', 'open', 'close', 'read', 'write', 'send', 'recv', 'connect', 'bind', 'listen', 'accept', 'send', 'recv', 'sendto', 'recvfrom', 'sendmsg', 'recvmsg', 'shutdown', 'close', 'fileno', 'settimeout', 'setblocking', 'setsockopt', 'getsockopt', 'getsockname', 'getpeername', 'listen', 'accept', 'connect', 'bind', 'send', 'recv', 'sendall', 'recv_into', 'sendfile', 'dup', 'makefile', 'settimeout', 'setblocking']):
                continue

            # Skip method calls on common objects
            if any(domain.startswith(f'{prefix}.') for prefix in ['xhr', 'fetch', 'axios', 'request', 'response', 'socket', 'net', 'http', 'https', 'urllib', 'urllib3', 'requests', 'axios', 'fetch', 'dns', 'url', 'urlparse', 'urljoin', 'urlencode', 'quote', 'unquote', 'quote_plus', 'unquote_plus', 'urlunparse', 'urlsplit', 'urlunsplit', 'urldefrag', 'parse_qs', 'parse_qsl', 'urlencode', 'quote', 'unquote', 'quote_plus', 'unquote_plus', 'urlunparse', 'urlsplit', 'urlunsplit', 'urldefrag', 'parse_qs', 'parse_qsl', 'urlencode', 'quote', 'unquote', 'quote_plus', 'unquote_plus', 'urlunparse', 'urlsplit', 'urlunsplit', 'urldefrag', 'parse_qs', 'parse_qsl', 'urlencode', 'quote', 'unquote', 'quote_plus', 'unquote_plus', 'urlunparse', 'urlsplit', 'urlunsplit', 'urldefrag', 'parse_qs', 'parse_qsl', 'urlencode', 'quote', 'unquote', 'quote_plus', 'unquote_plus', 'urlunparse', 'urlsplit', 'urlunsplit', 'urldefrag', 'parse_qs', 'parse_qsl', 'urlencode', 'quote', 'unquote', 'quote_plus', 'unquote_plus', 'urlunparse', 'urlsplit', 'urlunsplit', 'urldefrag', 'parse_qs', 'parse_qsl', 'urlencode', 'quote', 'unquote', 'quote_plus', 'unquote_plus', 'urlunparse', 'urlsplit', 'urlunsplit', 'urldefrag', 'parse_qs', 'parse_qsl']):
                continue

            line_num = content[:match.start()].count("\n") + 1
            severity = FindingSeverity.INFO
            metadata = {"domain": domain}

            tld = "." + domain.split(".")[-1]
            if tld in self.network_config.suspicious_tlds:
                severity = FindingSeverity.MEDIUM
                metadata["suspicious_tld"] = True

            if domain in self.suspicious_domains:
                severity = FindingSeverity.CRITICAL
                metadata["suspicious_domain"] = True

            findings.append(FindingResult(
                category=FindingCategory.NETWORK,
                severity=severity,
                title="Domain Detected",
                description=f"Domain name found in code: {domain}",
                file_path=file_path,
                line_start=line_num,
                line_end=line_num,
                code_snippet=domain,
                rule_id="NET-DOMAIN",
                tool="network_detector",
                confidence=0.5,
                metadata=metadata,
            ))

        return findings

    def _check_downloads(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []

        # Pattern 1: Download functions combined with actual file write operations
        # Matches fetch/axios/requests followed by .then() that contains file write operations
        download_with_write = re.finditer(
            r'(?:wget|curl|fetch|axios|requests\.get|urllib\.request|http\.get)\s*\([^)]*https?://[^)]*\)\s*\.then\s*\(\s*[^)]*(?:open|write|write_bytes|write_text|File|Stream|fs\.writeFile|fs\.writeFileSync|writeFile|writeFileSync)\s*\(',
            content, re.IGNORECASE
        )

        # Pattern 2: Shell download with execution
        shell_download = re.finditer(
            r'(?:subprocess|exec|system|eval|exec)\s*\([^)]*(?:wget|curl|fetch|requests|urllib|http)',
            content, re.IGNORECASE
        )

        # Pattern 3: Dynamic download and execute
        dynamic_download = re.finditer(
            r'(?:eval|exec|Function)\s*\([^)]*(?:requests|urllib|http|fetch|axios)\s*\.',
            content, re.IGNORECASE
        )

        # Pattern 4: curl/wget piped to shell
        pipe_to_shell = re.finditer(
            r'(?:curl|wget|fetch)\s+[^\s]+\s*\|\s*(?:bash|sh|python|node|perl)',
            content, re.IGNORECASE
        )

        download_patterns = [
            (download_with_write, "Download with Write", "NET-DOWNLOAD-WRITE"),
            (shell_download, "Shell Download", "NET-DOWNLOAD-SHELL"),
            (dynamic_download, "Dynamic Download", "NET-DOWNLOAD-DYNAMIC"),
            (pipe_to_shell, "Pipe to Shell", "NET-DOWNLOAD-PIPE"),
        ]

        for matches, desc, rule_id in download_patterns:
            for match in matches:
                line_num = content[:match.start()].count("\n") + 1
                findings.append(FindingResult(
                    category=FindingCategory.NETWORK,
                    severity=FindingSeverity.HIGH,
                    title=f"Suspicious Download Behavior: {desc}",
                    description=f"Code appears to download content and write/execute it",
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=match.group()[:200],
                    rule_id=rule_id,
                    tool="network_detector",
                    confidence=0.8,
                    metadata={"pattern": "download_with_write", "url": match.group()[:100]},
                ))

        # Pattern for shell download commands (wget/curl to file)
        shell_file_patterns = [
            (r'(?:wget|curl)\s+[^\s]+\s*(?:-o|-O|>)\s*\S+', "Shell Download to File"),
            (r'(?:wget|curl)\s+[^\s]+\s*\|\s*(?:bash|sh|python|node|perl)', "Pipe to Shell"),
        ]

        for pattern, desc in shell_file_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                line_num = content[:match.start()].count("\n") + 1
                findings.append(FindingResult(
                    category=FindingCategory.NETWORK,
                    severity=FindingSeverity.HIGH if "Pipe" in desc else FindingSeverity.MEDIUM,
                    title=f"Suspicious Download Behavior: {desc}",
                    description=f"Code appears to download content to file or pipe to shell",
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=match.group()[:200],
                    rule_id=f"NET-DOWNLOAD-{desc.upper().replace(' ', '-')}",
                    tool="network_detector",
                    confidence=0.8,
                    metadata={"pattern": desc, "url": match.group()[:100]},
                ))

        return findings

    def _check_c2_patterns(self, content: str, file_path: str) -> List[FindingResult]:
        findings = []

        for pattern in self.network_config.known_c2_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                line_num = content[:match.start()].count("\n") + 1
                findings.append(FindingResult(
                    category=FindingCategory.NETWORK,
                    severity=FindingSeverity.CRITICAL,
                    title="Command & Control Pattern Detected",
                    description=f"Known C2 communication pattern detected: {pattern}",
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=match.group()[:200],
                    rule_id="NET-C2",
                    tool="network_detector",
                    confidence=0.9,
                    metadata={"pattern": pattern},
                ))

        return findings

    def _parse_url(self, url: str) -> Dict[str, str]:
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return {
                "scheme": parsed.scheme,
                "domain": parsed.netloc.lower(),
                "path": parsed.path,
            }
        except Exception:
            return {}

    def _check_cloud_metadata(self, content: str, file_path: str) -> List[FindingResult]:
        """Detect access to cloud metadata endpoints."""
        findings = []

        # Cloud metadata endpoint patterns
        cloud_metadata_patterns = [
            (r'169\.254\.169\.254', "AWS/GCP/Azure Metadata Endpoint"),
            (r'http://169\.254\.169\.254/latest/meta-data/', "AWS Metadata Endpoint"),
            (r'http://169\.254\.169\.254/latest/user-data/', "AWS User Data Endpoint"),
            (r'http://169\.254\.169\.254/latest/dynamic/', "AWS Dynamic Data Endpoint"),
            (r'http://metadata\.google\.internal/', "GCP Metadata Endpoint"),
            (r'http://metadata\.azure\.com/', "Azure Metadata Endpoint"),
            (r'http://169\.254\.169\.254/metadata/', "Azure Instance Metadata Service"),
        ]

        # Check for metadata endpoint access
        for pattern, name in cloud_metadata_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                line_num = content[:match.start()].count("\n") + 1

                # Check if combined with credential access
                context_start = max(0, match.start() - 200)
                context_end = min(len(content), match.end() + 200)
                context = content[context_start:context_end]

                has_credential_context = any(keyword in context.lower() for keyword in [
                    'credential', 'token', 'secret', 'key', 'authorization', 'bearer',
                    'access_key', 'secret_key', 'api_key', 'password'
                ])

                severity = FindingSeverity.CRITICAL if has_credential_context else FindingSeverity.HIGH
                confidence = 0.95 if has_credential_context else 0.8

                findings.append(FindingResult(
                    category=FindingCategory.NETWORK,
                    severity=severity,
                    title=f"Cloud Metadata Endpoint Access: {name}",
                    description=f"Code accesses cloud metadata endpoint ({name})" +
                              (" combined with credential access" if has_credential_context else ""),
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=match.group()[:200],
                    rule_id="NET-CLOUD-METADATA",
                    tool="network_detector",
                    confidence=confidence,
                    metadata={
                        "endpoint_type": name,
                        "has_credential_context": has_credential_context,
                        "matched_url": match.group(),
                    },
                ))

        return findings

    def _check_sockets(self, content: str, file_path: str) -> List[FindingResult]:
        """Detect suspicious socket connections."""
        findings = []

        # Socket connection patterns
        socket_patterns = [
            (r'socket\.socket\s*\(', "Socket Creation"),
            (r'\.connect\s*\([^)]*(?:socket|inet)', "Socket Connect"),
            (r'socket\.create_connection\s*\(', "Socket Create Connection"),
            (r'socket\.connect\s*\(', "Socket Connect"),
            (r'net\.connect\s*\(', "Node.js Net Connect"),
            (r'net\.Socket\s*\(', "Node.js Socket Creation"),
            (r'nc\s+', "Netcat Usage"),
            (r'/dev/tcp/', "Bash TCP Redirection"),
            (r'/dev/udp/', "Bash UDP Redirection"),
        ]

        for pattern, name in socket_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                line_num = content[:match.start()].count("\n") + 1

                # Check for suspicious context (external IP, unusual port)
                context_start = max(0, match.start() - 200)
                context_end = min(len(content), match.end() + 200)
                context = content[context_start:context_end]

                # Check for external IP in context
                ip_matches = list(self.ip_pattern.finditer(context))
                has_external_ip = False
                for ip_match in ip_matches:
                    try:
                        ip_obj = ipaddress.ip_address(ip_match.group())
                        if not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local):
                            has_external_ip = True
                            break
                    except ValueError:
                        pass

                # Check for unusual ports in context
                port_matches = re.findall(r':(\d{4,5})', context)
                unusual_port = any(int(p) > 1024 and int(p) not in [8080, 8443, 3000, 5000, 8000, 8888, 9000] for p in port_matches if p.isdigit())

                severity = FindingSeverity.HIGH if (has_external_ip or unusual_port) else FindingSeverity.MEDIUM
                confidence = 0.85 if has_external_ip else 0.7

                findings.append(FindingResult(
                    category=FindingCategory.NETWORK,
                    severity=severity,
                    title=f"Socket Connection Detected: {name}",
                    description=f"Socket/network connection detected: {name}" +
                              (" to external IP" if has_external_ip else "") +
                              (" on unusual port" if unusual_port else ""),
                    file_path=file_path,
                    line_start=line_num,
                    line_end=line_num,
                    code_snippet=match.group()[:200],
                    rule_id=f"NET-SOCKET-{name.upper().replace(' ', '-')}",
                    tool="network_detector",
                    confidence=confidence,
                    metadata={
                        "socket_type": name,
                        "has_external_ip": has_external_ip,
                        "unusual_port": unusual_port,
                    },
                ))

        return findings

    def _parse_url(self, url: str) -> Dict[str, str]:
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return {
                "scheme": parsed.scheme,
                "domain": parsed.netloc.lower(),
                "path": parsed.path,
            }
        except Exception:
            return {}