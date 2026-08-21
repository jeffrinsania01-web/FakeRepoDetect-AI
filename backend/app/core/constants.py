from enum import Enum


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingCategory(str, Enum):
    SECRETS = "secrets"
    OBFUSCATION = "obfuscation"
    NETWORK_BEHAVIOR = "network_behavior"
    DEPENDENCY_RISK = "dependency_risk"
    SUSPICIOUS_PATTERNS = "suspicious_patterns"
    SHELL_INJECTION = "shell_injection"
    DATA_EXFILTRATION = "data_exfiltration"


DANGEROUS_PATTERNS = [
    "eval(",
    "exec(",
    "subprocess.call(",
    "os.system(",
    "os.popen(",
    "__import__(",
    "compile(",
    "execfile(",
    "pickle.loads(",
    "marshal.loads(",
]

SECRET_PATTERNS = [
    r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"][^'\"]+['\"]",
    r"(?i)(secret|token|password|passwd|pwd)\s*[:=]\s*['\"][^'\"]+['\"]",
    r"(?i)(aws[_-]?(access[_-]?key|secret[_-]?key))\s*[:=]\s*['\"][^'\"]+['\"]",
    r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----",
    r"(?i)ghp_[a-zA-Z0-9]{36}",
    r"(?i)glpat-[a-zA-Z0-9\-_]{20,}",
    r"(?i)sk-[a-zA-Z0-9]{32,}",
]

NETWORK_INDICATORS = [
    r"(?i)(requests\.(get|post|put|delete|patch)|urllib\.request|http\.client)",
    r"(?i)(socket\.(socket|connect)|aiohttp|httpx|http\.client)",
    r"(?i)(subprocess|os\.system|os\.popen|shell=True)",
    r"(?i)(wget|curl)\s+",
    r"(?i)(download|fetch)\s*\(",
]

OBFUSCATION_INDICATORS = [
    r"\\x[0-9a-fA-F]{2}",
    r"base64\.(b64decode|b64encode)",
    r"codecs\.decode",
    r"bytes\.fromhex",
    r"(?i)(chr|ord)\s*\(",
    r"\\u[0-9a-fA-F]{4}",
]

DEPENDENCY_MANIFESTS = [
    "requirements.txt",
    "setup.py",
    "setup.cfg",
    "pyproject.toml",
    "Pipfile",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "Gemfile",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "composer.json",
]
