import json
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from pathlib import Path

from app.services.base import FindingResult, AnalysisResult
from app.schemas import FindingCategory, FindingSeverity
from app.core.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)


@dataclass
class LLMConfig:
    provider: str = "openai"
    model: str = "gpt-4-turbo-preview"
    temperature: float = 0.1
    max_tokens: int = 4096
    timeout: int = 120
    max_files: int = 20
    system_prompt: str = None
    analysis_prompt: str = None


class LLMAnalyzer:
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.llm_config = LLMConfig(**self.config.get("llm_analysis", {}))
        self.client = self._create_client()

    def _create_client(self):
        provider = self.llm_config.provider.lower()
        if provider == "openai":
            try:
                from openai import AsyncOpenAI
                return AsyncOpenAI(api_key=settings.OPENAI_API_KEY)
            except ImportError:
                logger.warning("OpenAI client not available")
                return None
        elif provider == "anthropic":
            try:
                from anthropic import AsyncAnthropic
                return AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY)
            except ImportError:
                logger.warning("Anthropic client not available")
                return None
        elif provider == "ollama":
            try:
                import httpx
                return httpx.AsyncClient(base_url=settings.OLLAMA_BASE_URL, timeout=self.llm_config.timeout)
            except ImportError:
                logger.warning("httpx not available for Ollama")
                return None
        return None

    async def analyze(self, repo_path: str, findings: List[FindingResult], **kwargs) -> AnalysisResult:
        if not self.client:
            return AnalysisResult(
                findings=[],
                summary={"error": "LLM client not configured"},
                metadata={"provider": self.llm_config.provider},
            )

        files = self._select_files_for_analysis(repo_path, findings)
        if not files:
            return AnalysisResult(
                findings=[],
                summary={"message": "No files selected for LLM analysis"},
                metadata={"files_analyzed": 0},
            )

        llm_findings = []
        for file_info in files:
            file_findings = await self._analyze_file(file_info, findings)
            llm_findings.extend(file_findings)

        summary = {
            "files_analyzed": len(files),
            "llm_findings": len(llm_findings),
            "provider": self.llm_config.provider,
            "model": self.llm_config.model,
        }

        return AnalysisResult(findings=llm_findings, summary=summary)

    def _select_files_for_analysis(self, repo_path: str, findings: List[FindingResult]) -> List[Dict[str, Any]]:
        repo_path = Path(repo_path)
        file_scores = {}

        for f in findings:
            if f.file_path:
                file_scores[f.file_path] = file_scores.get(f.file_path, 0) + \
                    self._get_severity_weight(f.severity) * (f.confidence or 0.5)

        sorted_files = sorted(file_scores.items(), key=lambda x: x[1], reverse=True)
        selected = sorted_files[:self.llm_config.max_files]

        result = []
        for file_path, score in selected:
            full_path = repo_path / file_path
            if full_path.exists() and full_path.is_file():
                try:
                    content = full_path.read_text(encoding="utf-8", errors="ignore")
                    if len(content) > 10000:
                        content = content[:10000] + "\n... [truncated]"
                    result.append({
                        "path": file_path,
                        "content": content,
                        "score": score,
                    })
                except Exception:
                    pass

        return result

    def _get_severity_weight(self, severity: FindingSeverity) -> float:
        weights = {
            FindingSeverity.CRITICAL: 1.0,
            FindingSeverity.HIGH: 0.8,
            FindingSeverity.MEDIUM: 0.5,
            FindingSeverity.LOW: 0.3,
            FindingSeverity.INFO: 0.1,
        }
        return weights.get(severity, 0.5)

    async def _analyze_file(self, file_info: Dict[str, Any], all_findings: List[FindingResult]) -> List[FindingResult]:
        file_findings = [f for f in all_findings if f.file_path == file_info["path"]]

        prompt = self._build_analysis_prompt(file_info, file_findings)
        response = await self._call_llm(prompt)

        if not response:
            return []

        return self._parse_llm_response(response, file_info["path"])

    def _build_analysis_prompt(self, file_info: Dict[str, Any], file_findings: List[FindingResult]) -> str:
        findings_summary = "\n".join([
            f"- {f.category.value}: {f.title} (line {f.line_start}) - {f.description[:100]}"
            for f in file_findings[:10]
        ]) if file_findings else "No prior findings for this file."

        return f"""
Analyze the following code file for malicious patterns, security vulnerabilities, and suspicious behavior.
Focus on: credential theft, data exfiltration, backdoors, crypto miners, obfuscation, command injection,
network anomalies, and any other malicious indicators.

File: {file_info["path"]}
Prior Findings:
{findings_summary}

Code:
```{file_info["path"].split(".")[-1]}
{file_info["content"]}
```

Provide your analysis in JSON format with the following structure:
{{
  "findings": [
    {{
      "category": "malware|credential_theft|data_exfiltration|backdoor|obfuscation|vulnerability|suspicious",
      "severity": "critical|high|medium|low|info",
      "title": "Brief title",
      "description": "Detailed description",
      "line_start": 1,
      "line_end": 10,
      "confidence": 0.9,
      "reasoning": "Explanation of why this is suspicious"
    }}
  ],
  "overall_assessment": "clean|suspicious|malicious",
  "summary": "Brief overall assessment"
}}
"""

    async def _call_llm(self, prompt: str) -> Optional[str]:
        provider = self.llm_config.provider.lower()

        try:
            if provider == "openai":
                return await self._call_openai(prompt)
            elif provider == "anthropic":
                return await self._call_anthropic(prompt)
            elif provider == "ollama":
                return await self._call_ollama(prompt)
        except Exception as e:
            logger.error("LLM call failed", provider=provider, error=str(e))

        return None

    async def _call_openai(self, prompt: str) -> Optional[str]:
        if not self.client:
            return None

        response = await self.client.chat.completions.create(
            model=self.llm_config.model,
            messages=[
                {"role": "system", "content": self.llm_config.system_prompt or "You are a security expert analyzing code for malicious patterns."},
                {"role": "user", "content": prompt},
            ],
            temperature=self.llm_config.temperature,
            max_tokens=self.llm_config.max_tokens,
            response_format={"type": "json_object"},
        )
        return response.choices[0].message.content

    async def _call_anthropic(self, prompt: str) -> Optional[str]:
        if not self.client:
            return None

        response = await self.client.messages.create(
            model=self.llm_config.model,
            max_tokens=self.llm_config.max_tokens,
            temperature=self.llm_config.temperature,
            system=self.llm_config.system_prompt or "You are a security expert analyzing code for malicious patterns.",
            messages=[{"role": "user", "content": prompt}],
        )
        return response.content[0].text

    async def _call_ollama(self, prompt: str) -> Optional[str]:
        if not self.client:
            return None

        response = await self.client.post(
            "/api/generate",
            json={
                "model": self.llm_config.model,
                "prompt": prompt,
                "temperature": self.llm_config.temperature,
                "stream": False,
                "format": "json",
            },
        )
        response.raise_for_status()
        return response.json().get("response", "")

    def _parse_llm_response(self, response: str, file_path: str) -> List[FindingResult]:
        findings = []
        try:
            data = json.loads(response)
            for item in data.get("findings", []):
                findings.append(FindingResult(
                    category=FindingCategory.LLM_ANALYSIS,
                    severity=self._map_severity(item.get("severity", "medium")),
                    title=f"LLM: {item.get('title', 'Suspicious Pattern')}",
                    description=item.get("description", ""),
                    file_path=file_path,
                    line_start=item.get("line_start"),
                    line_end=item.get("line_end"),
                    rule_id=f"LLM-{item.get('category', 'UNKNOWN')}",
                    tool="llm_analyzer",
                    confidence=item.get("confidence", 0.7),
                    metadata={
                        "llm_category": item.get("category"),
                        "llm_reasoning": item.get("reasoning"),
                        "overall_assessment": data.get("overall_assessment"),
                    },
                ))
        except json.JSONDecodeError:
            logger.warning("Failed to parse LLM response as JSON", response=response[:200])
        except Exception as e:
            logger.error("Error parsing LLM response", error=str(e))

        return findings

    def _map_severity(self, severity: str) -> FindingSeverity:
        mapping = {
            "critical": FindingSeverity.CRITICAL,
            "high": FindingSeverity.HIGH,
            "medium": FindingSeverity.MEDIUM,
            "low": FindingSeverity.LOW,
            "info": FindingSeverity.INFO,
        }
        return mapping.get(severity.lower(), FindingSeverity.MEDIUM)