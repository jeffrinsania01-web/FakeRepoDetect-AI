# Architecture Overview

## System Architecture

FakeRepoDetect-AI follows a microservices-inspired modular architecture with clear separation of concerns:

```
┌─────────────────────────────────────────────────────────────────┐
│                        Frontend (React + Vite)                  │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐       │
│  │Dashboard │  │Repositories│ │ Analysis │  │ Reports  │       │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘       │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                      REST API (FastAPI)                         │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐       │
│  │  Auth    │  │  Repos   │  │ Analyses │  │ Reports  │       │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘       │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Analysis Orchestrator                        │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐       │
│  │ Collector│  │Preprocess│  │ Analyzers│  │  Scorer  │       │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘       │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐       │
│  │    LLM   │  │ Explain  │  │ Reporter │  │  Storage │       │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘       │
└─────────────────────────────────────────────────────────────────┘
                              │
          ┌───────────────────┼───────────────────┐
          ▼                   ▼                   ▼
    ┌──────────┐        ┌──────────┐        ┌──────────┐
    │PostgreSQL│        │   Redis  │        │  File    │
    │  (Data)  │        │ (Cache/  │        │ Storage  │
    │          │        │  Queue)  │        │ (Repos)  │
    └──────────┘        └──────────┘        └──────────┘
```

## Core Components

### 1. Repository Collection Service
- **GitHubCollector**: Clones repositories via GitHub API, extracts metadata
- Supports authentication via PAT or GitHub App
- Handles rate limiting and pagination

### 2. Repository Preprocessing
- **RepositoryPreprocessor**: Discovers files, detects languages, filters binaries
- Calculates repository statistics (LOC, file counts, language distribution)
- Prepares file list for parallel analysis

### 3. Analysis Services (Parallel Execution)

| Service | Tools | Purpose |
|---------|-------|---------|
| Static Analysis | Bandit, Semgrep, Radon, Vulture | Security vulnerabilities, code quality, complexity |
| Secret Detection | detect-secrets, TruffleHog | API keys, tokens, credentials |
| Obfuscation Detection | Custom entropy/encoding analysis | Hidden malicious code |
| Network Detection | Custom URL/IP/C2 pattern matching | Suspicious network behavior |
| Dependency Analysis | Safety, pip-audit, npm audit | Vulnerable dependencies |
| Suspicious Patterns | YARA-like rule engine | Malware signatures, backdoors |

### 4. Risk Scoring Engine
- Weighted multi-category scoring
- Configurable weights and thresholds
- Severity-aware aggregation with confidence weighting

### 5. LLM-Assisted Analysis
- Supports OpenAI, Anthropic, Ollama (local)
- Semantic code understanding
- Context-aware malicious pattern detection

### 6. Explainability Module
- SHAP/LIME feature importance
- Executive and technical summaries
- HTML/PDF/JSON report generation

### 7. Data Layer
- **PostgreSQL**: Primary data store (repositories, analyses, findings, reports)
- **Redis**: Caching, Celery broker, rate limiting
- **File Storage**: Local/S3/GCS for cloned repositories

## Data Flow

1. **User submits repository URL** → API validates and queues analysis
2. **Collector clones repo** → Stores locally, extracts metadata
3. **Preprocessor scans files** → Identifies languages, filters files
4. **Analyzers run in parallel** → Each produces findings
5. **LLM analyzes suspicious files** → Adds semantic findings
6. **Risk Scorer aggregates** → Calculates overall risk score
7. **Explainer generates report** → Creates human-readable output
8. **Results stored** → Available via API and dashboard

## Security Considerations

- **No code execution**: All analysis is static
- **Sandboxed cloning**: Repositories isolated in temporary directories
- **Secrets management**: API keys stored in environment variables
- **Rate limiting**: API and GitHub rate limits enforced
- **Input validation**: All user inputs sanitized

## Scalability

- **Horizontal scaling**: Multiple worker processes via Celery
- **Async I/O**: FastAPI with async/await for high concurrency
- **Caching**: Redis for frequently accessed data
- **Database pooling**: Connection pooling for PostgreSQL
- **Background jobs**: Long-running analyses offloaded to workers