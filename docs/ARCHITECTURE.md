# Architecture Overview

```
FakeRepoDetect-AI/
├── backend/                    # Python FastAPI server
│   ├── app/
│   │   ├── main.py            # FastAPI app entry point
│   │   ├── core/
│   │   │   ├── config.py      # Pydantic settings
│   │   │   └── constants.py   # Regex patterns, enums
│   │   ├── api/
│   │   │   ├── routes.py      # Router aggregation
│   │   │   └── routes_analysis.py  # /analysis endpoints
│   │   ├── schemas/           # Pydantic request/response models
│   │   ├── models/            # Database models (future)
│   │   ├── services/
│   │   │   ├── github_client/       # Clone/fetch repos via Git API
│   │   │   ├── static_analyzer/     # AST-based code analysis
│   │   │   ├── secret_detector/     # API keys, tokens, passwords
│   │   │   ├── obfuscation_detector/# Base64, hex encoding, eval
│   │   │   ├── network_analyzer/    # HTTP requests, sockets, downloads
│   │   │   ├── dependency_analyzer/ # Vulnerable/outdated deps
│   │   │   ├── risk_scorer/         # Weighted scoring engine
│   │   │   ├── llm_analyzer/        # LLM-based evidence analysis
│   │   │   └── report_generator/    # Final report assembly
│   │   └── utils/
│   ├── tests/
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/                   # React + TypeScript + Vite
│   ├── src/
│   │   ├── main.tsx
│   │   ├── App.tsx
│   │   ├── components/
│   │   │   ├── ui/             # Shared UI primitives
│   │   │   ├── analysis/      # UrlInput, scan controls
│   │   │   ├── report/        # RiskGauge, FindingsList, LlmAnalysis
│   │   │   └── layout/        # Header, Footer
│   │   ├── hooks/             # useAnalysis custom hook
│   │   ├── services/          # API client
│   │   ├── types/             # TypeScript interfaces
│   │   ├── pages/             # Route-level components
│   │   └── utils/             # Helpers, cn(), risk colors
│   ├── public/
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   └── Dockerfile
├── docs/                       # Project documentation
├── .gitignore
├── .env.example
├── docker-compose.yml
└── Makefile
```

## Analysis Pipeline

```
GitHub URL → GitHub Client (shallow clone)
         → Parallel Static Analysis:
            ├── Secret Detection (detect-secrets patterns)
            ├── Obfuscation Detection (base64, hex, eval chains)
            ├── Network Behavior Analysis (HTTP/socket/subprocess)
            ├── Dependency Risk Analysis (known CVEs, typosquatting)
            └── Suspicious Pattern Detection (AST-based)
         → Risk Scorer (weighted aggregation)
         → LLM Analyzer (evidence summarization)
         → Report Generator (explainable output)
```
