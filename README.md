# FakeRepoDetect-AI

**Explainable Malicious GitHub Repository Detection Using LLM-Assisted Static Analysis**

A final-year academic project for detecting malicious GitHub repositories through comprehensive static analysis, LLM-assisted code understanding, and explainable risk scoring.

## Features

- **GitHub Repository Collection**: Automated cloning and metadata extraction
- **Multi-language Static Analysis**: Python, JavaScript, TypeScript, Go, Rust, Java, C/C++
- **Secret Detection**: API keys, tokens, credentials using detect-secrets and TruffleHog
- **Obfuscation Detection**: Entropy analysis, base64/hex encoding, eval usage, string concatenation
- **Network Behavior Detection**: Suspicious URLs, IPs, domains, C2 patterns, download behaviors
- **Dependency Analysis**: Vulnerability scanning via Safety, pip-audit, npm audit
- **Suspicious Pattern Detection**: Malware signatures, reverse shells, crypto miners, persistence mechanisms
- **Risk Scoring Engine**: Weighted multi-category risk assessment with configurable thresholds
- **LLM-Assisted Analysis**: OpenAI, Anthropic, or local Ollama models for semantic code understanding
- **Explainable Reports**: SHAP/LIME feature importance, executive summaries, technical details
- **REST API**: FastAPI backend with comprehensive endpoints
- **React Dashboard**: Modern UI for repository management and analysis visualization

## Architecture

```
├── backend/                 # FastAPI backend
│   ├── app/
│   │   ├── api/            # REST API endpoints
│   │   ├── core/           # Configuration, security
│   │   ├── db/             # Database models, sessions
│   │   ├── models/         # SQLAlchemy models
│   │   ├── schemas/        # Pydantic schemas
│   │   ├── services/       # Analysis services
│   │   │   ├── collection/         # GitHub collection
│   │   │   ├── preprocessing/      # Repository preprocessing
│   │   │   ├── static_analysis/    # Bandit, Semgrep, Radon, Vulture
│   │   │   ├── secret_detection/   # detect-secrets, TruffleHog
│   │   │   ├── obfuscation_detection/
│   │   │   ├── network_detection/
│   │   │   ├── dependency_analysis/
│   │   │   ├── suspicious_patterns/
│   │   │   ├── risk_scoring/
│   │   │   ├── llm_analysis/
│   │   │   └── explainability/
│   │   └── utils/          # Logging, helpers
│   ├── tests/              # Unit & integration tests
│   └── alembic/            # Database migrations
├── frontend/               # React + Vite frontend
│   ├── src/
│   │   ├── components/     # Reusable UI components
│   │   ├── pages/          # Page components
│   │   ├── services/       # API clients
│   │   ├── store/          # State management
│   │   ├── types/          # TypeScript types
│   │   └── utils/          # Helpers
│   └── tests/              # Component tests
├── docs/                   # Documentation
└── docker-compose.yml      # Container orchestration
```

## Quick Start

### Prerequisites

- Python 3.11+
- Node.js 20+
- PostgreSQL 16+
- Redis 7+
- GitHub Personal Access Token (for repository collection)

### Development Setup

1. **Clone and configure**:
   ```bash
   git clone https://github.com/yourusername/FakeRepoDetect-AI.git
   cd FakeRepoDetect-AI
   cp .env.example .env
   # Edit .env with your API keys
   ```

2. **Start with Docker Compose**:
   ```bash
   docker-compose -f docker-compose.dev.yml up -d
   ```

3. **Or run locally**:
   ```bash
   # Backend
   cd backend
   python -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   alembic upgrade head
   uvicorn app.main:app --reload

   # Frontend (new terminal)
   cd frontend
   npm install
   npm run dev
   ```

4. **Access**:
   - Frontend: http://localhost:5173
   - Backend API: http://localhost:8000
   - API Docs: http://localhost:8000/api/docs

## Configuration

Key environment variables in `.env`:

```bash
# Required
GITHUB_TOKEN=ghp_xxx
OPENAI_API_KEY=sk-xxx

# Optional
ANTHROPIC_API_KEY=sk-ant-xxx
OLLAMA_BASE_URL=http://localhost:11434
SECRET_KEY=your-32-char-secret
```

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `POST /api/v1/repositories` | Register new repository |
| `GET /api/v1/repositories` | List repositories |
| `POST /api/v1/repositories/{id}/analyze` | Trigger analysis |
| `GET /api/v1/analyses` | List analyses |
| `GET /api/v1/analyses/{id}` | Get analysis details |
| `GET /api/v1/analyses/{id}/findings` | Get findings |
| `GET /api/v1/reports/{analysis_id}` | Get report |
| `GET /api/v1/search` | Search repositories |
| `GET /api/v1/stats` | System statistics |
| `GET /api/v1/health` | Health check |

## Analysis Pipeline

1. **Collection**: Clone repository, extract metadata
2. **Preprocessing**: File discovery, language detection, binary filtering
3. **Parallel Analysis**:
   - Static Analysis (Bandit, Semgrep, Radon, Vulture)
   - Secret Detection (detect-secrets, TruffleHog)
   - Obfuscation Detection (entropy, encoding, eval patterns)
   - Network Detection (URLs, IPs, C2, downloads)
   - Dependency Analysis (Safety, pip-audit, npm audit)
   - Suspicious Patterns (malware signatures, backdoors)
4. **LLM Analysis** (optional): Semantic code review
5. **Risk Scoring**: Weighted category aggregation
6. **Explainability**: Feature importance, report generation
7. **Storage**: Findings, reports, metrics in PostgreSQL

## Testing

```bash
# Backend tests
cd backend
pytest -v --cov=app

# Frontend tests
cd frontend
npm test
npm run test:coverage
```

## Deployment

### Production with Docker Compose

```bash
docker-compose up -d
```

### Kubernetes

Helm charts available in `deploy/kubernetes/`

## Project Structure Details

### Backend Services

Each analysis service follows a common interface:

```python
class BaseAnalyzer(ABC):
    @abstractmethod
    async def analyze(self, repo_path: str) -> AnalysisResult:
        pass
    
    @abstractmethod
    def get_supported_languages(self) -> List[str]:
        pass
```

### Frontend Components

- **Layout**: Sidebar navigation, header, user menu
- **Dashboard**: Statistics, risk distribution, recent activity
- **Repositories**: Searchable table, analysis triggering
- **Analysis Detail**: Findings table, filters, risk gauge
- **Reports**: Report listing, viewing, downloading
- **Settings**: Configuration panels for all analyzers

## Academic Context

This project demonstrates:
- Multi-tool static analysis orchestration
- LLM integration for code understanding
- Explainable AI for security decisions
- Scalable microservice architecture
- Modern full-stack development practices

## License

MIT License - See LICENSE file for details

## Contributing

1. Fork the repository
2. Create feature branch
3. Commit changes
4. Push to branch
5. Open Pull Request

## Contact

For academic inquiries, please contact the project maintainer.