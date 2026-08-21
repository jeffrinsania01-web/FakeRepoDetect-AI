# Development Guide

## Getting Started

### Prerequisites

- Python 3.11+
- Node.js 20+
- PostgreSQL 16+
- Redis 7+
- Git
- Docker & Docker Compose (optional)

### Quick Setup

```bash
# Clone repository
git clone https://github.com/yourusername/FakeRepoDetect-AI.git
cd FakeRepoDetect-AI

# Run setup script
./scripts/setup_dev.sh

# Or manually:
# Backend
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
alembic upgrade head

# Frontend
cd ../frontend
npm install
```

### Environment Configuration

Copy `.env.example` to `.env` and configure:

```bash
cp .env.example .env
```

Required variables:
- `GITHUB_TOKEN`: GitHub Personal Access Token
- `OPENAI_API_KEY`: OpenAI API key (for LLM analysis)
- `SECRET_KEY`: 32+ character secret for JWT

Optional:
- `ANTHROPIC_API_KEY`: Anthropic API key
- `OLLAMA_BASE_URL`: Local LLM endpoint

## Running the Application

### Development Mode

**Terminal 1 - Backend:**
```bash
cd backend
source venv/bin/activate
python scripts/run_backend.py
```

**Terminal 2 - Frontend:**
```bash
cd frontend
npm run dev
```

**Terminal 3 - Celery Worker (optional):**
```bash
cd backend
source venv/bin/activate
celery -A app.services.orchestrator worker --loglevel=info
```

### Docker Development

```bash
docker-compose -f docker-compose.dev.yml up
```

Access:
- Frontend: http://localhost:5173
- Backend API: http://localhost:8000
- API Docs: http://localhost:8000/api/docs

## Project Structure

### Backend

```
backend/
├── app/
│   ├── api/              # REST API endpoints
│   │   └── endpoints/    # Route handlers
│   ├── core/             # Configuration, security
│   ├── db/               # Database models, sessions
│   ├── models/           # SQLAlchemy models
│   ├── schemas/          # Pydantic request/response models
│   ├── services/         # Business logic
│   │   ├── collection/       # GitHub collection
│   │   ├── preprocessing/    # File discovery
│   │   ├── static_analysis/  # Bandit, Semgrep, etc.
│   │   ├── secret_detection/ # detect-secrets, TruffleHog
│   │   ├── obfuscation_detection/
│   │   ├── network_detection/
│   │   ├── dependency_analysis/
│   │   ├── suspicious_patterns/
│   │   ├── risk_scoring/
│   │   ├── llm_analysis/
│   │   └── explainability/
│   └── utils/            # Logging, helpers
├── tests/                # Unit & integration tests
├── alembic/              # Database migrations
└── data/                 # Static data files
```

### Frontend

```
frontend/
├── src/
│   ├── components/       # Reusable UI components
│   ├── pages/            # Page components
│   ├── services/         # API clients
│   ├── store/            # State management (Zustand)
│   ├── types/            # TypeScript interfaces
│   ├── utils/            # Helpers (cn, etc.)
│   └── styles/           # Global styles
├── public/               # Static assets
└── tests/                # Component tests
```

## Adding a New Analyzer

1. Create service directory:
```bash
mkdir -p backend/app/services/my_analyzer
```

2. Create analyzer class:
```python
# backend/app/services/my_analyzer/my_analyzer.py
from app.services.base import BaseAnalyzer, AnalysisResult, FindingResult
from app.schemas import FindingCategory, FindingSeverity

class MyAnalyzer(BaseAnalyzer):
    async def analyze(self, repo_path: str, **kwargs) -> AnalysisResult:
        findings = []
        # Your analysis logic here
        return AnalysisResult(findings=findings, summary={})
    
    def get_supported_languages(self) -> List[str]:
        return ["python", "javascript"]
```

3. Register in orchestrator:
```python
# backend/app/services/orchestrator.py
from app.services.my_analyzer import MyAnalyzer

self.my_analyzer = MyAnalyzer(config.get("my_analyzer", {}))
self.analyzers.append(("my_analyzer", self.my_analyzer))
```

4. Add config to settings:
```python
# backend/app/core/config.py
ENABLE_MY_ANALYZER: bool = True
```

## Database Migrations

### Create Migration
```bash
cd backend
alembic revision --autogenerate -m "Description of changes"
```

### Apply Migrations
```bash
alembic upgrade head
```

### Rollback
```bash
alembic downgrade -1
```

## Testing

### Backend Tests
```bash
cd backend
pytest -v                    # Run all tests
pytest tests/test_api.py     # Run specific test file
pytest -k "test_create"      # Run tests matching pattern
pytest --cov=app             # With coverage
```

### Frontend Tests
```bash
cd frontend
npm test                     # Run tests in watch mode
npm run test:coverage        # With coverage report
npm run test:ui              # With Vitest UI
```

## Code Quality

### Backend
```bash
cd backend
ruff check .                 # Lint
ruff check . --fix           # Auto-fix
black .                      # Format
isort .                      # Sort imports
mypy app/                    # Type check
```

### Frontend
```bash
cd frontend
npm run lint                 # ESLint
npx tsc --noEmit             # Type check
```

## Pre-commit Hooks

```bash
# Install
pip install pre-commit
pre-commit install

# Run manually
pre-commit run --all-files
```

## Debugging

### Backend Debugging
- Use VS Code with Python debugger
- Set breakpoints in `app/services/`
- Logs output to console with structlog

### Frontend Debugging
- React DevTools browser extension
- VS Code debugger with Chrome
- Console logs in browser dev tools

## Adding API Endpoints

1. Create endpoint in `backend/app/api/endpoints/`
2. Add router to `backend/app/api/router.py`
3. Define schemas in `backend/app/schemas/__init__.py`
4. Add tests in `backend/tests/test_api.py`

## Configuration Management

All configuration in `backend/app/core/config.py` using Pydantic Settings:
- Environment variables override defaults
- `.env` file for local development
- Type validation and documentation

## Logging

Structured JSON logging via structlog:
```python
from app.utils.logging import get_logger
logger = get_logger(__name__)
logger.info("Processing repository", repo_id=repo_id, status="cloning")
```

## Performance Tips

- Use async/await for I/O operations
- Batch database operations
- Cache frequently accessed data in Redis
- Use database connection pooling
- Profile with `py-spy` or `cProfile`

## Troubleshooting

### Database Connection Issues
```bash
# Check PostgreSQL is running
docker-compose -f docker-compose.dev.yml ps postgres

# Check connection string
echo $DATABASE_URL
```

### Redis Connection Issues
```bash
# Check Redis is running
docker-compose -f docker-compose.dev.yml ps redis
redis-cli ping
```

### GitHub Rate Limiting
- Check rate limit in logs
- Add GITHUB_TOKEN to .env
- Implement exponential backoff

### Analysis Timeouts
- Increase `ANALYSIS_TIMEOUT_SECONDS` in .env
- Check worker logs for stuck processes
- Monitor memory usage