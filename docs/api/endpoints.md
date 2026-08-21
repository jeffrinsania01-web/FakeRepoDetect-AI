# API Reference

Base URL: `http://localhost:8000/api/v1`

## Authentication

Currently uses API key authentication. Include in header:
```
Authorization: Bearer <token>
```

## Repositories

### Create Repository
```http
POST /repositories
Content-Type: application/json

{
  "github_id": 123456,
  "full_name": "owner/repo",
  "owner": "owner",
  "name": "repo",
  "description": "Repository description",
  "html_url": "https://github.com/owner/repo",
  "clone_url": "https://github.com/owner/repo.git",
  "ssh_url": "git@github.com:owner/repo.git",
  "default_branch": "main",
  "language": "Python",
  "stars": 100,
  "forks": 20,
  "size_kb": 5120,
  "is_private": false,
  "is_fork": false,
  "is_archived": false,
  "topics": ["security", "analysis"],
  "license": "MIT",
  "created_at": "2024-01-01T00:00:00Z",
  "updated_at": "2024-01-01T00:00:00Z",
  "pushed_at": "2024-01-01T00:00:00Z"
}
```

### List Repositories
```http
GET /repositories?page=1&page_size=20&status=cloned&language=Python
```

### Get Repository
```http
GET /repositories/{repository_id}
```

### Update Repository
```http
PATCH /repositories/{repository_id}
Content-Type: application/json

{
  "status": "cloned",
  "local_path": "/storage/owner_repo"
}
```

### Delete Repository
```http
DELETE /repositories/{repository_id}
```

### Trigger Analysis
```http
POST /repositories/{repository_id}/analyze
Content-Type: application/json

{
  "repository_url": "https://github.com/owner/repo",
  "commit_sha": "abc123...",
  "branch": "main",
  "force_reanalyze": false
}
```

## Analyses

### List Analyses
```http
GET /analyses?page=1&page_size=20&repository_id={id}&status=completed&risk_level=high
```

### Get Analysis
```http
GET /analyses/{analysis_id}
```

### Update Analysis
```http
PATCH /analyses/{analysis_id}
Content-Type: application/json

{
  "status": "completed",
  "risk_score": 0.75,
  "risk_level": "high",
  "summary": "Analysis complete with high risk"
}
```

### Get Analysis Findings
```http
GET /analyses/{analysis_id}/findings?category=secret&severity=high
```

## Findings

### List Findings
```http
GET /findings?page=1&page_size=50&analysis_id={id}&category=secret&severity=critical
```

### Get Finding
```http
GET /findings/{finding_id}
```

## Reports

### Get Report
```http
GET /reports/{analysis_id}
```

### Create Report
```http
POST /reports
Content-Type: application/json

{
  "analysis_id": "uuid",
  "executive_summary": "High risk repository detected...",
  "technical_summary": "Detailed technical findings...",
  "risk_factors": [...],
  "recommendations": ["Rotate secrets", "Block repository"],
  "explanation": {...},
  "charts_data": {...}
}
```

## Search

### Search Repositories
```http
POST /search
Content-Type: application/json

{
  "query": "malicious crypto miner",
  "filters": {"language": "Python", "min_stars": 10},
  "page": 1,
  "page_size": 20,
  "sort_by": "updated_at",
  "sort_order": "desc"
}
```

### Get Search Suggestions
```http
GET /search/suggestions?q=test&limit=10
```

## Statistics

### Get System Statistics
```http
GET /stats
```

Response:
```json
{
  "total_repositories": 150,
  "total_analyses": 320,
  "analyses_by_status": {
    "completed": 280,
    "running": 5,
    "pending": 10,
    "failed": 25
  },
  "analyses_by_risk_level": {
    "critical": 12,
    "high": 45,
    "medium": 120,
    "low": 123,
    "unknown": 20
  },
  "findings_by_category": {
    "secret": 567,
    "obfuscation": 89,
    "network": 234,
    "dependency": 456,
    "suspicious_pattern": 78,
    "static_analysis": 1234,
    "llm_analysis": 45
  },
  "findings_by_severity": {
    "critical": 34,
    "high": 156,
    "medium": 567,
    "low": 890,
    "info": 1234
  },
  "average_risk_score": 0.42,
  "top_languages": [
    {"language": "Python", "count": 50},
    {"language": "JavaScript", "count": 45}
  ],
  "recent_analyses": [...]
}
```

## Health

### Health Check
```http
GET /health
```

Response:
```json
{
  "status": "healthy",
  "version": "0.1.0",
  "environment": "development",
  "database": "healthy",
  "redis": "healthy"
}
```

## Error Responses

All errors follow this format:
```json
{
  "detail": "Error message",
  "request_id": "uuid"
}
```

Common status codes:
- `200` - Success
- `201` - Created
- `204` - No Content
- `400` - Bad Request
- `401` - Unauthorized
- `404` - Not Found
- `409` - Conflict
- `422` - Validation Error
- `429` - Rate Limited
- `500` - Internal Server Error