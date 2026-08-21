# User Guide

## Overview

FakeRepoDetect-AI is a web-based tool for detecting malicious GitHub repositories through comprehensive static analysis. The system analyzes repositories without executing any code, making it safe for examining potentially harmful code.

## Dashboard

The dashboard provides an overview of your analysis activity:

- **Statistics Cards**: Total repositories, analyses, average risk score, critical findings
- **Risk Distribution**: Visual breakdown of analyses by risk level
- **Findings by Category**: Count of findings across all detection categories
- **Recent Repositories**: Latest added repositories with status
- **Recent Analyses**: Most recent analysis runs with risk scores

## Managing Repositories

### Adding a Repository

1. Navigate to **Repositories** page
2. Click **Add Repository** button
3. Enter the GitHub repository URL (e.g., `https://github.com/owner/repo`)
4. The system will:
   - Validate the repository exists
   - Clone it locally
   - Extract metadata (language, stars, topics, etc.)
   - Queue for analysis

### Repository List

The repositories table shows:
- **Name & Link**: Click to view on GitHub
- **Language**: Primary programming language
- **Stars**: GitHub star count
- **Status**: Current state (pending, cloning, cloned, failed)
- **Actions**: View details, trigger analysis

### Repository Details

Click a repository to see:
- **Metadata**: Owner, language, stars, forks, size, license, topics
- **Analysis History**: All analyses run on this repository
- **Quick Actions**: Trigger new analysis

## Running Analyses

### Starting an Analysis

1. From repository list or detail page, click **Analyze**
2. Optionally specify:
   - **Commit SHA**: Analyze specific commit (default: latest)
   - **Branch**: Analyze specific branch (default: default branch)
   - **Force Re-analyze**: Override cached results
3. Analysis runs asynchronously - monitor progress on Analyses page

### Analysis Process

The analysis pipeline executes these stages:

1. **Collection**: Clone repository, extract files
2. **Preprocessing**: Language detection, file filtering
3. **Parallel Analysis**:
   - **Static Analysis**: Security vulnerabilities, code quality
   - **Secret Detection**: API keys, passwords, tokens
   - **Obfuscation Detection**: Encoded/hidden code
   - **Network Detection**: Suspicious URLs, IPs, C2 patterns
   - **Dependency Analysis**: Vulnerable packages
   - **Suspicious Patterns**: Malware signatures
4. **LLM Analysis** (optional): Semantic code review
5. **Risk Scoring**: Aggregated risk assessment
6. **Report Generation**: Human-readable explanation

### Analysis Status

- **Pending**: Queued for processing
- **Running**: Currently analyzing
- **Completed**: Finished with results
- **Failed**: Error occurred (check error message)
- **Cancelled**: Manually stopped

## Understanding Results

### Risk Score

Each analysis receives a risk score (0-100%) and risk level:

| Level | Score Range | Meaning |
|-------|-------------|---------|
| **Critical** | 90-100% | Almost certainly malicious |
| **High** | 70-89% | Strong indicators of malicious activity |
| **Medium** | 50-69% | Suspicious patterns detected |
| **Low** | 30-49% | Minor issues, likely benign |
| **Unknown** | 0-29% | Insufficient data or clean |

### Findings

Findings are categorized by detection type:

| Category | Description | Example |
|----------|-------------|---------|
| **Secrets** | Exposed credentials | AWS keys, GitHub tokens, DB passwords |
| **Obfuscation** | Hidden/encoded code | Base64 payloads, high entropy strings |
| **Network** | Suspicious connections | C2 domains, download URLs, hardcoded IPs |
| **Dependencies** | Vulnerable packages | Known CVEs in requirements.txt |
| **Suspicious Patterns** | Malware signatures | Reverse shells, crypto miners, backdoors |
| **Static Analysis** | Code vulnerabilities | SQL injection, command injection, XSS |
| **LLM Analysis** | Semantic issues | Logic bombs, data exfiltration |

### Finding Severity

- **Critical**: Immediate threat (exposed production secrets, active C2)
- **High**: Significant risk (vulnerable dependencies, obfuscated payloads)
- **Medium**: Notable concern (suspicious patterns, outdated packages)
- **Low**: Minor issue (code quality, outdated dependencies)
- **Info**: Informational (coding style, documentation)

## Viewing Analysis Details

Click an analysis to see:

### Summary
- Risk score gauge with level
- Duration and commit info
- Severity breakdown
- Category distribution

### Findings Table
Filterable by:
- **Severity**: Critical, High, Medium, Low, Info
- **Category**: Secrets, Network, Obfuscation, etc.
- **Search**: File path, rule ID, description

Each finding shows:
- Title and description
- File path and line numbers
- Code snippet (if applicable)
- Detection tool and rule ID
- Confidence score

### Report
Generated reports include:
- **Executive Summary**: High-level risk assessment
- **Technical Summary**: Detailed findings breakdown
- **Risk Factors**: Weighted category contributions
- **Recommendations**: Actionable remediation steps
- **Feature Importance**: Top contributing factors
- **Charts**: Visual risk breakdown

## Reports

### Report List
View all generated reports with:
- Analysis reference
- Generation date
- Download options (HTML, JSON, PDF)

### Report Details
- Full executive and technical summaries
- Interactive charts
- Complete findings list
- Remediation guidance

## Settings

Configure analysis behavior:

### General
- Analysis timeout
- Max concurrent analyses
- Max repository size

### Analyzers
Enable/disable individual detection modules:
- Static analysis tools (Bandit, Semgrep, Radon, Vulture)
- Secret detection (detect-secrets, TruffleHog)
- Obfuscation, network, dependency, pattern detection
- LLM analysis and explainability

### LLM Settings
- Provider: OpenAI, Anthropic, Ollama
- Model selection
- Temperature and token limits

### Risk Scoring
Adjust category weights (must sum to 1.0):
- Secrets, Obfuscation, Network, Dependencies
- Suspicious Patterns, Static Analysis, LLM Analysis

### API Keys
Store GitHub and LLM provider credentials securely

## Best Practices

### For Security Teams
1. **Regular Scanning**: Schedule periodic analysis of critical repositories
2. **Threshold Alerts**: Set up notifications for High/Critical findings
3. **Secret Rotation**: Immediately rotate any exposed credentials found
4. **Dependency Updates**: Prioritize fixing High/Critical vulnerable dependencies

### For Developers
1. **Pre-commit Scanning**: Run analysis before merging PRs
2. **CI/CD Integration**: Block deployments on Critical findings
3. **Code Review**: Use findings to guide security-focused reviews

### For Researchers
1. **Batch Analysis**: Use bulk analysis for dataset evaluation
2. **Custom Patterns**: Add domain-specific detection rules
3. **Export Data**: Download JSON reports for further analysis

## Troubleshooting

### Analysis Fails
- Check repository accessibility (public or token has access)
- Verify repository size < 500MB limit
- Check backend logs for specific errors

### No Findings
- Verify analyzers are enabled in Settings
- Check repository has code files (not just docs)
- Try forcing re-analysis

### Performance Issues
- Reduce concurrent analyses in Settings
- Increase timeout for large repositories
- Monitor system resources (CPU, memory, disk)

### Missing LLM Analysis
- Verify API key is configured
- Check provider quota/limits
- Review backend logs for API errors

## Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `G` + `D` | Go to Dashboard |
| `G` + `R` | Go to Repositories |
| `G` + `A` | Go to Analyses |
| `G` + `P` | Go to Reports |
| `G` + `S` | Go to Settings |
| `/` | Focus search |
| `Esc` | Close modals/dropdowns |

## Support

For issues or feature requests:
1. Check existing GitHub issues
2. Create new issue with:
   - Steps to reproduce
   - Expected vs actual behavior
   - Backend/frontend logs
   - Environment details