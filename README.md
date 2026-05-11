# RAKṢĀ Security Scan Action

🛡️ **रक्षा** (protection) — Code vulnerability scanner by [Avyay AI](https://avyay.ai)

GitHub Action to scan your repository for security vulnerabilities using the RAKṢĀ security scanning engine.

## Features

- 🔍 **Multi-scanner detection** — Pattern-based, Semgrep, and Bandit scanning
- 📊 **SARIF output** — Native GitHub Code Scanning integration
- ⚡ **Fast scanning** — Cloud-powered analysis
- 🎯 **Configurable thresholds** — Fail builds on critical/high severity findings
- 🌍 **Sanskrit-inspired** — RAKṢĀ (रक्षा) means "protection" in Sanskrit

## Quick Start

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Run RAKṢĀ Security Scan
        uses: avyay/raksha-scan-action@v1
        with:
          severity_threshold: high
      
      - name: Upload SARIF to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: raksha-results.sarif
        if: always()
```

## Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `api_url` | RAKṢĀ API URL (use default for cloud service) | `https://raksha-449012790678.asia-southeast1.run.app` |
| `severity_threshold` | Fail on this severity or higher (`critical`, `high`, `medium`, `low`) | `high` |
| `sarif_output` | Path for SARIF output file | `raksha-results.sarif` |

## Outputs

| Output | Description |
|--------|-------------|
| `findings_count` | Total number of security findings |
| `critical_count` | Number of critical severity findings |
| `sarif_file` | Path to generated SARIF file |

## Advanced Usage

### Custom API Endpoint

```yaml
- uses: avyay/raksha-scan-action@v1
  with:
    api_url: https://your-raksha-instance.com
    severity_threshold: medium
```

### Use Outputs in Subsequent Steps

```yaml
- name: RAKṢĀ Scan
  id: scan
  uses: avyay/raksha-scan-action@v1
  
- name: Comment on PR
  if: ${{ steps.scan.outputs.findings_count > 0 }}
  run: |
    echo "Security scan found ${{ steps.scan.outputs.findings_count }} issues"
    echo "Critical: ${{ steps.scan.outputs.critical_count }}"
```

### Matrix Testing with Different Thresholds

```yaml
strategy:
  matrix:
    threshold: [critical, high, medium]
    
steps:
  - uses: avyay/raksha-scan-action@v1
    with:
      severity_threshold: ${{ matrix.threshold }}
```

## What Gets Scanned

RAKṢĀ scans your entire repository (excluding common build/cache directories) for:

- **Hardcoded secrets** — API keys, passwords, tokens
- **SQL injection** — Unsafe query construction  
- **XSS vulnerabilities** — Cross-site scripting risks
- **Path traversal** — Directory traversal attacks
- **Insecure cryptography** — Weak algorithms and implementations
- **Command injection** — OS command execution risks
- **LDAP injection** — LDAP query vulnerabilities
- **And more** — 30+ built-in security rules

### Excluded Directories

The action automatically excludes common build/cache directories:
- `.git`, `.svn`, `.hg`
- `node_modules`, `__pycache__`, `.pytest_cache`
- `venv`, `.venv`, `env`
- `build`, `dist`, `target`
- `.idea`, `.vscode`

## GitHub Code Scanning Integration

RAKṢĀ generates SARIF (Static Analysis Results Interchange Format) output that integrates seamlessly with GitHub's Code Scanning feature:

1. **Security tab** — View findings in GitHub's Security tab
2. **PR annotations** — See vulnerabilities directly in pull request diffs  
3. **Trending** — Track security posture over time
4. **Filtering** — Filter by severity, rule type, or file

## Support

- 📚 **Documentation**: [avyay.ai/raksha](https://avyay.ai/raksha)
- 🐛 **Issues**: [GitHub Issues](https://github.com/avyay/raksha-scan-action/issues)
- 💬 **Discussion**: [GitHub Discussions](https://github.com/avyay/raksha-scan-action/discussions)

## License

MIT License — see [LICENSE](LICENSE) for details.

---

**रक्षा** (RAKṢĀ) — *Protection through intelligence* | Built with 🧡 by [Avyay AI](https://avyay.ai)