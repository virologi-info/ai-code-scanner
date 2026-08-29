# AI Code Scanner

A lightweight, dependency-free **defensive heuristic scanner** for source code. It flags patterns commonly associated with unsafe AI-generated code, credential leakage, obfuscation, command execution, data exfiltration, and supply-chain risk.

## What it detects

| Category | Examples |
|---|---|
| Execution hazards | `eval`, `exec`, `os.system`, `subprocess`, dynamic imports |
| Data exfiltration indicators | suspicious upload/network patterns |
| Obfuscation | long base64/hex strings, decode/eval combinations |
| Supply-chain indicators | suspicious install scripts/downloads |
| Insecure patterns | SQL concatenation, command construction, weak crypto |
| Credentials | passwords, API keys, private-key markers |
| Review heuristics | swallowed exceptions and suspicious placeholders |

## Usage

```bash
python3 ai-code-scan.py suspicious.py
python3 ai-code-scan.py --dir ./src
python3 ai-code-scan.py --dir ./src --report findings.json
```

For CI, `--ci` returns exit code `1` when at least one high-severity heuristic is present:

```bash
python3 ai-code-scan.py --dir ./src --ci
```

## Important interpretation

This scanner is a **security linter / prioritization tool**, not a vulnerability confirmation engine. Regex/heuristic matches require manual validation and may produce false positives or false negatives, especially in comments, generated code, complex multi-line constructs, or language-specific syntax.

Do not treat "no findings" as proof that code is secure.

## Development

The hardening branch includes regression tests and a GitHub Actions workflow. Future improvements should prioritize language-aware parsers/AST analysis, suppressions/baselining, SARIF output, and more test fixtures rather than simply adding more regexes.
