#!/usr/bin/env python3
"""
ai-code-scan.py — Alat PERTAHANAN: memindai kode sumber (Python, JS/TS,
Shell, C/C++, Go, PHP, dll.) untuk pola berbahaya yang sering muncul pada
kode AI-generated atau yang disuntikkan via supply-chain attack.

Kelas deteksi (tren 2026: serangan lewat dependensi & AI code):
  1. EXECUTION_HAZARDS  : eval/exec, command injection, dynamic import
  2. DATA_EXFIL         : pemanggilan jaringan mencurigakan, upload ke URL
  3. OBFUSCATION        : kode diobfuskat (base64, hex, XOR, dsb.)
  4. SUPPLY_CHAIN       : postinstall/scripts mencurigakan, download saat install
  5. INSECURE_AI_PATTERNS: hardcoded secret, SQLi, eval di AI-generated code
  6. CREDENTIALS        : hardcoded password/api key

Pemakaian:
    python3 ai-code-scan.py <file> [file...]
    python3 ai-code-scan.py --dir <folder>
    python3 ai-code-scan.py <file> --report out.json
"""

import os
import re
import sys
import json
import argparse

# (nama, regex, severity, kategori)
PATTERNS = [
    # --- EXECUTION HAZARDS ---
    ("eval()", r"\beval\s*\(", "high", "execution"),
    ("exec()", r"\bexec\s*\(", "high", "execution"),
    ("subprocess/system", r"\b(subprocess\.|os\.system|os\.popen|system\s*\(|popen\s*\(|shell_exec\s*\()", "high", "execution"),
    ("dynamic import/require", r"\b(import|require)\s*\(\s*['\"][^'\"]*\+|__import__\s*\(\s*['\"][^'\"]*\+", "high", "execution"),
    ("child_process exec (node)", r"\b(child_process\.exec|child_process\.spawn|\.execSync)\s*\(", "high", "execution"),
    ("PHP code eval", r"\b(assert|call_user_func)\s*\(\s*['\"$]", "high", "execution"),
    # --- DATA EXFIL ---
    ("URL mencurigakan", r"https?://(?:[a-z0-9\-]+\.)?(?:pastebin|dpaste|0x0\.st|transfer\.sh|file\.io|sprunge|ix\.io|hastebin|gist\.githubusercontent)[^\s'\"`]*", "high", "exfil"),
    ("upload ke host eksternal", r"(?:curl|wget|requests\.|fetch\(|urllib\.|axios)\s*[^\n]*?https?://[^\s'\"`]+", "medium", "exfil"),
    ("user-agent mencurigakan", r"User-Agent['\"]?\s*[:=]\s*['\"](?!Mozilla|curl|Wget)[^'\"`]{6,}", "medium", "exfil"),
    # --- OBFUSCATION ---
    ("base64 decode panjang", r"(?:b64decode|base64\.b64decode|atob\s*\()\s*\(?\s*['\"][A-Za-z0-9+/=]{40,}", "high", "obfuscation"),
    ("hex string panjang", r"['\"][0-9a-fA-F]{80,}['\"]\s*\)?", "medium", "obfuscation"),
    ("XOR loop", r"\.(?:charCodeAt|ord)\s*\(\s*\w+\s*\)\s*\^\s*", "medium", "obfuscation"),
    ("eval+base64 combo", r"eval\s*\(\s*[^)]*(?:b64decode|fromCharCode|charCodeAt|replace)", "high", "obfuscation"),
    ("shell byte escape", r"printf\s+\"\\\\x[0-9a-f]{2}", "medium", "obfuscation"),
    # --- SUPPLY CHAIN ---
    ("postinstall/scripts", r"(?i)(postinstall|preinstall|prepublish|postinstall)\s*[:=]\s*['\"][^'\"`]*(curl|wget|node|bash|python|eval)", "high", "supply_chain"),
    ("download saat install", r"(?i)(curl|wget|Invoke-WebRequest|iwr)\s+[^\n]*?(-o|>|>>|\||--output)", "medium", "supply_chain"),
    ("deobfuscate di install", r"(?i)(install\.py|setup\.py)[^\n]*(curl|wget|base64|eval)", "high", "supply_chain"),
    # --- INSECURE AI PATTERNS (sering di kode AI-generated) ---
    ("SQL injection (concat)", r"(?:SELECT|INSERT|UPDATE|DELETE)[^;]*?['\"][^'\"`]*(\+|%\s*\$|f\"\{|\$\{|format\s*\()", "high", "insecure"),
    ("command injection (shell join)", r"(?:os\.system|subprocess\.|exec\s*\(|system\s*\(|`)[^\n]*(\+|\$\{|%s|format)", "high", "insecure"),
    ("eval input user", r"eval\s*\(\s*[^)]*(?:input|request|argv|stdin|req\.body|getParameter)", "high", "insecure"),
    ("crypto lemah", r"(?i)\b(md5|sha1|DES|RC4|AES-ECB|CBC-MAC)\s*\(", "medium", "insecure"),
    ("hardcoded private key", r"-----BEGIN\s+(?:RSA|EC|OPENSSH|PRIVATE)\s+KEY-----", "high", "credentials"),
    ("password hardcode", r"(?i)(password|passwd|pwd|secret|token)\s*[:=]\s*['\"][^'\"\\s]{4,}['\"]", "medium", "credentials"),
    ("API key hardcode", r"(?i)(api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret)\s*[:=]\s*['\"][A-Za-z0-9+/=_\-]{16,}['\"]", "high", "credentials"),
    # --- AI-GENERATED CODE HEURISTIK ---
    ("placeholder insecure (TODO: pass)", r"(?i)(TODO|FIXME|XXX|HACK)\s*[:#]?\s*(pass|return\s+None|return\s+0|throw|not\s+implemented)", "low", "ai_generated"),
    ("exception swallowed", r"except\s*:\s*$|except\s+Exception\s*:\s*pass|catch\s*\(.*\)\s*\{\s*\}", "low", "ai_generated"),
]

SKIP_EXTS = {".pyc", ".pyo", ".apk", ".dmg", ".exe", ".zip", ".jar", ".png",
             ".jpg", ".jpeg", ".gif", ".pdf", ".so", ".dll", ".min.js"}
MAX_SIZE = 2 * 1024 * 1024
# Skip minified/bundled (banyak false positive)
MIN_LINE_THRESHOLD = 20000


def scan_text(text, filename, line_numbers=False):
    findings = []
    lines = text.splitlines()
    if len(lines) > MIN_LINE_THRESHOLD:
        return findings
    # scan per line utk dapat nomor baris
    for idx, line in enumerate(lines, 1):
        for name, regex, sev, cat in PATTERNS:
            if re.search(regex, line):
                findings.append({
                    "file": filename, "line": idx if line_numbers else None,
                    "pattern": name, "severity": sev, "category": cat,
                    "code": line.strip()[:120],
                })
    # dedupe: jaga hanya 1 temuan per (pattern) per file utk mengurangi noise
    seen = set()
    unique = []
    for f in findings:
        key = (f["pattern"], f["line"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique


def scan_file(path):
    try:
        ext = os.path.splitext(path)[1].lower()
        if ext in SKIP_EXTS:
            return []
        if os.path.getsize(path) > MAX_SIZE:
            return []
        text = open(path, "r", encoding="utf-8", errors="ignore").read()
    except (OSError, UnicodeError):
        return []
    return scan_text(text, path, line_numbers=True)


def scan_dir(root):
    findings = []
    for r, dirs, fs in os.walk(root):
        dirs[:] = [d for d in dirs if d not in
                   (".git", "node_modules", "__pycache__", "venv", ".venv",
                    "dist", "build", "vendor")]
        for f in fs:
            findings.extend(scan_file(os.path.join(r, f)))
    return findings


def main():
    ap = argparse.ArgumentParser(description="Scanner kode AI-generated & supply-chain (defensive)")
    ap.add_argument("paths", nargs="*", help="file/folder kode sumber")
    ap.add_argument("--dir", help="scan semua file kode dalam folder")
    ap.add_argument("--report", metavar="FILE", help="simpan hasil ke JSON")
    ap.add_argument("--ci", action="store_true",
                    help="mode CI: keluar dengan exit code 1 jika ada temuan high "
                         "(cocok untuk memblokir pipeline)")
    args = ap.parse_args()

    findings = []
    if args.dir:
        findings = scan_dir(args.dir)
    else:
        for p in (args.paths or []):
            if os.path.isdir(p):
                findings.extend(scan_dir(p))
            elif os.path.isfile(p):
                findings.extend(scan_file(p))

    if not findings:
        print("Tidak ada pola mencurigakan ditemukan.")
        return 0

    by_file = {}
    for f in findings:
        by_file.setdefault(f["file"], []).append(f)

    sev_count = {"high": 0, "medium": 0, "low": 0}
    for path, items in by_file.items():
        print(f"\n[{path}]")
        for i in items:
            sev_count[i["severity"]] += 1
            loc = f":{i['line']}" if i.get("line") else ""
            sym = {"high": "!", "medium": "~", "low": "i"}[i["severity"]]
            print(f"  [{sym}] L{i['line']} {i['pattern']} ({i['severity']}, {i['category']})")
            print(f"       {i['code']}")

    print(f"\n{'='*60}")
    print(f"Total temuan: {len(findings)} "
          f"(high={sev_count['high']}, med={sev_count['medium']}, low={sev_count['low']})")
    print("Catatan: hasil heuristik/indikator. Verifikasi manual diperlukan;")
    print("beberapa pola (eval, base64) umum di kode sah.")
    if args.report:
        with open(args.report, "w") as f:
            json.dump(findings, f, indent=2)
        print(f"Laporan disimpan: {args.report}")

    # Mode CI: gagalkan (exit 1) jika ada temuan high.
    # Perlu pengembalian nilai dari main() agar bisa sys.exit.
    return 1 if args.ci and sev_count["high"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
