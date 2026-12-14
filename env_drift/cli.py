"""Find where your .env, .env.example, and your code disagree.

Standard library only. The scan is read-only and never prints a value
from a .env file, only key names and locations.
"""

import argparse
import json
import math
import os
import re
import sys
from collections import Counter, OrderedDict

# Vars that come from the OS or the CI runner, not from your .env file.
# Flagging these as "undocumented" is pure noise. --include-system turns
# the filter off. Note NODE_ENV and PORT are deliberately NOT here:
# plenty of apps break when those are not set the way they expect.
SYSTEM_VARS = {
    "PATH", "HOME", "USER", "SHELL", "PWD", "LANG", "TERM",
    "HOSTNAME", "CI",
}

SOURCE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".rb", ".go", ".php",
    ".java", ".sh",
}

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__",
    "dist", "build",
}

EXAMPLE_NAMES = (".env.example", ".env.sample", ".env.template")

_KEY = r"([A-Za-z_][A-Za-z0-9_]*)"
_QUOTED_KEY = r"""["']""" + _KEY + r"""["']"""

# Each pattern captures the variable name in group 1. These are plain
# text matches, not a real parser for every language, so a reference
# built dynamically (os.environ[name]) will be missed. That is a
# deliberate tradeoff: no false alarms from guessing.
CODE_PATTERNS = [
    re.compile(r"\bos\.environ\s*\[\s*" + _QUOTED_KEY + r"\s*\]"),
    re.compile(r"\bos\.environ\.get\s*\(\s*" + _QUOTED_KEY),
    re.compile(r"\bos\.getenv\s*\(\s*" + _QUOTED_KEY),
    re.compile(r"\bprocess\.env\." + _KEY),
    re.compile(r"\bprocess\.env\s*\[\s*" + _QUOTED_KEY + r"\s*\]"),
    re.compile(r"\bENV\s*\[\s*" + _QUOTED_KEY + r"\s*\]"),
    re.compile(r"\$_ENV\s*\[\s*" + _QUOTED_KEY + r"\s*\]"),
    re.compile(r"\bSystem\.getenv\s*\(\s*" + _QUOTED_KEY),
    re.compile(r"\bos\.(?:Getenv|LookupEnv)\s*\(\s*" + _QUOTED_KEY),
    # Bare getenv("X") covers PHP and C-ish code. The lookbehind keeps
    # os.getenv / System.getenv from double-counting (harmless anyway,
    # locations are deduplicated).
    re.compile(r"(?<![\w.])getenv\s*\(\s*" + _QUOTED_KEY),
]

# Shell only. Uppercase names of at least two characters, so $i, $?,
# $$, $1 and friends stay out. ${VAR:-default} counts as using VAR.
SHELL_PATTERNS = [
    re.compile(r"\$\{([A-Z_][A-Z0-9_]{1,})(?:[:\-+?=/][^}]*)?\}"),
    re.compile(r"\$([A-Z_][A-Z0-9_]{1,})\b"),
]

SUPPRESS_MARKER = "env-drift: ignore"


# ---------------------------------------------------------------------------
# .env parsing
# ---------------------------------------------------------------------------

_ENV_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:=(.*))?$"
)


def parse_env_text(text):
    """Parse .env-style text.

    Returns (entries, duplicates) where entries is an OrderedDict of
    key -> {"value": str, "line": int} (last definition wins) and
    duplicates is a list of {"key": str, "lines": [int, ...]}.
    """
    entries = OrderedDict()
    seen_lines = {}
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _ENV_LINE_RE.match(line)
        if not match:
            continue
        key, value = match.group(1), match.group(2)
        if value is None:
            value = ""
        else:
            value = _clean_value(value.strip())
        seen_lines.setdefault(key, []).append(lineno)
        entries[key] = {"value": value, "line": lineno}
    duplicates = [
        {"key": key, "lines": lines}
        for key, lines in seen_lines.items() if len(lines) > 1
    ]
    return entries, duplicates


def _clean_value(value):
    if len(value) >= 2 and value[0] in "\"'":
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end]
        return value[1:]
    # Unquoted: a " #..." tail is a comment, but a # glued to the
    # value (a password, a color) is part of it.
    comment = re.search(r"\s+#", value)
    if comment:
        value = value[:comment.start()]
    return value.strip()


def parse_env_file(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_env_text(handle.read())


# ---------------------------------------------------------------------------
# Secret-looking values in .env.example
# ---------------------------------------------------------------------------

_PLACEHOLDER_WORDS = (
    "changeme", "change-me", "change_me", "your-", "your_", "your ",
    "example", "placeholder", "replace", "insert", "todo", "dummy",
    "redacted", "xxxx", "****", "not-a-real", "not_a_real", "fake",
    "sample", "test-key", "test_key", "localhost", "127.0.0.1",
)

_PLACEHOLDER_EXACT = {
    "", "null", "none", "nil", "true", "false", "yes", "no", "on",
    "off", "development", "production", "staging", "test", "local",
    "xxx", "xx", "x", "...", "secret", "password", "token",
}

_KNOWN_SECRET_PREFIXES = (
    "sk-", "sk_live_", "rk_live_", "ghp_", "gho_", "ghu_", "ghs_",
    "ghr_", "github_pat_", "xoxb-", "xoxp-", "xoxa-", "xoxr-",
    "xoxs-", "AIza", "AKIA", "ASIA", "glpat-", "npm_", "pypi-",
    "-----BEGIN",
)

_SENSITIVE_KEY_RE = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE|CREDENTIAL|AUTH)",
    re.IGNORECASE,
)


def _is_placeholder(value):
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDER_EXACT:
        return True
    if lowered.startswith("<") and lowered.endswith(">"):
        return True
    if any(word in lowered for word in _PLACEHOLDER_WORDS):
        return True
    if set(lowered) <= set("x*.-_"):
        return True
    return False


def _shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def looks_like_real_secret(key, value):
    """Heuristic: does this .env.example value look like a real secret?

    Placeholders (changeme, your-api-key, xxx, <...>) never flag.
    Known token prefixes flag when what follows looks real. Otherwise
    a long, high-entropy, mixed-character string flags, with a lower
    bar when the key name itself says SECRET/TOKEN/KEY and so on.
    URLs are left alone: postgres://user:pass@localhost/... in an
    example file is normal documentation, not a leak.
    """
    value = value.strip()
    if _is_placeholder(value):
        return False
    if "://" in value or " " in value:
        return False
    for prefix in _KNOWN_SECRET_PREFIXES:
        if value.startswith(prefix):
            rest = value[len(prefix):]
            if len(rest) >= 8 and not _is_placeholder(rest):
                return True
            return False
    classes = sum([
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    ])
    entropy = _shannon_entropy(value)
    if _SENSITIVE_KEY_RE.search(key):
        return len(value) >= 16 and classes >= 3 and entropy >= 3.2
    if len(value) >= 24 and classes >= 3 and entropy >= 3.8:
        return True
    # Long hex / base64 blobs (session secrets, signing keys).
    if len(value) >= 32 and entropy >= 3.5 and re.fullmatch(
            r"[A-Za-z0-9+/=_-]+", value):
        return True
    return False


# ---------------------------------------------------------------------------
# Code scanning
# ---------------------------------------------------------------------------

def scan_source_text(text, is_shell=False):
    """Return {key: [line, ...]} for env references in one file's text."""
    patterns = CODE_PATTERNS + (SHELL_PATTERNS if is_shell else [])
    found = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        if SUPPRESS_MARKER in line:
            continue
        for pattern in patterns:
            for match in pattern.finditer(line):
                key = match.group(1)
                lines = found.setdefault(key, [])
                if lineno not in lines:
                    lines.append(lineno)
    return found


def _iter_source_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if os.path.splitext(name)[1] in SOURCE_EXTENSIONS:
                yield os.path.join(dirpath, name)


# ---------------------------------------------------------------------------
# The scan
# ---------------------------------------------------------------------------

# category -> (severity, heading)
CATEGORIES = OrderedDict([
    ("undocumented", ("error",
                      "Used in code but not in the example file")),
    ("missing_local", ("error",
                       "In the example file but not set in .env")),
    ("empty", ("error", "Set in .env but empty")),
    ("duplicate", ("error", "Defined more than once")),
    ("secret_in_example", ("error",
                           "Example value looks like a real secret")),
    ("stale", ("warning",
               "In the example file but never used in code")),
    ("orphan", ("warning",
                "In .env but not in the example file and not used")),
])


def _rel(root, path):
    return os.path.relpath(path, root)


def scan(root, include_system=False):
    """Scan a project directory and return a report dict."""
    root = os.path.abspath(root)
    env_path = os.path.join(root, ".env")
    example_path = None
    for name in EXAMPLE_NAMES:
        candidate = os.path.join(root, name)
        if os.path.isfile(candidate):
            example_path = candidate
            break
    has_env = os.path.isfile(env_path)

    env_entries, env_dupes = (
        parse_env_file(env_path) if has_env else (OrderedDict(), []))
    example_entries, example_dupes = (
        parse_env_file(example_path) if example_path
        else (OrderedDict(), []))

    used = {}  # key -> ["path:line", ...]
    files_scanned = 0
    for path in _iter_source_files(root):
        try:
            with open(path, "r", encoding="utf-8",
                      errors="replace") as handle:
                text = handle.read()
        except OSError:
            continue
        files_scanned += 1
        is_shell = path.endswith(".sh")
        for key, lines in scan_source_text(text, is_shell).items():
            locations = used.setdefault(key, [])
            for line in lines:
                locations.append("%s:%d" % (_rel(root, path), line))

    findings = []

    def add(category, key, message, locations=None, file=None,
            line=None):
        severity = CATEGORIES[category][0]
        finding = {
            "category": category,
            "severity": severity,
            "key": key,
            "message": message,
        }
        if locations:
            finding["locations"] = locations
        if file is not None:
            finding["file"] = file
        if line is not None:
            finding["line"] = line
        findings.append(finding)

    example_name = (
        _rel(root, example_path) if example_path else ".env.example")

    # 1. Used in code, missing from the example file.
    for key in sorted(used):
        if not include_system and key in SYSTEM_VARS:
            continue
        if key not in example_entries:
            add("undocumented", key,
                "used in code but not documented in %s" % example_name,
                locations=sorted(used[key]))

    # 2. Documented, but not set locally. Only meaningful with a .env.
    if has_env:
        for key, entry in example_entries.items():
            if key not in env_entries:
                add("missing_local", key,
                    "documented in %s but missing from .env"
                    % example_name,
                    file=example_name, line=entry["line"])

    # 3. Present in .env but empty.
    for key, entry in env_entries.items():
        if entry["value"] == "":
            add("empty", key, "set in .env but the value is empty",
                file=".env", line=entry["line"])

    # 4. Documented but never used. Raw `used` on purpose: a system
    # var documented in the example and read in code is not stale.
    for key, entry in example_entries.items():
        if key not in used:
            add("stale", key,
                "documented in %s but never referenced in code"
                % example_name,
                file=example_name, line=entry["line"])

    # 5. In .env, undocumented, unused.
    for key, entry in env_entries.items():
        if key not in example_entries and key not in used:
            add("orphan", key,
                "in .env but not in %s and never referenced in code"
                % example_name,
                file=".env", line=entry["line"])

    # 6. Duplicates. Last value wins in most loaders, which is exactly
    # why the earlier line silently does nothing.
    for dupes, filename in ((env_dupes, ".env"),
                            (example_dupes, example_name)):
        for dupe in dupes:
            locations = ["%s:%d" % (filename, line)
                         for line in dupe["lines"]]
            add("duplicate", dupe["key"],
                "defined %d times in %s; only the last one counts"
                % (len(dupe["lines"]), filename),
                locations=locations)

    # 7. A real-looking secret sitting in the file people commit.
    # The value is never included in the report.
    if example_path:
        for key, entry in example_entries.items():
            if looks_like_real_secret(key, entry["value"]):
                add("secret_in_example", key,
                    "value in %s looks like a real secret rather than "
                    "a placeholder; if it is real, rotate it and "
                    "replace it with a placeholder" % example_name,
                    file=example_name, line=entry["line"])

    order = {name: index for index, name in enumerate(CATEGORIES)}
    findings.sort(key=lambda f: (order[f["category"]], f["key"]))

    errors = sum(1 for f in findings if f["severity"] == "error")
    warnings = sum(1 for f in findings if f["severity"] == "warning")
    by_category = Counter(f["category"] for f in findings)

    return {
        "root": root,
        "env_file": ".env" if has_env else None,
        "example_file": example_name if example_path else None,
        "files_scanned": files_scanned,
        "findings": findings,
        "summary": {
            "errors": errors,
            "warnings": warnings,
            "total": len(findings),
            "by_category": dict(by_category),
        },
    }


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def format_report(report):
    lines = []
    # Basename only: the full path is noise in CI logs and screenshots.
    lines.append("env-drift: %s" % (
        os.path.basename(report["root"].rstrip(os.sep))
        or report["root"]))
    bits = []
    bits.append(".env found" if report["env_file"] else "no .env")
    bits.append("%s found" % report["example_file"]
                if report["example_file"] else "no example file")
    bits.append("%d source file%s scanned" % (
        report["files_scanned"],
        "" if report["files_scanned"] == 1 else "s"))
    lines.append(", ".join(bits))
    lines.append("")

    if not report["findings"]:
        lines.append("No drift found. Code, .env, and the example "
                     "file agree.")
    else:
        for severity, title in (("error", "Errors"),
                                ("warning", "Warnings")):
            group = [f for f in report["findings"]
                     if f["severity"] == severity]
            if not group:
                continue
            lines.append(title)
            for category, (_, heading) in CATEGORIES.items():
                items = [f for f in group if f["category"] == category]
                if not items:
                    continue
                lines.append("  %s:" % heading)
                for finding in items:
                    where = ""
                    if finding.get("locations"):
                        where = "  " + ", ".join(finding["locations"])
                    elif finding.get("file"):
                        where = "  %s:%d" % (finding["file"],
                                              finding["line"])
                    lines.append("    %s%s" % (finding["key"], where))
                    if category in ("duplicate", "secret_in_example"):
                        lines.append("      %s" % finding["message"])
            lines.append("")

    summary = report["summary"]
    lines.append("Summary: %d error%s, %d warning%s" % (
        summary["errors"], "" if summary["errors"] == 1 else "s",
        summary["warnings"], "" if summary["warnings"] == 1 else "s"))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="env-drift",
        description="Find where your .env, .env.example, and your "
                    "code disagree. Read-only; values from .env are "
                    "never printed, only key names.",
    )
    parser.add_argument(
        "path", nargs="?", default=".",
        help="project directory to scan (default: current directory)")
    parser.add_argument(
        "--json", action="store_true",
        help="print the report as JSON")
    parser.add_argument(
        "--strict", action="store_true",
        help="also fail (exit 1) on warnings, not just errors")
    parser.add_argument(
        "--include-system", action="store_true",
        help="do not ignore well-known system variables (%s)"
             % ", ".join(sorted(SYSTEM_VARS)))
    args = parser.parse_args(argv)

    if not os.path.isdir(args.path):
        parser.error("not a directory: %s" % args.path)

    report = scan(args.path, include_system=args.include_system)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))

    if report["summary"]["errors"] > 0:
        return 1
    if args.strict and report["summary"]["warnings"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
