"""Passive, server-scoped measurements. No request targets, values or bodies persist."""

from collections import deque
from datetime import UTC, datetime

# These are narrow checks against Annulon's policy, not an ASVS conformance score.
CONTROLS = {
    "3.4.3": ("Restricted content sources", "Restrict scripts and objects in CSP."),
    "3.4.4": ("MIME sniffing disabled", "Set X-Content-Type-Options to nosniff."),
    "3.4.5": ("Referrer privacy", "Use no-referrer on console responses."),
    "3.4.6": ("Frame embedding disabled", "Deny embedding with frame-ancestors."),
    "3.4.7": (
        "CSP reporting directive",
        "Assess a private reporting endpoint before enabling reports.",
    ),
    "3.4.8": (
        "Document isolation",
        "Set Cross-Origin-Opener-Policy to same-origin on HTML.",
    ),
}

# Record the actual local implementation and regression surface. A mapping
# alone says nothing about a category passing or even a test being run.
CATEGORIES = (
    (
        "Broken Access Control",
        "local_server.py · Handler.allowed",
        "test_review.py · test_review_boundary",
    ),
    (
        "Security Misconfiguration",
        "local_server.py · Handler.reply",
        "test_review.py · test_policy_on_wire",
    ),
    ("Software Supply Chain Failures", "netlab/Cargo.lock", ""),
    (
        "Cryptographic Failures",
        "netlab/src/tunnel.rs",
        "test_program.py · test_wire_visibility",
    ),
    ("Injection", "topology_source.py", "test_program.py · test_restricted_editor"),
    ("Insecure Design", "docs/DECISIONS.md · ADR-070", ""),
    ("Authentication Failures", "Loopback console has no user login", ""),
    (
        "Software or Data Integrity Failures",
        "lab_runner.py · validate_network",
        "test_program.py · test_invalid_build",
    ),
    (
        "Security Logging and Alerting Failures",
        "local_server.py · Handler.log_message",
        "test_review.py · test_minimization",
    ),
    (
        "Mishandling of Exceptional Conditions",
        "local_server.py · Handler.do_POST",
        "test_review.py · test_build_api",
    ),
)


def assess(headers: dict[str, str], mime: str) -> dict[str, bool]:
    directives = {}
    for directive in headers.get("Content-Security-Policy", "").split(";"):
        parts = directive.split()
        if parts:
            directives.setdefault(parts[0].lower(), parts[1:])
    checks = {
        "3.4.3": directives.get("default-src") == ["'self'"]
        and directives.get("object-src") == ["'none'"]
        and directives.get("base-uri") == ["'none'"]
        and all(
            values in (["'self'"], ["'none'"])
            for name, values in directives.items()
            if name.startswith("script-src")
        ),
        "3.4.4": headers.get("X-Content-Type-Options") == "nosniff",
        "3.4.5": headers.get("Referrer-Policy") == "no-referrer",
        "3.4.6": directives.get("frame-ancestors") == ["'none'"],
        "3.4.7": bool(directives.get("report-to") or directives.get("report-uri")),
    }
    if mime == "text/html":
        checks["3.4.8"] = headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    return checks


class ResponseReview:
    """Owned by one single-threaded HTTPServer. Discarded on shutdown."""

    def __init__(self):
        self._recent = deque(maxlen=32)
        self._counts = {key: [0, 0] for key in CONTROLS}
        self._last_gap = {}
        self._total = 0

    def observe(self, method, status, mime, size, headers):
        self._total += 1
        at = datetime.now(UTC).isoformat(timespec="seconds")
        checks = assess(headers, mime)
        for key, passed in checks.items():
            counts = self._counts[key]
            counts[0] += 1
            counts[1] += int(not passed)
            if not passed:
                self._last_gap[key] = {
                    "id": self._total,
                    "at": at,
                    "status": int(status),
                    "mime": mime,
                }
        self._recent.appendleft(
            {
                "id": self._total,
                "at": at,
                "method": method if method in ("GET", "POST") else "OTHER",
                "status": int(status),
                "mime": mime,
                "bytes": size,
                "gaps": [key for key, passed in checks.items() if not passed],
            }
        )

    def snapshot(self):
        return {
            "scope": "Annulon loopback console application replies only",
            "standard": "OWASP ASVS 5.0.0 and Top 10 2025",
            "total": self._total,
            "findings": [
                {
                    "control": key,
                    "category": "A02:2025",
                    "title": name + " · local policy mismatch",
                    "severity": "INFO" if key == "3.4.7" else "LOW",
                    "confidence": "STRONG",
                    "basis": "Direct observation of a response policy mismatch only",
                    "evidence": self._last_gap[key].copy(),
                    "remedy": remedy,
                }
                for key, (name, remedy) in CONTROLS.items()
                if key in self._last_gap
            ],
            "controls": [
                {
                    "id": key,
                    "name": name,
                    "remedy": remedy,
                    "applicable": self._counts[key][0],
                    "gaps": self._counts[key][1],
                }
                for key, (name, remedy) in CONTROLS.items()
            ],
            "recent": list(self._recent),
            "categories": [
                {
                    "id": f"A{i:02d}",
                    "name": name,
                    "source": source,
                    "test": test,
                    "status": "Observed subset"
                    if i == 2 and self._total
                    else "NOT_RUN",
                }
                for i, (name, source, test) in enumerate(CATEGORIES, 1)
            ],
        }
