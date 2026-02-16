"""Secrets detection module."""

import re
from dataclasses import dataclass
from enum import Enum
from typing import List, Pattern


class SecretType(Enum):
    """Types of secrets to detect."""

    AWS_KEY = "aws_key"
    GITHUB_TOKEN = "github_token"
    API_KEY = "api_key"
    PASSWORD_IN_URL = "password_in_url"
    PRIVATE_KEY = "private_key"
    JWT = "jwt"


@dataclass
class SecretFinding:
    """A detected secret."""

    secret_type: SecretType
    matched_text: str
    start_pos: int
    end_pos: int


@dataclass
class ScanResult:
    """Result of scanning text for secrets."""

    has_secrets: bool
    findings: List[SecretFinding]


class SecretsDetector:
    """Detects secrets in text."""

    PATTERNS: List[tuple[SecretType, Pattern[str]]] = [
        (
            SecretType.AWS_KEY,
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        ),
        (
            SecretType.GITHUB_TOKEN,
            re.compile(r"\b(gho_|ghp_|ghu_|ghs_|ghr_)[a-zA-Z0-9_]{36,}\b"),
        ),
        (
            SecretType.API_KEY,
            re.compile(
                r'(?:api_key|apikey|apikey|secret_key|secretkey|token)=["\']?[a-zA-Z0-9_\-]{8,}["\']?',
                re.IGNORECASE,
            ),
        ),
        (
            SecretType.PASSWORD_IN_URL,
            re.compile(r"://[^:]+:[^@]+@"),
        ),
        (
            SecretType.PRIVATE_KEY,
            re.compile(r"-----BEGIN\s+[A-Z]+(?:\s+[A-Z]+)*\s+KEY-----"),
        ),
        (
            SecretType.JWT,
            re.compile(r"\beyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\b"),
        ),
    ]

    def scan(self, text: str) -> ScanResult:
        """Scan text for secrets."""
        findings = []
        for secret_type, pattern in self.PATTERNS:
            for match in pattern.finditer(text):
                findings.append(
                    SecretFinding(
                        secret_type=secret_type,
                        matched_text=match.group(),
                        start_pos=match.start(),
                        end_pos=match.end(),
                    )
                )
        return ScanResult(
            has_secrets=len(findings) > 0,
            findings=findings,
        )
