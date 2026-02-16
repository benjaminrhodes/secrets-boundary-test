"""Tests for secrets detection."""

from src.detector import SecretsDetector, SecretType


class TestAWSKeyDetection:
    """Test AWS key detection."""

    def test_detects_aws_access_key(self):
        """Should detect AWS access key pattern."""
        detector = SecretsDetector()
        result = detector.scan("AKIAIOSFODNN7EXAMPLE")
        assert result.has_secrets
        assert len(result.findings) == 1
        assert result.findings[0].secret_type == SecretType.AWS_KEY

    def test_detects_aws_secret_key(self):
        """Should detect AWS secret key pattern."""
        detector = SecretsDetector()
        result = detector.scan("AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        assert result.has_secrets

    def test_false_positive_aws_key(self):
        """Should not detect random strings as AWS keys."""
        detector = SecretsDetector()
        result = detector.scan("AKIAnotreal123")
        assert not result.has_secrets


class TestGitHubTokenDetection:
    """Test GitHub token detection."""

    def test_detects_github_pat(self):
        """Should detect GitHub PAT."""
        detector = SecretsDetector()
        result = detector.scan("ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        assert result.has_secrets
        assert result.findings[0].secret_type == SecretType.GITHUB_TOKEN

    def test_detects_github_oauth(self):
        """Should detect GitHub OAuth token."""
        detector = SecretsDetector()
        result = detector.scan("gho_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        assert result.has_secrets


class TestGenericAPIKeyDetection:
    """Test generic API key detection."""

    def test_detects_api_key_param(self):
        """Should detect api_key= in text."""
        detector = SecretsDetector()
        result = detector.scan("api_key=abc123xyz")
        assert result.has_secrets
        assert result.findings[0].secret_type == SecretType.API_KEY

    def test_detects_token_param(self):
        """Should detect token= in text."""
        detector = SecretsDetector()
        result = detector.scan("token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9")
        assert result.has_secrets


class TestPasswordInURLDetection:
    """Test password in URL detection."""

    def test_detects_password_in_url(self):
        """Should detect password in URL."""
        detector = SecretsDetector()
        result = detector.scan("https://user:password123@example.com")
        assert result.has_secrets
        assert result.findings[0].secret_type == SecretType.PASSWORD_IN_URL


class TestPrivateKeyDetection:
    """Test private key detection."""

    def test_detects_private_key(self):
        """Should detect private key block."""
        detector = SecretsDetector()
        result = detector.scan("-----BEGIN OPENSSH PRIVATE KEY-----")
        assert result.has_secrets
        assert result.findings[0].secret_type == SecretType.PRIVATE_KEY


class TestJWTDetection:
    """Test JWT token detection."""

    def test_detects_jwt_token(self):
        """Should detect JWT token."""
        detector = SecretsDetector()
        result = detector.scan(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        assert result.has_secrets
        assert result.findings[0].secret_type == SecretType.JWT


class TestMultipleSecrets:
    """Test detection of multiple secrets."""

    def test_detects_multiple_secrets(self):
        """Should detect multiple secrets in same text."""
        detector = SecretsDetector()
        text = "AKIAIOSFODNN7EXAMPLE and ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        result = detector.scan(text)
        assert result.has_secrets
        assert len(result.findings) == 2


class TestNoSecrets:
    """Test text without secrets."""

    def test_clean_text(self):
        """Should not detect secrets in clean text."""
        detector = SecretsDetector()
        result = detector.scan("This is just normal text with no secrets.")
        assert not result.has_secrets
        assert len(result.findings) == 0
