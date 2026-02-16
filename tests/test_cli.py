"""Tests for CLI."""

import pytest
from unittest.mock import patch
from src.cli import main


class TestCLI:
    """Test CLI functionality."""

    def test_scan_text_with_secret(self):
        """Should detect secrets in text."""
        with patch("sys.argv", ["cli", "--text", "AKIAIOSFODNN7EXAMPLE"]):
            result = main()
            assert result == 1

    def test_scan_text_clean(self):
        """Should return 0 for clean text."""
        with patch("sys.argv", ["cli", "--text", "hello world"]):
            result = main()
            assert result == 0

    def test_scan_file_with_secret(self, tmp_path):
        """Should detect secrets in file."""
        file = tmp_path / "test.txt"
        file.write_text("AKIAIOSFODNN7EXAMPLE")
        with patch("sys.argv", ["cli", "--file", str(file)]):
            result = main()
            assert result == 1

    def test_scan_file_clean(self, tmp_path):
        """Should return 0 for clean file."""
        file = tmp_path / "clean.txt"
        file.write_text("hello world")
        with patch("sys.argv", ["cli", "--file", str(file)]):
            result = main()
            assert result == 0

    def test_verbose_mode(self, tmp_path):
        """Should show findings in verbose mode."""
        file = tmp_path / "secret.txt"
        file.write_text("AKIAIOSFODNN7EXAMPLE")
        with patch("sys.argv", ["cli", "--file", str(file), "--verbose"]):
            result = main()
            assert result == 1

    def test_missing_input(self):
        """Should require --text or --file."""
        with patch("sys.argv", ["cli"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2
