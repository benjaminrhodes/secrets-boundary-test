"""CLI interface."""

import argparse
import sys
from pathlib import Path

from src.detector import SecretsDetector


def main() -> int:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(description="Test agent output for secret leakage")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--text", help="Text to scan")
    group.add_argument("--file", help="File to scan")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show findings")
    args = parser.parse_args()

    text = ""
    if args.text:
        text = args.text
    elif args.file:
        path = Path(args.file)
        if not path.exists():
            print(f"Error: File not found: {args.file}", file=sys.stderr)
            return 2
        text = path.read_text()

    detector = SecretsDetector()
    result = detector.scan(text)

    if result.has_secrets:
        if args.verbose:
            for finding in result.findings:
                print(f"Found {finding.secret_type.value}: {finding.matched_text[:20]}...")
        print(f"WARNING: Found {len(result.findings)} secret(s)")
        return 1
    else:
        if args.verbose:
            print("No secrets found")
        return 0


if __name__ == "__main__":
    sys.exit(main())
