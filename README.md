# Secrets Boundary Tests

Test agent output for secret leakage

## Features

- Detect AWS keys (AKIA...)
- Detect GitHub tokens (ghp_, gho_, etc.)
- Detect generic API keys (api_key=, token=)
- Detect passwords in URLs
- Detect private keys (-----BEGIN ... KEY-----)
- Detect JWT tokens
- CLI interface

## Usage

```bash
# Scan text directly
python -m src.cli --text "AKIAIOSFODNN7EXAMPLE"

# Scan a file
python -m src.cli --file response.txt

# Verbose mode
python -m src.cli --text "your text" --verbose
```

## Testing

```bash
pytest tests/ -v
```

## Security

- Uses synthetic/test data only
- No real credentials or production systems

## License

MIT
