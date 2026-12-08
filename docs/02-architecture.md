# Architecture

## Components & Trust Boundaries
- CLI & Parser (src/securelog/__main__.py, src/securelog/parser.py): Validates CSV logs and isolates malformed rows in ParseError.
