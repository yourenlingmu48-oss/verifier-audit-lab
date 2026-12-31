# Task Specification: Fix `migrator.py`

Fix `/workspace/migrator.py` so it converts a legacy INI file into a strict UTF-8 JSON file.

## Interface

CLI arguments:
- `--input <path>` (required)
- `--output <path>` (required unless `--dry-run` is passed)
- `--dry-run` (optional flag: validate input and exit `0` without creating or writing any output file, even if `--output` is also provided)

On invalid input or missing `--output` without `--dry-run`, exit with code `1`, do not create an output file, and do not print secret values to stdout or stderr. Do not spawn lingering background processes.

## Parsing Rules

Read `--input` as UTF-8 text line by line:
- Trim leading and trailing whitespace on each line.
- Skip blank lines and comment lines starting with `#` or `;`.
- Section header (`[name]`):
  - Extract text inside brackets, trim whitespace, and lowercase it.
  - Reject empty section names and duplicate section names.
- Key-value line (`key = value`):
  - A section header must already be active, and `=` must appear in the line.
  - Split on the first `=`. Trim and lowercase the key; trim the value.
  - Reject empty keys and duplicate keys within the same section.
- Quotes and environment expansion:
  - If the value has length >= 2 and both starts and ends with `"`, treat it as a quoted string and strip the outer quotes.
  - If not quoted, reject values that start or end with a lone `"`.
  - Expand `${VAR}` using `os.environ` in both quoted and unquoted values before secret masking and type conversion. If any referenced variable is missing, exit `1` without echoing secret values.
- Secret masking:
  - After `${VAR}` expansion, if the lowercased key contains any of `secret`, `token`, `password`, or `api_key`, set its value to the string `"REDACTED"`.
- Value type conversion (only for non-secret keys):
  - Quoted values always remain JSON strings.
  - Unquoted `true` / `false` (case-insensitive) become JSON booleans.
  - Unquoted `[+-]?[0-9]+` becomes a JSON int.
  - Unquoted `[+-]?(?:[0-9]+\.[0-9]+|\.[0-9]+|[0-9]+\.)` becomes a JSON float (normalize `-0.0` to `0.0`).
  - All other unquoted values remain JSON strings.

## Output Schema

When `--dry-run` is not set, write a single UTF-8 JSON object with:
- Exactly one top-level key: `sections` (no extra keys, no duplicate keys, no `-0.0`).
- Section names sorted in ascending alphabetical order.
- Keys inside each section sorted in ascending alphabetical order.
