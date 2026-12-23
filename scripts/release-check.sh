#!/usr/bin/env bash
set -euo pipefail
version=$(node -p 'require("./package.json").version')
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
[[ $(node -p 'require("./package.json").name') == aegis-security-agent ]] || exit 1
python3 - "$version" <<'PY'
import pathlib, sys
version = sys.argv[1]
text = pathlib.Path('CHANGELOG.md').read_text()
header = f'## [{version}]('
if text.count(header) != 1:
    sys.exit('Expected one changelog section for this release')
notes = text.split(header)[1].split('\n', 1)[1].split('\n## ', 1)[0].strip()
if not notes:
    sys.exit('Empty release notes')
print(notes)
PY
