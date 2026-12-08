#!/bin/bash
# Gate helper for the push-fatigue build: `chk.sh <check>`; run it with no argument for the list.
# The checks live in labchk.py (they drive the software phone, which is a Python library).
exec python3 "$(cd "$(dirname "$0")" && pwd)/labchk.py" "$@"
