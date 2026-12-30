#!/usr/bin/env bash
# Rebuild images and recreate (and thereby restart) every configured profile.
# Continues past failing profiles and exits nonzero if any failed.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
PROFILE_DIR=${PROFILE_DIR:-$HOME/.config/t3-sandbox/profiles}

shopt -s nullglob
profiles=()
for file in "$PROFILE_DIR"/*.yaml; do
    name=$(basename -- "$file" .yaml)
    # Same rule as validate_profile_name; skips hidden temp files.
    [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] && profiles+=("$name")
done
if [ ${#profiles[@]} -eq 0 ]; then
    echo "No profiles found in $PROFILE_DIR" >&2
    exit 1
fi

failed=()
for name in "${profiles[@]}"; do
    echo "==> [$name] rebuild"
    if ! PROFILE=$name bash "$ROOT/scripts/sandbox.sh" rebuild; then
        failed+=("$name (rebuild)")
        continue
    fi
    echo "==> [$name] recreate"
    PROFILE=$name bash "$ROOT/scripts/sandbox.sh" recreate || failed+=("$name (recreate)")
done

echo
echo "Processed: ${profiles[*]}"
if [ ${#failed[@]} -gt 0 ]; then
    printf 'Failed: %s\n' "${failed[@]}" >&2
    exit 1
fi
echo 'All profiles rebuilt and recreated.'
