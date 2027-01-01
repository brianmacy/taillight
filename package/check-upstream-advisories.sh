#!/bin/bash
# Fails when RustSec has an advisory for the smoltcp release that the fork's ts_smoltcp was copied from. cargo audit and
# cargo deny match advisories by crate name, and the copy has another name, so they never see one for smoltcp (#44).
# The release comes from ts_smoltcp's own description, "smoltcp X.Y.Z ...", so it is stated in the fork alone; a
# lockfile with only that release is then checked by cargo audit, against the database it has already fetched and with
# the exceptions in .cargo/audit.toml. Advisories that it counts as unsound or unmaintained fail too. CI runs it with
# every change and every week (.github/workflows/advisories.yml).
#
# Usage: package/check-upstream-advisories.sh [CARGO_AUDIT_OPTION...]
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

description=$(cargo metadata --format-version 1 --locked \
    | jq -r '.packages[] | select(.name == "ts_smoltcp") | .description')
if [[ -z "$description" ]]; then
    echo "ts_smoltcp is not among the dependencies: check what this script checks" >&2
    exit 1
fi
if ! [[ "$description" =~ ^smoltcp\ ([0-9]+\.[0-9]+\.[0-9]+)(\ |$) ]]; then
    echo "ts_smoltcp's description doesn't start with \"smoltcp X.Y.Z\": \"$description\"" >&2
    exit 1
fi
version="${BASH_REMATCH[1]}"

# In target, which isn't kept: the file is written again each time.
dir="$root/target/upstream-advisories"
mkdir -p "$dir"
cat >"$dir/Cargo.lock" <<EOF
version = 4

[[package]]
name = "smoltcp"
version = "$version"
source = "registry+https://github.com/rust-lang/crates.io-index"
EOF

echo "ts_smoltcp is smoltcp $version: its advisories"
# Without --deny, cargo audit exits 0 on advisories that it counts as warnings, "unsound" and "unmaintained" among them
# (#48); for the copy, which nothing else checks, those fail too.
cargo audit --no-fetch --deny unsound --deny unmaintained --file "$dir/Cargo.lock" "$@"
