#!/bin/bash
# Try a whole update from this Mac instead of GitHub: checking, downloading, checking the signatures, replacing the app,
# starting it again and replacing the tunnel. Nothing listens anywhere: Taillight reads the files with curl.
# Usage: test-update.sh DMG FOLDER
#   DMG     a notarized Taillight-VERSION-BUILD.dmg, newer than the installed Taillight, as build.sh --release makes it
#   FOLDER  a new folder for the copy, which stands in for GitHub
# Then run:  Taillight update check, and Taillight update install, or use Settings > Updates.
# Remove the file it names at the end afterwards: until then Taillight does not ask GitHub.
set -euo pipefail
DMG=$1
FOLDER=$2
TRIAL="$HOME/Library/Application Support/Taillight/updates.yaml"
NAME=$(basename "$DMG")
[[ $NAME =~ ^Taillight-([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+\.dmg$ ]] || { echo "$DMG is not named like Taillight-1.2.3-456.dmg" >&2; exit 1; }
VERSION=${BASH_REMATCH[1]}
[[ ! -e $FOLDER ]] || { echo "$FOLDER exists already" >&2; exit 1; }
[[ ! -e $TRIAL ]] || { echo "$TRIAL exists already" >&2; exit 1; }
mkdir -p "$FOLDER/v$VERSION"
FOLDER=$(cd "$FOLDER" && pwd)
[[ $FOLDER != *[\ \"\\%]* ]] || { echo "The folder's path must have no space, quote or percent sign: it becomes an address" >&2; exit 1; }
cp "$DMG" "$FOLDER/v$VERSION/$NAME"
SHA=$(shasum -a 256 "$DMG" | cut -d ' ' -f 1)
SIZE=$(stat -f %z "$DMG")
# The parts of GitHub's answer that Taillight reads.
cat > "$FOLDER/latest.json" <<JSON
{
  "tag_name": "v$VERSION",
  "draft": false,
  "prerelease": false,
  "assets": [
    {
      "name": "$NAME",
      "state": "uploaded",
      "size": $SIZE,
      "digest": "sha256:$SHA",
      "browser_download_url": "file://$FOLDER/v$VERSION/$NAME"
    }
  ]
}
JSON
cat > "$TRIAL" <<YAML
latest: file://$FOLDER/latest.json
downloads: file://$FOLDER/
YAML
echo "Taillight now finds $NAME as the latest release. Afterwards remove \"$TRIAL\""
