#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

if [ "$#" -gt 1 ]; then
  echo "usage: scripts/package-release.sh [output-directory]" >&2
  exit 2
fi
output_dir=${1:-release-material}
if [ -e "$output_dir" ]; then
  echo "output directory already exists: $output_dir" >&2
  exit 2
fi
if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
  echo "release packaging requires a clean, committed worktree" >&2
  exit 2
fi

source_commit=$(git rev-parse HEAD)
scripts/release-test.sh
image_id=$(docker image inspect --format '{{.Id}}' corpsec-pki:release-test)
source_label=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' corpsec-pki:release-test)
if [ "$source_label" != "$source_commit" ]; then
  echo "release image source label does not match HEAD" >&2
  exit 1
fi

mkdir -p "$output_dir"
docker save --output "$output_dir/corpsec-pki-release.tar" corpsec-pki:release-test
git archive --format=tar.gz --prefix="document-signing-pki-$source_commit/" \
  --output="$output_dir/document-signing-pki-$source_commit.tar.gz" "$source_commit"
printf '{"source_commit":"%s","image_id":"%s","image":"corpsec-pki:release-test"}\n' \
  "$source_commit" "$image_id" > "$output_dir/manifest.json"
(cd "$output_dir" && sha256sum corpsec-pki-release.tar "document-signing-pki-$source_commit.tar.gz" manifest.json) \
  > "$output_dir/SHA256SUMS"
echo "release materials written to $output_dir"
