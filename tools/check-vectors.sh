#!/usr/bin/env bash
# Checks that the scripts in this directory reproduce the committed test vectors: it runs every regen-*.sh in a copy
# and compares what they write with the files here. So a vector that somebody edited by hand, a generator that changed
# without its output, and a source that is no longer there are found.
#
# The sources are RFCs, which never change, and files of pinned commits. Exits 0 when every file is the same, 1 when
# one differs, is missing or comes from no script. Needs bash, git, curl, tar, unzip, python3 and pdftotext (the package
# poppler-utils), and the network.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
copy="$(mktemp -d)"
trap 'rm -rf "$copy"' EXIT

# Every committed vector file, and the directories that the scripts write into.
cd "$root"
mapfile -t committed < <(git ls-files --cached --others --exclude-standard '*/vectors/*.kt')
if [ "${#committed[@]}" -eq 0 ]; then
  echo "There are no vectors in */vectors/." >&2
  exit 1
fi
cp -R "$here" "$copy/tools"
for file in "${committed[@]}"; do
  mkdir -p "$copy/$(dirname "$file")"
done

for script in "$copy"/tools/regen-*.sh; do
  echo "== $(basename "$script")"
  bash "$script"
done

failed=0
cd "$copy"
mapfile -t generated < <(find . -path ./tools -prune -o -type f -print | sed 's|^\./||' | sort)
for file in "${generated[@]}"; do
  if ! diff -u --label "$file (committed)" --label "$file (generated)" "$root/$file" "$file"; then
    failed=1
  fi
done
for file in "${committed[@]}"; do
  if [ ! -e "$file" ]; then
    echo "$file is in a directory of generated vectors, and no script writes it." >&2
    failed=1
  fi
done
if [ "$failed" -ne 0 ]; then
  echo "The vectors are not what tools/regen-*.sh write. Fix the generator or the source it names, run the script and" \
    "commit what it writes." >&2
  exit 1
fi
echo "All ${#generated[@]} vector files are what tools/regen-*.sh write."
