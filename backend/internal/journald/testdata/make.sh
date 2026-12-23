#!/bin/sh
# Runs inside a Debian container: builds the journal files from /w/export.bin.
set -e
apt-get update -qq >/dev/null && apt-get install -y -qq systemd-journal-remote >/dev/null 2>&1
R=/usr/lib/systemd/systemd-journal-remote
journalctl --version | head -1
cd /w && rm -rf out && mkdir out
$R -o out/zstd-compact.journal --split-mode=none export.bin
SYSTEMD_JOURNAL_COMPACT=0 $R -o out/zstd-regular.journal --split-mode=none export.bin
SYSTEMD_JOURNAL_COMPRESS=LZ4 $R -o out/lz4-compact.journal --split-mode=none export.bin
SYSTEMD_JOURNAL_COMPRESS=LZ4 SYSTEMD_JOURNAL_COMPACT=0 SYSTEMD_JOURNAL_KEYED_HASH=0 $R -o out/lz4-regular.journal --split-mode=none export.bin
SYSTEMD_JOURNAL_COMPRESS=XZ $R -o out/xz-compact.journal --split-mode=none export.bin
$R --compress=no -o out/plain-compact.journal --split-mode=none export.bin
for f in out/*.journal; do
  journalctl --file "$f" -o json --all > "$f.json"
  echo "$f: $(wc -l < "$f.json") entries, $(journalctl --file "$f" --header | grep -i -E 'incompatible' | tr -s ' ')"
  gzip -9 -k "$f"
done
chmod -R a+rwX out
