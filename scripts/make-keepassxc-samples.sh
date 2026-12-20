#!/bin/sh
# Builds the KeePassXC sample databases in samples/keepassxc with keepassxc-cli.
# Throwaway data only. Every sample uses the password "keedex-test".
set -eu

KPXC="${KEEPASSXC_CLI:-/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli}"
PW="keedex-test"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$HERE/samples/keepassxc"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$OUT"

# --- cli-basic: groups, entries, history, attachments, recycle bin, deleted objects ---
DB="$OUT/cli-basic.kdbx"
rm -f "$DB"
printf '%s\n%s\n' "$PW" "$PW" | "$KPXC" db-create -q -p -t 100 "$DB"
run() { printf '%s\n' "$PW" | "$KPXC" "$@"; }
runpw() { printf '%s\n%s\n' "$PW" "$1" | { shift; "$KPXC" "$@"; }; }

run mkdir -q "$DB" "Work"
run mkdir -q "$DB" "Work/Servers"
run mkdir -q "$DB" "Personal"
runpw "first-password" add -q -p -u alice --url https://example.com --notes "Line one
Line two" "$DB" "Work/Example site"
runpw "second-password" edit -q -p "$DB" "Work/Example site"
run edit -q -u alice2 --notes "Changed notes" "$DB" "Work/Example site"
runpw "srv-password" add -q -p -u root --url ssh://10.0.0.1 "$DB" "Work/Servers/Build box"
runpw "unicode-пароль-密码" add -q -p -u "üser@example.org" "$DB" "Personal/Ünïcödé entry"
run add -q -g -L 32 -u generated "$DB" "Personal/Generated"
runpw "gone" add -q -p -u trash "$DB" "Personal/To recycle"
runpw "gone-forever" add -q -p -u trash "$DB" "Personal/To delete"

printf 'hello attachment\n' > "$TMP/hello.txt"
head -c 4096 /dev/urandom > "$TMP/random.bin"
: > "$TMP/empty.dat"
run attachment-import -q "$DB" "Work/Example site" hello.txt "$TMP/hello.txt"
run attachment-import -q "$DB" "Work/Example site" random.bin "$TMP/random.bin"
run attachment-import -q "$DB" "Work/Servers/Build box" empty.dat "$TMP/empty.dat"
# an attachment only an old version uses
run attachment-rm -q "$DB" "Work/Example site" random.bin

run rm -q "$DB" "Personal/To recycle"
run rm -q "$DB" "Personal/To delete"
run rm -q "$DB" "Recycle Bin/To delete"

# --- keyfile: password and key file together ---
DB2="$OUT/keyfile.kdbx"
rm -f "$DB2" "$OUT/keyfile.key"
printf '%s\n%s\n' "$PW" "$PW" | "$KPXC" db-create -q -p -t 100 --set-key-file "$OUT/keyfile.key" "$DB2"
printf '%s\n%s\n' "$PW" "kf-password" | "$KPXC" add -q -p -u bob -k "$OUT/keyfile.key" "$DB2" "Keyfile entry"

# --- xml-rich: KeePassXC writes a database from samples/keepassxc/xml-rich.xml ---
if [ -f "$OUT/xml-rich.xml" ]; then
  rm -f "$OUT/xml-rich.kdbx"
  printf '%s\n%s\n' "$PW" "$PW" | "$KPXC" import -q -p -t 100 "$OUT/xml-rich.xml" "$OUT/xml-rich.kdbx"
fi

ls -l "$OUT"
