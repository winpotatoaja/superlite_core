#!/bin/sh
# Update Passwall-SSH runtime files from the experiment/ssh-window-2mib branch.
# /etc/config is deliberately excluded so router settings remain untouched.

REPO="winpotatoaja/superlite_core"
BRANCH="experiment/ssh-window-2mib"
BRANCH_QUERY="experiment%2Fssh-window-2mib"
FILES_PREFIX="package/passwall-ssh/files"
API_BASE="https://api.github.com/repos/$REPO"
RAW_BASE="https://raw.githubusercontent.com/$REPO/$BRANCH"

log() {
    printf '[Passwall-SSH updater] %s\n' "$*"
}

fail() {
    printf '[Passwall-SSH updater] ERROR: %s\n' "$*" >&2
    exit 1
}

[ "$(id -u 2>/dev/null)" = "0" ] || fail "Run this script as root."
command -v jsonfilter >/dev/null 2>&1 || fail "jsonfilter is missing. It is normally available on OpenWrt."

if command -v curl >/dev/null 2>&1; then
    FETCH_TOOL="curl"
elif command -v wget >/dev/null 2>&1; then
    FETCH_TOOL="wget"
else
    fail "Neither curl nor wget is installed."
fi

fetch_to() {
    local _url _output
    _url="$1"
    _output="$2"

    case "$FETCH_TOOL" in
        curl)
            curl -fLsS --retry 2 --connect-timeout 15 --max-time 120 \
                -H 'Accept: application/vnd.github+json' \
                -H 'User-Agent: Passwall-SSH-Updater' \
                "$_url" -o "$_output"
            ;;
        wget)
            wget -q -O "$_output" "$_url"
            ;;
    esac
}

TMP_DIR="$(mktemp -d /tmp/passwall-ssh-update.XXXXXX)" || fail "Cannot create a temporary directory."
cleanup() {
    [ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR"
}
trap cleanup EXIT

DOWNLOAD_DIR="$TMP_DIR/download"
MANIFEST="$TMP_DIR/manifest.txt"
: > "$MANIFEST"
mkdir -p "$DOWNLOAD_DIR" || fail "Cannot prepare the temporary download directory."

LIST_ID=0

download_file() {
    local _repo_path _relative_path _destination
    _repo_path="$1"
    _relative_path="${_repo_path#"$FILES_PREFIX"/}"

    case "$_relative_path" in
        usr/*|etc/*) ;;
        *) return 0 ;;
    esac

    # Never download or install router UCI configuration from the repository.
    case "$_relative_path" in
        etc/config|etc/config/*) return 0 ;;
    esac

    case "$_relative_path" in
        *..*|/*) fail "Unsafe repository path: $_relative_path" ;;
    esac

    if grep -Fxq "$_relative_path" "$MANIFEST" 2>/dev/null; then
        return 0
    fi

    _destination="$DOWNLOAD_DIR/$_relative_path"
    mkdir -p "$(dirname "$_destination")" || fail "Cannot create temporary path for $_relative_path"

    log "Downloading $_relative_path"
    fetch_to "$RAW_BASE/$_repo_path" "$_destination" || fail "Download failed: $_relative_path"
    [ -f "$_destination" ] || fail "Downloaded file is missing: $_relative_path"
    printf '%s\n' "$_relative_path" >> "$MANIFEST" || fail "Cannot write the download manifest."
}

download_directory() {
    local _directory_path _json _paths _types _url _path_count _type_count _index _entry_path _entry_type
    _directory_path="$1"
    LIST_ID=$((LIST_ID + 1))

    _json="$TMP_DIR/list-$LIST_ID.json"
    _paths="$TMP_DIR/list-$LIST_ID.paths"
    _types="$TMP_DIR/list-$LIST_ID.types"

    _url="$API_BASE/contents/$_directory_path?ref=$BRANCH_QUERY"
    fetch_to "$_url" "$_json" || fail "Cannot list GitHub directory: $_directory_path"

    jsonfilter -q -i "$_json" -e '@[*].path' > "$_paths" || fail "Cannot parse paths in $_directory_path"
    jsonfilter -q -i "$_json" -e '@[*].type' > "$_types" || fail "Cannot parse entry types in $_directory_path"

    _path_count="$(wc -l < "$_paths" | tr -d ' ')"
    _type_count="$(wc -l < "$_types" | tr -d ' ')"
    [ "$_path_count" = "$_type_count" ] || fail "GitHub directory response is incomplete: $_directory_path"

    _index=1
    while [ "$_index" -le "$_path_count" ]; do
        _entry_path="$(sed -n "${_index}p" "$_paths")"
        _entry_type="$(sed -n "${_index}p" "$_types")"
        _index=$((_index + 1))

        [ -n "$_entry_path" ] || continue

        case "$_entry_path" in
            "$FILES_PREFIX/usr"|"$FILES_PREFIX/usr/"*|"$FILES_PREFIX/etc"|"$FILES_PREFIX/etc/"*) ;;
            *) continue ;;
        esac

        case "$_entry_path" in
            "$FILES_PREFIX/etc/config"|"$FILES_PREFIX/etc/config/"*)
                log "Skipping configuration path: ${_entry_path#"$FILES_PREFIX"/}"
                continue
                ;;
        esac

        case "$_entry_type" in
            dir)
                download_directory "$_entry_path"
                ;;
            file)
                download_file "$_entry_path"
                ;;
            *)
                ;;
        esac
    done
}

log "Reading usr/ and etc/ from $REPO ($BRANCH)"
download_directory "$FILES_PREFIX"

FILE_COUNT="$(wc -l < "$MANIFEST" | tr -d ' ')"
[ -n "$FILE_COUNT" ] && [ "$FILE_COUNT" -gt 0 ] || fail "No runtime files were found; nothing will be changed."
if grep -Eq '^etc/config(/|$)' "$MANIFEST"; then
    fail "Safety check failed: an etc/config path entered the manifest. Nothing has been installed."
fi

log "Downloaded $FILE_COUNT file(s). The following files will be overwritten or added:"
while IFS= read -r _relative_path; do
    printf '  /%s\n' "$_relative_path"
done < "$MANIFEST"

printf 'Continue and overwrite these files? [y/N] '
IFS= read -r ANSWER || ANSWER=""
case "$ANSWER" in
    y|Y|yes|YES|Yes) ;;
    *)
        log "Cancelled. Router files were not changed."
        exit 0
        ;;
esac

STAMP="$(date '+%Y%m%d-%H%M%S')"
BACKUP_DIR="/root/passwall-ssh-files-backup-$STAMP"
if ! mkdir "$BACKUP_DIR" 2>/dev/null; then
    BACKUP_DIR="${BACKUP_DIR}-$$"
    mkdir "$BACKUP_DIR" || fail "Cannot create backup directory under /root."
fi

log "Backing up existing files to $BACKUP_DIR"
while IFS= read -r _relative_path; do
    _target="/$_relative_path"
    if [ -e "$_target" ] || [ -L "$_target" ]; then
        _backup="$BACKUP_DIR/$_relative_path"
        mkdir -p "$(dirname "$_backup")" || fail "Cannot create backup path for $_relative_path"
        cp -a "$_target" "$_backup" || fail "Cannot back up $_target; no files have been overwritten yet."
    fi
done < "$MANIFEST"

log "Installing files"
while IFS= read -r _relative_path; do
    _source="$DOWNLOAD_DIR/$_relative_path"
    _target="/$_relative_path"
    _temporary="${_target}.pw-update.$$"

    mkdir -p "$(dirname "$_target")" || fail "Cannot create target directory for $_relative_path"
    cp "$_source" "$_temporary" || fail "Cannot stage $_relative_path"

    case "$_relative_path" in
        usr/share/passwall-ssh/*.sh|etc/init.d/passwall-ssh|usr/bin/*)
            chmod 0755 "$_temporary" || fail "Cannot set executable permission on $_relative_path"
            ;;
        *)
            chmod 0644 "$_temporary" || fail "Cannot set file permission on $_relative_path"
            ;;
    esac

    mv -f "$_temporary" "$_target" || fail "Cannot replace $_target"
done < "$MANIFEST"

log "Update completed: $FILE_COUNT file(s) installed."
log "Backup of previous files: $BACKUP_DIR"
log "No file under /etc/config was downloaded or changed."
log "The Passwall-SSH service was not restarted. Restart it manually when convenient."
exit 0
