#!/bin/sh
set -eu

case "$(uname -s)" in
  Linux) lagtrace_os=linux ;;
  Darwin) lagtrace_os=darwin ;;
  *) echo 'unsupported operating system' >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) lagtrace_arch=amd64 ;;
  arm64|aarch64) lagtrace_arch=arm64 ;;
  *) echo 'unsupported architecture' >&2; exit 1 ;;
esac

lagtrace_version=${LAGTRACE_VERSION:-}
lagtrace_release_root=${LAGTRACE_BASE_URL:-https://github.com/FinzyPHINZY/lagtrace/releases}
if [ -n "$lagtrace_version" ]; then
  lagtrace_tag=$lagtrace_version
  case "$lagtrace_tag" in v*) ;; *) lagtrace_tag=v$lagtrace_tag ;; esac
  lagtrace_base=${lagtrace_release_root%/}/download/$lagtrace_tag
else
  lagtrace_latest_url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "${lagtrace_release_root%/}/latest")
  lagtrace_number=$(printf '%s\n' "$lagtrace_latest_url" | sed -n 's#^.*/tag/v\([^/]*\)$#\1#p')
  if [ -z "$lagtrace_number" ]; then
    echo 'could not determine latest release version; set LAGTRACE_VERSION' >&2
    exit 1
  fi
  lagtrace_tag=v$lagtrace_number
  lagtrace_base=${lagtrace_release_root%/}/download/$lagtrace_tag
fi

lagtrace_tmp=$(mktemp -d)
trap 'rm -rf "$lagtrace_tmp"' EXIT HUP INT TERM
curl -fsSL "$lagtrace_base/checksums.txt" -o "$lagtrace_tmp/checksums.txt"

lagtrace_number=${lagtrace_tag#v}

lagtrace_archive=lagtrace_${lagtrace_number}_${lagtrace_os}_${lagtrace_arch}.tar.gz
curl -fsSL "$lagtrace_base/$lagtrace_archive" -o "$lagtrace_tmp/$lagtrace_archive"
lagtrace_expected=$(awk -v file="$lagtrace_archive" '$2 == file { print $1 }' "$lagtrace_tmp/checksums.txt")
if [ -z "$lagtrace_expected" ]; then
  echo 'checksum mismatch: archive missing from checksums.txt' >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  lagtrace_actual=$(sha256sum "$lagtrace_tmp/$lagtrace_archive" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  lagtrace_actual=$(shasum -a 256 "$lagtrace_tmp/$lagtrace_archive" | awk '{print $1}')
else
  echo 'sha256sum or shasum is required' >&2
  exit 1
fi
if [ "$lagtrace_actual" != "$lagtrace_expected" ]; then
  echo 'checksum mismatch' >&2
  exit 1
fi

lagtrace_dir=${LAGTRACE_INSTALL_DIR:-$HOME/.local/bin}
mkdir -p "$lagtrace_dir"
tar -xzf "$lagtrace_tmp/$lagtrace_archive" -C "$lagtrace_tmp" lagtrace
install -m 755 "$lagtrace_tmp/lagtrace" "$lagtrace_dir/lagtrace"
echo "Installed lagtrace $lagtrace_number to $lagtrace_dir/lagtrace"
case :$PATH: in
  *:"$lagtrace_dir":*) ;;
  *) echo "Add $lagtrace_dir to PATH" ;;
esac
