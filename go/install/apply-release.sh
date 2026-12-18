#!/bin/sh
# Invoked from the project root with server-validated release metadata.
set -eu
umask 077
component=$1
tag=$2
root=$PWD
status="$root/.update-status"
work=""
new=""
phase=failed
publish() {
  printf '%s %s %s %s\n' "$$" "$component" "$tag" "$1" > "$status.$$"
  mv -f "$status.$$" "$status"
}
finish() {
  [ -z "$new" ] || rm -f "$new"
  [ -z "$work" ] || rm -rf "$work"
  publish "$phase"
}
trap finish EXIT
trap 'exit 1' INT TERM
publish running
work=$(mktemp -d /opt/tmp/kvpn-update.XXXXXXXX)
fetch() {
  phase=download
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 20 --max-time 180 "$base/$1" -o "$work/$1"
  else
    wget -T 60 -t 2 -O "$work/$1" "$base/$1"
  fi
  phase=checksum
  echo "$2  $work/$1" | sha256sum -c -
  phase=failed
}
case "$component" in
  panel)
    base="https://github.com/Phaum/keenetic-vpn-panel/releases/download/$tag"
    fetch "$3" "$4"
    fetch "$5" "$6"
    cp "$root/go/install/install.sh" "$work/install.sh"
    # The installer replaces go/ while running. Run from a private copy.
    umask 022
    LOCAL_SOURCE="$work/$3" LOCAL_BINARY="$work/$5" /bin/sh "$work/install.sh"
    umask 077
    ;;
  cli)
    base="https://github.com/AdguardTeam/AdGuardVPNCLI/releases/download/$tag"
    fetch "$3" "$4"
    mkdir "$work/files"
    tar -xzf "$work/$3" -C "$work/files"
    bin=$(find "$work/files" -type f -name adguardvpn-cli | head -n 1)
    test -n "$bin"
    target=/opt/adguardvpn_cli/adguardvpn-cli
    new=$(mktemp "$target.XXXXXXXX")
    cp "$bin" "$new"
    chmod 0755 "$new"
    expected=${tag%-release}
    test "$("$new" --version | awk '/^AdGuard VPN CLI v/ {print $NF}')" = "$expected"
    state=$("$target" status)
    case "$state" in *'Disconnected'*|*'disconnected'*|*'not connected'*|*'Not connected'*) ;; *) phase=connected; exit 1 ;; esac
    mv -f "$new" "$target"
    new=""
    ;;
  *) exit 1 ;;
esac
phase=done
