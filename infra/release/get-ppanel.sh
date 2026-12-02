#!/usr/bin/env bash
# pPanel one-line Center installer (0.9.0-rc.3). Download, verify, unpack, then run the bundle's install.sh.
#
#   curl -fsSLO https://github.com/pepcompat/p-panel/releases/download/v<version>/get-ppanel.sh \
#     && sudo bash get-ppanel.sh --domain panel.example.com [--tls ops@example.com] [--with-mcp] [--install-docker]
#
# The script is downloaded and then run (never `curl | bash`), so it can be read first. It installs the release it
# was published with (stamped by scripts/release/build.sh), or --version. Steps:
#   1. checks root, Linux amd64/arm64, sha256sum, tar, openssl, awk (and curl unless --from-dir);
#   2. Docker Engine ≥ 24 + Compose v2 ≥ 2.20 must be present; with --install-docker it installs Ubuntu's own
#      packages (docker.io, docker-compose-v2) on Ubuntu 22.04/24.04 (no third-party script);
#   3. downloads ppanel-center-<v>.tar.gz + SHA256SUMS (+ SHA256SUMS.sig) over HTTPS and verifies the checksum
#      (mandatory) and the ed25519 signature (when the release is signed or --pubkey is given);
#   4. unpacks to /opt/ppanel-installer/ppanel-center-<v> (kept: upgrade.sh/rollback.sh live there too);
#   5. runs `install.sh` with every option this script does not know (docs/INSTALL.md §5), e.g. --domain, --tls,
#      --gateway-host, --gateway-bind, --with-mcp, --dir, --no-start.
#
# Options of this script:
#   --version V           release to install (default: the release this script came from)
#   --download-base URL   https:// base holding the release files (mirror); default the GitHub release of V
#   --from-dir DIR        use ppanel-center-<v>.tar.gz + SHA256SUMS[.sig] from DIR (offline)
#   --pubkey FILE         release public key (PEM) to verify SHA256SUMS.sig with (default: embedded key, if any)
#   --install-docker      install Docker Engine + Compose v2 from the Ubuntu archive when missing
#   --workdir DIR         where the bundle is unpacked (default /opt/ppanel-installer)
#   --dry-run             download, verify and unpack into a temp dir, print the install.sh command; installs nothing
#   -h | --help
set -euo pipefail
umask 022

# Filled in by scripts/release/build.sh: the release version and (signed releases) the public key (PEM).
GET_VERSION=''
EMBEDDED_PUBKEY=''

REPO_RELEASES="https://github.com/pepcompat/p-panel/releases"
MIN_DOCKER=24
MIN_COMPOSE="2.20"

VERSION=""
BASE=""
FROM_DIR=""
PUBKEY=""
INSTALL_DOCKER=0
WORKDIR=/opt/ppanel-installer
DRY_RUN=0
FORWARD=()

log() { printf '[get-ppanel] %s\n' "$*" >&2; }
die() {
  printf '[get-ppanel] ERROR: %s\n' "$*" >&2
  exit 1
}
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --download-base) BASE="${2:?--download-base needs a value}"; shift 2 ;;
    --from-dir) FROM_DIR="${2:?--from-dir needs a value}"; shift 2 ;;
    --pubkey) PUBKEY="${2:?--pubkey needs a value}"; shift 2 ;;
    --install-docker) INSTALL_DOCKER=1; shift ;;
    --workdir) WORKDIR="${2:?--workdir needs a value}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) usage; exit 0 ;;
    --) shift; FORWARD+=("$@"); break ;;
    *) FORWARD+=("$1"); shift ;;
  esac
done

VERSION="${VERSION#v}"
[ -n "$VERSION" ] || VERSION="$GET_VERSION"
[ -n "$VERSION" ] || die "no version: this copy of get-ppanel.sh is not stamped by a release; pass --version"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "invalid --version $VERSION (SemVer)"
TARBALL="ppanel-center-$VERSION.tar.gz"

# ---------------------------------------------------------------- prerequisites
[ "$(uname -s)" = Linux ] || die "the Center installs on Linux only"
case "$(uname -m)" in
  x86_64 | amd64 | aarch64 | arm64) ;;
  *) die "unsupported architecture $(uname -m) (linux amd64/arm64 only)" ;;
esac
if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then die "run as root (sudo bash get-ppanel.sh …)"; fi
for c in sha256sum tar openssl awk; do command -v "$c" >/dev/null 2>&1 || die "missing prerequisite: $c"; done

version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }
docker_ok() {
  command -v docker >/dev/null 2>&1 || return 1
  local d c
  d="$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)"
  c="$(docker compose version --short 2>/dev/null || true)"
  [ -n "$d" ] && [ -n "$c" ] && version_ge "${d%%[!0-9.]*}" "$MIN_DOCKER" && version_ge "${c#v}" "$MIN_COMPOSE"
}
install_docker() {
  local id="" ver=""
  # shellcheck disable=SC1091
  [ -r /etc/os-release ] && { id="$(. /etc/os-release && echo "${ID:-}")"; ver="$(. /etc/os-release && echo "${VERSION_ID:-}")"; }
  case "$id:$ver" in
    ubuntu:22.04 | ubuntu:24.04) ;;
    *) die "--install-docker supports Ubuntu 22.04/24.04 only (found ${id:-unknown} ${ver:-}); install Docker Engine ≥ $MIN_DOCKER + Compose v2 ≥ $MIN_COMPOSE yourself (https://docs.docker.com/engine/install/) and re-run" ;;
  esac
  log "installing docker.io + docker-compose-v2 from the Ubuntu archive"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose-v2 >/dev/null
  systemctl enable --now docker >/dev/null 2>&1 || true
}
if [ "$DRY_RUN" -eq 0 ] && ! docker_ok; then
  if [ "$INSTALL_DOCKER" -eq 1 ]; then
    install_docker
    docker_ok || die "Docker Engine ≥ $MIN_DOCKER + Compose ≥ $MIN_COMPOSE still not available after --install-docker"
  else
    die "Docker Engine ≥ $MIN_DOCKER and the Compose v2 plugin ≥ $MIN_COMPOSE are required (add --install-docker on Ubuntu 22.04/24.04)"
  fi
fi

# ---------------------------------------------------------------- fetch
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"
if [ -n "$FROM_DIR" ]; then
  if [ ! -f "$FROM_DIR/$TARBALL" ] || [ ! -f "$FROM_DIR/SHA256SUMS" ]; then
    die "$FROM_DIR must contain $TARBALL and SHA256SUMS"
  fi
  cp "$FROM_DIR/$TARBALL" "$FROM_DIR/SHA256SUMS" "$work/"
  [ -f "$FROM_DIR/SHA256SUMS.sig" ] && cp "$FROM_DIR/SHA256SUMS.sig" "$work/"
  log "using $TARBALL from $FROM_DIR"
else
  command -v curl >/dev/null 2>&1 || die "missing prerequisite: curl"
  [ -n "$BASE" ] || BASE="$REPO_RELEASES/download/v$VERSION"
  BASE="${BASE%/}"
  case "$BASE" in https://*) ;; *) die "--download-base must be https://" ;; esac
  for f in "$TARBALL" SHA256SUMS; do
    curl -fsSL --proto '=https' --tlsv1.2 -o "$work/$f" "$BASE/$f" || die "download failed: $BASE/$f"
  done
  curl -fsSL --proto '=https' --tlsv1.2 -o "$work/SHA256SUMS.sig" "$BASE/SHA256SUMS.sig" 2>/dev/null || rm -f "$work/SHA256SUMS.sig"
  log "downloaded $TARBALL from $BASE"
fi

# ---------------------------------------------------------------- verify (checksum mandatory, signature when a key is known)
if [ -z "$PUBKEY" ] && [ -n "$EMBEDDED_PUBKEY" ]; then
  printf '%s\n' "$EMBEDDED_PUBKEY" >"$work/release.pub"
  PUBKEY="$work/release.pub"
fi
if [ -n "$PUBKEY" ]; then
  [ -f "$work/SHA256SUMS.sig" ] || die "a release public key is configured but SHA256SUMS.sig is missing"
  openssl pkeyutl -verify -pubin -inkey "$PUBKEY" -rawin -in "$work/SHA256SUMS" -sigfile "$work/SHA256SUMS.sig" >/dev/null 2>&1 ||
    die "SIGNATURE VERIFICATION FAILED for SHA256SUMS — do not install"
  log "signature OK (ed25519, SHA256SUMS)"
else
  log "WARNING: unsigned release — checksum verified, signature NOT verified (compare SHA256SUMS over a trusted channel)"
fi
line="$(awk -v n="$TARBALL" '$2 == n || $2 == "*" n { print; exit }' "$work/SHA256SUMS")"
[ -n "$line" ] || die "$TARBALL is not listed in SHA256SUMS"
(cd "$work" && printf '%s\n' "$line" | sha256sum -c --quiet -) || die "CHECKSUM MISMATCH for $TARBALL — do not install"
log "checksum OK ($TARBALL)"

# ---------------------------------------------------------------- unpack (no absolute paths, no "..", one top dir)
top="ppanel-center-$VERSION"
if tar -tzf "$work/$TARBALL" | awk -v t="$top" '$0 !~ "^" t "(/|$)" || $0 ~ /(^|\/)\.\.(\/|$)/ { bad=1 } END { exit !bad }'; then
  die "$TARBALL has entries outside $top/ — refusing to unpack"
fi
WORKDIR_REAL="$WORKDIR"
if [ "$DRY_RUN" -eq 1 ]; then WORKDIR="$work/unpacked"; fi # --dry-run changes nothing outside a temp dir
mkdir -p "$WORKDIR"
chmod 0750 "$WORKDIR"
dest="$WORKDIR/$top"
rm -rf "$dest.new"
mkdir -p "$dest.new"
tar -xzf "$work/$TARBALL" -C "$dest.new" --strip-components=1 --no-same-owner
if [ ! -f "$dest.new/install.sh" ] || [ "$(cat "$dest.new/VERSION" 2>/dev/null)" != "$VERSION" ]; then
  die "$TARBALL does not look like the pPanel $VERSION Center bundle"
fi
rm -rf "$dest"
mv "$dest.new" "$dest"
cp "$work/SHA256SUMS" "$dest/SHA256SUMS"
log "bundle unpacked to $dest"

# ---------------------------------------------------------------- hand over to install.sh
if [ "$DRY_RUN" -eq 1 ]; then
  log "dry run: verified and unpacked to a temporary directory (removed on exit); nothing installed"
  printf 'would run: bash %q' "$WORKDIR_REAL/$top/install.sh"
  [ ${#FORWARD[@]} -eq 0 ] || printf ' %q' "${FORWARD[@]}"
  printf '\n'
  exit 0
fi
log "running install.sh ${FORWARD[*]:-}"
cd "$dest"
exec bash ./install.sh "${FORWARD[@]}"
