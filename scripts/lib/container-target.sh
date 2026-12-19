# Shared helpers for scanning disposable container targets over the real SSH
# transport. Sourced by scripts/container-parity.sh and
# scripts/verdict-baseline.sh; not executable on its own.
#
# A target is the stock image plus the packages the SSH transport needs, with
# an ephemeral root key in authorized_keys. Nothing else is changed.

# ct_write_dockerfile DIR PKGMGR PACKAGES...
# Writes DIR/Dockerfile.PKGMGR, which installs PACKAGES on the image named by
# the BASE build argument. PKGMGR is dnf or apt. DIR must hold id.pub.
ct_write_dockerfile() {
  local dir="$1" pkg="$2"; shift 2
  local install
  case "$pkg" in
    dnf) install="dnf install -y $* >/dev/null 2>&1 && dnf clean all >/dev/null 2>&1" ;;
    apt) install="apt-get update >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $* >/dev/null 2>&1 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd" ;;
    *) echo "ct_write_dockerfile: unknown package manager '$pkg'" >&2; return 2 ;;
  esac
  cat >"$dir/Dockerfile.$pkg" <<EOF
ARG BASE
FROM \${BASE}
RUN $install
RUN ssh-keygen -A && mkdir -p /root/.ssh && chmod 700 /root/.ssh
COPY id.pub /root/.ssh/authorized_keys
RUN chmod 600 /root/.ssh/authorized_keys
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
EOF
}

# ct_ssh PORT KEY CMD...
# Runs CMD on the target at 127.0.0.1:PORT as root with KEY. Host keys are
# not recorded: every target is disposable and generates its own.
ct_ssh() {
  local port="$1" key="$2"; shift 2
  ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i "$key" -p "$port" \
      root@127.0.0.1 "$@"
}

# ct_wait_ssh KEY TRIES PORT...
# Waits up to TRIES seconds until every PORT accepts the key. Returns 1 on timeout.
ct_wait_ssh() {
  local key="$1" tries="$2"; shift 2
  local i ready port
  for i in $(seq 1 "$tries"); do
    ready=1
    for port in "$@"; do
      ct_ssh "$port" "$key" true 2>/dev/null || ready=0
    done
    [ "$ready" = 1 ] && return 0
    sleep 1
  done
  return 1
}

# ct_scan KENSA PORT KEY RULES JSON ERR [EXTRA_ARGS...]
# Runs `kensa check` against the target and writes its JSON output. The exit
# status is kensa's own. Failing rules do not make it non-zero; a non-zero
# status means the scan itself went wrong, so callers must not trust its JSON.
ct_scan() {
  local kensa="$1" port="$2" key="$3" rules="$4" json="$5" err="$6"; shift 6
  "$kensa" check -H 127.0.0.1 -P "$port" -u root -k "$key" \
    --no-strict-host-keys --rules-dir "$rules" "$@" \
    -o "json:$json" >/dev/null 2>"$err"
}
