#!/bin/bash
#
# Legendary GRE Tunnel Manager  (v1.5.0)
# IRAN <-> FOREIGN GRE tunnels with REAL CLIENT IP preservation.
#
# Copyright (C) 2026 Legendary
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Design notes:
#   * Several tunnels per server. One foreign server can terminate tunnels
#     from many Iran servers at once, each with its own interface, subnet,
#     firewall mark and routing table, so return traffic for one tunnel can
#     never be sent out another.
#   * No catch-all DNAT. A blanket PREROUTING DNAT sends EVERY inbound packet
#     to the peer, which cuts SSH the moment the far side is not ready.
#   * No catch-all MASQUERADE. That rule is why ip_limit on the foreign side
#     only ever sees the tunnel IP: it rewrites every client's source address.
#     Here the Iran side does DNAT only, and the foreign side marks
#     tunnel-originated connections (CONNMARK) and sends their replies back
#     through the right tunnel via a policy route, so the real client IP
#     survives end to end.
#   * Relay chains. A server can be the FOREIGN end of one tunnel and the
#     IRAN end of another (Iran -> relay -> foreign). Traffic that arrives
#     through an incoming tunnel is addressed to this server's TUNNEL IP, not
#     its public IP, so port forwards published on all addresses also match
#     on every incoming tunnel. And only REPLY packets get their mark back:
#     restoring it on the forward direction too would route a relayed
#     connection straight back into the tunnel it came from.
#   * Three transports, one tunnel. Plain GRE (IP protocol 47), GRE inside
#     UDP (kernel FOU), or GRE inside UDP dressed up as TCP by mimic (eBPF,
#     in the kernel too). All three are the same kernel GRE device, so the
#     real-IP routing, relays and port forwards are identical on each; only
#     what the packets look like on the wire changes. That matters on routes
#     that throttle GRE, or everything but TCP.
#   * No blanket "DROP icmp". It breaks ping through the tunnel for no gain.
#   * Everything is re-applied from the per-tunnel state files by one systemd
#     unit, so a reboot restores every tunnel, its sysctls, routing and
#     port-forwards together. No dependency on iptables-persistent.
#   * Every rule carries a comment tag naming its tunnel, so removing one
#     tunnel cannot disturb another.
#
set -Eeuo pipefail

VERSION="1.5.0"

trap 'rc=$?; echo; echo "[!] ERROR (exit $rc) at line $LINENO: $BASH_COMMAND" >&2' ERR

if [ "$(id -u)" -ne 0 ]; then
    echo "This script must be run as root."
    exit 1
fi

if [ ! -t 0 ]; then
    echo "This script is interactive and needs a terminal."
    echo "Use:  bash <(curl -sSL <url>)   -- not:  curl ... | bash"
    exit 1
fi

BASE_DIR="/etc/legendary-gre"
TUN_DIR="$BASE_DIR/tunnels"
PF_DB="$BASE_DIR/portforwards.db"
LEGACY_STATE="$BASE_DIR/state"

UP_SCRIPT="/usr/local/sbin/legendary-gre-up.sh"
DOWN_SCRIPT="/usr/local/sbin/legendary-gre-down.sh"
SERVICE_NAME="legendary-gre.service"
SERVICE_FILE="/etc/systemd/system/$SERVICE_NAME"

# Encapsulated transports: FOU receivers this script opened (so it only ever
# closes its own), and the block it keeps in mimic's per-interface config.
FOU_STATE="$BASE_DIR/fou.ports"
MIMIC_DIR="/etc/mimic"
MIMIC_BEGIN="# >>> legendary-gre (managed block, edited by legendary-gre.sh) >>>"
MIMIC_END="# <<< legendary-gre <<<"

TAG_PREFIX="LEGENDARY_GRE_"
SYS_TAG="${TAG_PREFIX}SYS"
PF_TAG="${TAG_PREFIX}PF"

# Stamped into the generated helper scripts so a newer legendary-gre.sh can
# tell that the ones on disk were written by an older version. Without this,
# upgrading the script leaves stale helpers in /usr/local/sbin that keep
# running the old logic -- and the symptoms show up far from the cause.
HELPER_STAMP="# LEGENDARY_GRE_HELPER_VERSION=$VERSION"

MAX_TUNNELS=8
DEFAULT_MTU="1476"

IP_BIN="$(command -v ip || echo /sbin/ip)"
IPT_BIN="$(command -v iptables || echo /usr/sbin/iptables)"

mkdir -p "$TUN_DIR"
chmod 700 "$BASE_DIR" "$TUN_DIR"
touch "$PF_DB"
chmod 600 "$PF_DB"

# ---------------------------------------------------------------- helpers ---

pause() { echo; read -rp "Press Enter to continue..." _ || true; }

have_cmd() { command -v "$1" >/dev/null 2>&1; }

# Menu input, cleaned up before it is matched. A stray carriage return (some
# SSH clients and pastes send CRLF) or a leading/trailing space makes an
# otherwise valid "1" fall through to the invalid branch, which looks like the
# menu ignoring a correct answer.
read_choice() {
    local prompt="$1" __var="$2" ans
    # -e: readline, so arrow keys and Home/End edit the line instead of
    # inserting escape codes like ^[[D. Plain read when stdin is no terminal.
    if ! read -e -rp "$prompt" ans; then
        echo
        echo "No more input - exiting."
        exit 0
    fi
    ans="${ans//$'\r'/}"
    ans="${ans//$'\t'/}"
    ans="${ans#"${ans%%[![:space:]]*}"}"
    ans="${ans%"${ans##*[![:space:]]}"}"
    printf -v "$__var" '%s' "$ans"
}

install_if_missing() {
    local pkg="$1" cmd="$2"
    have_cmd "$cmd" && return 0
    echo "[+] Installing $pkg..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || true
    if ! apt-get install -y "$pkg" >/dev/null; then
        echo "[!] Could not install $pkg. Install it manually and retry."
        return 1
    fi
    return 0
}

valid_ip() {
    local ip="${1:-}" part
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS='.' read -ra part <<< "$ip"
    for p in "${part[@]}"; do
        [ "$p" -le 255 ] || return 1
    done
    return 0
}

valid_port() {
    [[ "${1:-}" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

detect_local_ip() {
    ip route get 8.8.8.8 2>/dev/null | \
        awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true
}

ip_is_local() {
    grep -qxF "$1" <<< "$(ip -4 -o addr show 2>/dev/null | awk '{split($4,a,"/"); print a[1]}' || true)"
}

ip_to_int() {
    local a b c d
    IFS=. read -r a b c d <<< "$1"
    echo $(( (${a:-0} << 24) + (${b:-0} << 16) + (${c:-0} << 8) + ${d:-0} ))
}

int_to_ip() {
    local n=$(( $1 & 0xFFFFFFFF ))
    echo "$(( (n >> 24) & 255 )).$(( (n >> 16) & 255 )).$(( (n >> 8) & 255 )).$(( n & 255 ))"
}

# The /30 for a tunnel, derived only from its two public IPs in IRAN>FOREIGN
# order. Both servers are given those two IPs in that order, so both compute
# the same answer independently. cksum is plain POSIX/coreutils and gives the
# same CRC on every machine. The result lies in 10.64.0.0/10, which holds 2^20
# /30 blocks, so two tunnels on one server practically never land together --
# and subnet_conflict catches it if they do.
pair_subnet() {
    local h off
    h="$(printf '%s>%s' "$1" "$2" | cksum | awk '{print $1}')"
    off=$(( (h % 1048576) * 4 ))
    int_to_ip $(( (10 << 24) + (64 << 16) + off ))
}

# True when net1/len1 and net2/len2 share any address.
prefixes_overlap() {
    local a b l mask
    a="$(ip_to_int "$1")"; b="$(ip_to_int "$3")"
    l=$(( $2 < $4 ? $2 : $4 ))
    [ "$l" -eq 0 ] && return 0
    mask=$(( (0xFFFFFFFF << (32 - l)) & 0xFFFFFFFF ))
    [ $(( a & mask )) -eq $(( b & mask )) ]
}

# Prints what on this server already uses <net>/30, and succeeds if anything
# does. <self> is the tunnel being configured: its own config, address and
# route do not count as a conflict when it is being reconfigured.
subnet_conflict() {
    local net="$1" self="$2" f t l pfx dev rnet rlen
    for f in "$TUN_DIR"/*.conf; do
        [ -e "$f" ] || continue
        t="$(basename "$f" .conf)"
        [ "$t" = "$self" ] && continue
        l="$(awk -F'"' '/^TUN_LOCAL_IP=/ {print $2}' "$f")"
        [ -n "$l" ] || continue
        if prefixes_overlap "$l" 30 "$net" 30; then
            echo "tunnel $t ($l)"
            return 0
        fi
    done
    while read -r pfx dev; do
        [ -n "$pfx" ] || continue
        [ "$dev" = "$self" ] && continue
        rnet="${pfx%/*}"; rlen="${pfx#*/}"
        [ "$rlen" = "$pfx" ] && rlen=32
        valid_ip "$rnet" || continue
        if prefixes_overlap "$rnet" "$rlen" "$net" 30; then
            echo "$pfx on $dev"
            return 0
        fi
    done < <( {
        ip -4 route show 2>/dev/null \
            | awk '$1 != "default" {for(i=2;i<=NF;i++) if($i=="dev"){print $1, $(i+1); break}}'
        ip -4 -o addr show 2>/dev/null | awk '{print $4, $2}'
      } || true )
    return 1
}

# The public entry-point addresses of this server: the addresses on whichever
# interface carries the default route, plus anything in EXTRA_PUBLIC_IPS. That
# excludes docker bridges, other tunnels and private ranges by construction.
public_ips() {
    local wan
    wan="$(ip route show default 2>/dev/null | \
        awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    {
        if [ -n "$wan" ]; then
            ip -4 -o addr show dev "$wan" scope global 2>/dev/null | \
                awk '{split($4,a,"/"); print a[1]}'
        fi
        if [ -n "${EXTRA_PUBLIC_IPS:-}" ]; then
            printf '%s\n' $EXTRA_PUBLIC_IPS
        fi
    } | awk 'NF && !seen[$0]++'
    return 0
}

# Remove every iptables rule whose comment starts with the given tag. Pass a
# tunnel-scoped tag to touch only that tunnel's rules.
remove_tagged_rules() {
    local tag="$1" table rules
    for table in filter nat mangle raw; do
        # Collected first, on purpose. Piping straight into the loop makes the
        # whole pipeline fail (pipefail) on any table with no matching rules,
        # which under "set -e" would abort before the later tables are reached.
        rules="$( ( iptables-save -t "$table" 2>/dev/null || true ) \
                  | grep -- "--comment \"$tag" \
                  | sed -e 's/^-A /-D /' || true )"
        [ -n "$rules" ] || continue
        while IFS= read -r rule; do
            [ -n "$rule" ] || continue
            # eval, so the quoting around the comment value is parsed by the
            # shell instead of being passed through as literal characters
            # (that is why a plain "iptables $rule" never matches anything).
            eval "iptables -t $table $rule" 2>/dev/null || true
        done <<< "$rules"
    done
    return 0
}

# Delete every "ip rule" pointing at a routing table, whatever mark spec it
# carries. The spec has to be read back rather than assumed: the mask widens
# when a tunnel is added and narrows when one is removed, and "ip rule del"
# only matches a rule when the mark AND the mask are given exactly as stored.
del_rules_for_table() {
    local tbl="$1" line spec
    for _ in 1 2 3 4 5 6 7 8; do
        line="$(ip rule show 2>/dev/null | grep -E "lookup $tbl( |\$)" | head -1 || true)"
        [ -n "$line" ] || break
        spec="$(printf '%s' "$line" | sed -n 's/.*fwmark \([^ ]*\).*/\1/p')"
        if [ -n "$spec" ]; then
            ip rule del fwmark "$spec" lookup "$tbl" 2>/dev/null || break
        else
            ip rule del lookup "$tbl" 2>/dev/null || break
        fi
    done
    return 0
}

# Bytes each transport adds to every packet:
#   gre      outer IP 20 + GRE 4
#   fou      outer IP 20 + UDP 8 + GRE 4
#   faketcp  as fou, plus the 12 bytes mimic needs to turn UDP into TCP
transport_overhead() {
    case "${1:-gre}" in
        fou) echo 32 ;;
        faketcp) echo 44 ;;
        *) echo 24 ;;
    esac
}

transport_label() {
    case "${1:-gre}" in
        fou) echo "GRE over UDP (FOU)" ;;
        faketcp) echo "GRE over fake TCP (FOU + mimic)" ;;
        *) echo "GRE" ;;
    esac
}

# Largest MTU a tunnel to <remote> can carry with <transport>: the MTU of the
# interface that reaches <remote>, minus that transport's overhead. Anything
# above that cannot pass a full-size packet without fragmenting it.
tunnel_max_mtu() {
    local dev m
    dev="$(ip route get "$1" 2>/dev/null \
        | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
    m="$(cat "/sys/class/net/${dev:-none}/mtu" 2>/dev/null || true)"
    [[ "$m" =~ ^[0-9]+$ ]] || m=1500
    echo $(( m - $(transport_overhead "${2:-gre}") ))
}

# Default port of an encapsulated tunnel, derived from the IP pair like the
# subnet, so both servers arrive at the same number on their own. Kept below
# 32768, outside Linux's default range for outgoing (ephemeral) ports.
pair_port() {
    local h
    h="$(printf 'port:%s>%s' "$1" "$2" | cksum | awk '{print $1}')"
    echo $(( 20000 + h % 12000 ))
}

# True when something on this server already listens on <port>, TCP or UDP.
port_busy() {
    have_cmd ss || return 1
    [ -n "$(ss -Hlntu "sport = :$1" 2>/dev/null || true)" ]
}

# mimic (https://github.com/hack3ric/mimic) dresses UDP up as TCP inside the
# kernel with eBPF, so it costs about as little as GRE itself. Prebuilt
# packages exist for Debian 12/13 and Ubuntu 24.04 on x86_64; its small kernel
# module is built by DKMS for the running kernel, which is why that kernel's
# headers have to be installable.
ensure_mimic() {
    if have_cmd mimic && modinfo mimic >/dev/null 2>&1; then
        modprobe mimic 2>/dev/null || true
        return 0
    fi

    local kver kmaj kmin arch codename osid api urls tmpd flavor
    kver="$(uname -r)"
    IFS=. read -r kmaj kmin _ <<< "$kver"
    kmin="${kmin%%[!0-9]*}"
    arch="$(dpkg --print-architecture 2>/dev/null || echo unknown)"
    # Subshells: /etc/os-release sets VERSION, which would clobber ours.
    codename="$(. /etc/os-release 2>/dev/null; echo "${VERSION_CODENAME:-}")"
    osid="$(. /etc/os-release 2>/dev/null; echo "${ID:-}")"

    echo
    echo "[+] Installing mimic (makes the tunnel look like TCP)..."
    if [ "${kmaj:-0}" -lt 6 ] || { [ "$kmaj" -eq 6 ] && [ "${kmin:-0}" -lt 1 ]; }; then
        echo "[!] mimic needs Linux 6.1 or newer; this server runs $kver."
        return 1
    fi
    case "$codename" in
        bookworm|trixie|noble) ;;
        *)  echo "[!] No prebuilt mimic package for '${codename:-this OS}'."
            echo "    Supported: Debian 12 (bookworm), Debian 13 (trixie), Ubuntu 24.04 (noble)."
            return 1 ;;
    esac

    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || true
    if ! apt-get install -y dkms wget >/dev/null; then
        echo "[!] Could not install dkms."
        return 1
    fi
    if ! apt-get install -y "linux-headers-$kver" >/dev/null 2>&1; then
        if [ "$osid" = "ubuntu" ]; then flavor="${kver##*-}"; else flavor="${kver#*-}"; fi
        echo "[!] Headers for the running kernel ($kver) are not available any more."
        echo "    Install the current kernel and its headers, reboot, then run option 1 again:"
        echo "      apt-get install -y linux-image-$flavor linux-headers-$flavor && reboot"
        echo "    (the tunnels come back by themselves after the reboot)"
        return 1
    fi

    api="https://api.github.com/repos/hack3ric/mimic/releases/latest"
    urls="$( (wget -qO- "$api" 2>/dev/null || curl -fsSL "$api" 2>/dev/null || true) \
        | grep -oE 'https://[^"]+\.deb' | grep "/${codename}_mimic" | grep -v dbgsym \
        | grep "_${arch}\.deb" || true)"
    tmpd="$(mktemp -d)"
    if [ -n "$urls" ]; then
        (cd "$tmpd" && printf '%s\n' "$urls" | xargs -n1 wget -q) || true
    fi
    if ls "$tmpd"/*.deb >/dev/null 2>&1; then
        if ! apt-get install -y "$tmpd"/*.deb >/dev/null; then
            echo "[!] Installing the mimic packages failed."
            rm -rf "$tmpd"
            return 1
        fi
    elif ! apt-get install -y mimic >/dev/null 2>&1; then
        echo "[!] Could not download mimic from GitHub, and this OS's repository has none."
        rm -rf "$tmpd"
        return 1
    fi
    rm -rf "$tmpd"

    if ! modprobe mimic 2>/dev/null; then
        echo "[!] mimic is installed but its kernel module did not load."
        echo "    Check:  dkms status; modprobe mimic"
        return 1
    fi
    echo "[+] mimic ready: $(mimic --version 2>/dev/null | head -1)"
    return 0
}

# Undo everything the encapsulated transports set up outside iptables: this
# script's block in every mimic config (other lines are kept, and mimic is
# only stopped where no filter at all is left) and the FOU receivers it
# opened. Used when the last tunnel goes.
encap_cleanup_all() {
    local f ifc rest p
    for f in "$MIMIC_DIR"/*.conf; do
        [ -e "$f" ] || continue
        grep -qF -- "$MIMIC_BEGIN" "$f" || continue
        ifc="$(basename "$f" .conf)"
        rest="$(awk -v b="$MIMIC_BEGIN" -v e="$MIMIC_END" \
            '$0 == b {s=1; next} $0 == e {s=0; next} !s' "$f")"
        if grep -qE '^[[:space:]]*filter[[:space:]]*=' <<< "$rest"; then
            printf '%s\n' "$rest" > "$f"
            systemctl restart "mimic@$ifc" >/dev/null 2>&1 || true
        else
            systemctl disable --now "mimic@$ifc" >/dev/null 2>&1 || true
            if [ -n "$(grep -vE '^[[:space:]]*(#|$)' <<< "$rest" || true)" ]; then
                printf '%s\n' "$rest" > "$f"
            else
                rm -f "$f"
            fi
        fi
    done
    if [ -f "$FOU_STATE" ]; then
        while IFS= read -r p; do
            [ -n "$p" ] || continue
            ip fou del port "$p" 2>/dev/null || true
        done < "$FOU_STATE"
        rm -f "$FOU_STATE"
    fi
    return 0
}

# One field of a tunnel's config, read without sourcing the file into the
# caller's variables.
conf_get() {
    awk -F'"' -v k="$2=" 'index($0, k) == 1 {print $2; exit}' "$TUN_DIR/$1.conf" 2>/dev/null || true
}

# Names of this server's incoming (FOREIGN-role) tunnels, space separated.
incoming_tunnels() {
    local t out=""
    while IFS= read -r t; do
        [ -n "$t" ] || continue
        if [ "$(conf_get "$t" SIDE)" = "FOREIGN" ]; then
            out="${out:+$out }$t"
        fi
    done < <(tunnel_names)
    echo "$out"
}

# What this server relays. One line per port that arrives through an incoming
# (FOREIGN-role) tunnel and is passed on through an outgoing (IRAN-role) one,
# because that port forward is published on all addresses:
#   in_tun in_remote in_ip proto port out_tun out_peer out_port
relay_pairs() {
    local fin t proto lport tport bindip
    [ -s "$PF_DB" ] || return 0
    for fin in $(incoming_tunnels); do
        while IFS='|' read -r t proto lport tport bindip; do
            [ -n "${t:-}" ] || continue
            [ -z "${bindip:-}" ] || continue
            [ "$(conf_get "$t" SIDE)" = "IRAN" ] || continue
            echo "$fin $(conf_get "$fin" REMOTE_IP) $(conf_get "$fin" TUN_LOCAL_IP)" \
                 "$proto $lport $t $(conf_get "$t" TUN_PEER_IP) $tport"
        done < "$PF_DB"
    done
    return 0
}

print_relays() {
    local in_tun in_remote in_ip proto port out_tun out_peer out_port
    while read -r in_tun in_remote in_ip proto port out_tun out_peer out_port; do
        [ -n "${in_tun:-}" ] || continue
        printf "  %-8s from %-15s %s:%s/%s  ->  %s %s:%s\n" "$in_tun" "$in_remote" \
            "$in_ip" "$port" "$proto" "$out_tun" "$out_peer" "$out_port"
    done <<< "$1"
    return 0
}

# ------------------------------------------------------------ tunnel state --

tunnel_names() {
    local f
    for f in "$TUN_DIR"/*.conf; do
        [ -e "$f" ] || continue
        basename "$f" .conf
    done
}

tunnel_count() { tunnel_names | grep -c . || true; }

clear_tunnel_vars() {
    SIDE=""; TUN_NAME=""; LOCAL_IP=""; REMOTE_IP=""
    TUN_LOCAL_IP=""; TUN_PEER_IP=""; TUN_LOCAL_CIDR=""
    MTU=""; MARK=""; RT_TABLE=""; EXTRA_PUBLIC_IPS=""
    TRANSPORT=""; ENCAP_PORT=""
}

load_tunnel() {
    # Clear first: sourcing only sets what the file contains, so without this
    # the previous tunnel's values survive and the caller silently acts on the
    # wrong one.
    clear_tunnel_vars
    [ -f "$TUN_DIR/$1.conf" ] || return 1
    # shellcheck disable=SC1090
    . "$TUN_DIR/$1.conf"
    return 0
}

save_tunnel() {
    cat > "$TUN_DIR/$TUN_NAME.conf" <<EOF
SIDE="$SIDE"
TUN_NAME="$TUN_NAME"
LOCAL_IP="$LOCAL_IP"
REMOTE_IP="$REMOTE_IP"
TUN_LOCAL_IP="$TUN_LOCAL_IP"
TUN_PEER_IP="$TUN_PEER_IP"
TUN_LOCAL_CIDR="$TUN_LOCAL_IP/30"
MTU="$MTU"
MARK="$MARK"
RT_TABLE="$RT_TABLE"
EXTRA_PUBLIC_IPS="${EXTRA_PUBLIC_IPS:-}"
TRANSPORT="${TRANSPORT:-gre}"
ENCAP_PORT="${ENCAP_PORT:-}"
EOF
    chmod 600 "$TUN_DIR/$TUN_NAME.conf"
}

# Lowest index not already taken. Index N gives interface legend<N>, subnet
# 10.10.(10+N).0/30, mark N+1 and routing table 100+N, so every tunnel is
# isolated from every other without the operator having to think about it.
next_free_index() {
    local i used
    for (( i=0; i<MAX_TUNNELS; i++ )); do
        used=0
        [ -e "$TUN_DIR/legend$i.conf" ] && used=1
        [ "$used" -eq 0 ] && { echo "$i"; return 0; }
    done
    return 1
}

# ---------------------------------------------------------------- picking ---

# Ask which tunnel to act on. With exactly one configured, use it silently.
pick_tunnel() {
    local __var="$1" prompt="${2:-Select tunnel}" n=0 sel
    local -a names=()
    while IFS= read -r t; do [ -n "$t" ] && names+=("$t"); done < <(tunnel_names)

    if [ "${#names[@]}" -eq 0 ]; then
        echo "No tunnels are configured yet."
        return 1
    fi
    if [ "${#names[@]}" -eq 1 ]; then
        printf -v "$__var" '%s' "${names[0]}"
        return 0
    fi

    echo
    for t in "${names[@]}"; do
        n=$((n + 1))
        if load_tunnel "$t"; then
            printf "  %s) %-10s %-8s %s -> %s\n" "$n" "$t" "$SIDE" "$TUN_LOCAL_IP" "$REMOTE_IP"
        else
            printf "  %s) %s\n" "$n" "$t"
        fi
    done
    read_choice "$prompt [1-$n]: " sel
    if ! [[ "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "$n" ]; then
        echo "Invalid selection."
        return 1
    fi
    printf -v "$__var" '%s' "${names[$((sel - 1))]}"
    return 0
}

# ------------------------------------------------------------- up script ---

write_up_script() {
    # Shebang first, then the version stamp, then the body. The stamp is what
    # lets a newer legendary-gre.sh notice that the helper on disk is stale.
    cat > "$UP_SCRIPT" <<UPSTAMP
#!/bin/bash
$HELPER_STAMP
UPSTAMP
    cat >> "$UP_SCRIPT" <<'UPEOF'
# Applied at boot and after every config change by legendary-gre.sh.
# Fully idempotent: safe to run any number of times.
# Deliberately NOT "set -e" -- one failing rule must not skip the rest.
set -uo pipefail

BASE_DIR="/etc/legendary-gre"
TUN_DIR="$BASE_DIR/tunnels"
PF_DB="$BASE_DIR/portforwards.db"
SYS_TAG="LEGENDARY_GRE_SYS"
PF_TAG="LEGENDARY_GRE_PF"
FOU_STATE="$BASE_DIR/fou.ports"
MIMIC_DIR="/etc/mimic"
MIMIC_BEGIN="# >>> legendary-gre (managed block, edited by legendary-gre.sh) >>>"
MIMIC_END="# <<< legendary-gre <<<"

log() { echo "[legendary-gre] $*"; }

shopt -s nullglob
CONFS=("$TUN_DIR"/*.conf)
if [ "${#CONFS[@]}" -eq 0 ]; then
    log "no tunnels configured, nothing to do"
    exit 0
fi

# idempotent append:  ipt <table> <chain> <rule...>
ipt() {
    local table="$1"; shift
    local chain="$1"; shift
    iptables -t "$table" -C "$chain" "$@" 2>/dev/null || iptables -t "$table" -A "$chain" "$@"
}

set_proc() { [ -w "$1" ] && echo "$2" > "$1"; return 0; }

# Delete every "ip rule" pointing at a routing table, whatever mark spec it
# carries. The spec has to be read back rather than assumed: the mask widens
# when a tunnel is added and narrows when one is removed, and "ip rule del"
# only matches a rule when the mark AND the mask are given exactly as stored.
del_rules_for_table() {
    local tbl="$1" line spec
    for _ in 1 2 3 4 5 6 7 8; do
        line="$(ip rule show 2>/dev/null | grep -E "lookup $tbl( |\$)" | head -1 || true)"
        [ -n "$line" ] || break
        spec="$(printf '%s' "$line" | sed -n 's/.*fwmark \([^ ]*\).*/\1/p')"
        if [ -n "$spec" ]; then
            ip rule del fwmark "$spec" lookup "$tbl" 2>/dev/null || break
        else
            ip rule del lookup "$tbl" 2>/dev/null || break
        fi
    done
    return 0
}

public_ips() {
    local wan
    wan="$(ip route show default 2>/dev/null | \
        awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    {
        if [ -n "$wan" ]; then
            ip -4 -o addr show dev "$wan" scope global 2>/dev/null | \
                awk '{split($4,a,"/"); print a[1]}'
        fi
        if [ -n "${EXTRA_PUBLIC_IPS:-}" ]; then
            printf '%s\n' $EXTRA_PUBLIC_IPS
        fi
    } | awk 'NF && !seen[$0]++'
    return 0
}

# Keep the kernel from ever handing <port> out as the source port of an
# outgoing connection. mimic claims every TCP packet for a fake-TCP tunnel's
# port, so a normal connection that happened to get that port would break.
reserve_port() {
    local f=/proc/sys/net/ipv4/ip_local_reserved_ports cur
    [ -w "$f" ] || return 0
    cur="$(cat "$f" 2>/dev/null || true)"
    grep -qE "(^|,)$1(,|\$)" <<< "$cur" && return 0
    echo "${cur:+$cur,}$1" > "$f" 2>/dev/null || true
    return 0
}

# Rewrite this script's block in /etc/mimic/<iface>.conf with <filters> (one
# "filter = ..." line each, may be empty) and keep every other line as it is.
# Returns 0 only if the file actually changed.
mimic_set_block() {
    local f="$MIMIC_DIR/$1.conf" filters="$2" old new
    old="$(cat "$f" 2>/dev/null || true)"
    new="$(printf '%s\n' "$old" | awk -v b="$MIMIC_BEGIN" -v e="$MIMIC_END" \
        '$0 == b {s=1; next} $0 == e {s=0; next} !s')"
    if [ -n "$filters" ]; then
        local nl=$'\n'
        new="${new:+$new$nl}$MIMIC_BEGIN$nl$filters$nl$MIMIC_END"
    fi
    [ "$old" = "$new" ] && return 1
    mkdir -p "$MIMIC_DIR"
    if [ -n "$(grep -vE '^[[:space:]]*(#|$)' <<< "$new" || true)" ]; then
        printf '%s\n' "$new" > "$f"
    else
        rm -f "$f"
    fi
    return 0
}

# Start, restart or stop mimic@<iface> to match its config. Stopped only when
# no filter at all is left in the file -- ours or anyone else's.
mimic_apply() {
    local ifc="$1" changed="$2" f="$MIMIC_DIR/$1.conf"
    if [ -f "$f" ] && grep -qE '^[[:space:]]*filter[[:space:]]*=' "$f"; then
        systemctl enable "mimic@$ifc" >/dev/null 2>&1 || true
        if [ "$changed" -eq 1 ] || ! systemctl is-active --quiet "mimic@$ifc"; then
            systemctl restart "mimic@$ifc" >/dev/null 2>&1 \
                || log "ERROR: mimic@$ifc did not start. Check: journalctl -u mimic@$ifc -n 30"
        fi
    else
        systemctl disable --now "mimic@$ifc" >/dev/null 2>&1 || true
    fi
    return 0
}

# The mark mask is the smallest all-ones value that can still tell every
# configured tunnel apart. Keeping it as narrow as the tunnel count allows
# means the CONNMARK rules leave the high bits -- where WireGuard and friends
# keep their own marks -- completely untouched.
MAX_MARK=1
for c in "${CONFS[@]}"; do
    m="$(awk -F'"' '/^MARK=/ {print $2}' "$c" 2>/dev/null)"
    [ -n "$m" ] && [ "$m" -gt "$MAX_MARK" ] && MAX_MARK="$m"
done
MARK_MASK=1
while [ "$MARK_MASK" -lt "$MAX_MARK" ]; do MARK_MASK=$(( (MARK_MASK << 1) | 1 )); done
MASK_HEX="$(printf '0x%x' "$MARK_MASK")"

# Incoming tunnels on this server (FOREIGN role here), one "name tunnel_ip"
# per line. Traffic relayed by the previous hop arrives on one of these,
# addressed to that tunnel IP -- never to a public IP of this server.
RELAY_IN=""
for c in "${CONFS[@]}"; do
    [ "$(awk -F'"' '/^SIDE=/ {print $2}' "$c" 2>/dev/null)" = "FOREIGN" ] || continue
    rn="$(awk -F'"' '/^TUN_NAME=/ {print $2}' "$c" 2>/dev/null)"
    ra="$(awk -F'"' '/^TUN_LOCAL_IP=/ {print $2}' "$c" 2>/dev/null)"
    [ -n "$rn" ] && [ -n "$ra" ] && RELAY_IN="${RELAY_IN}${rn} ${ra}"$'\n'
done
RELAY_WANT=""
MIMIC_WANT=""   # "iface filter = ..." per fake-TCP tunnel

modprobe ip_gre 2>/dev/null || true

# FOU receivers: every UDP port an encapsulated tunnel uses gets one, which
# hands what arrives on it to GRE. Opened before the tunnels come up, and the
# ones this script opened earlier but no tunnel uses any more are closed.
FOU_WANT=""
for c in "${CONFS[@]}"; do
    trn="$(awk -F'"' '/^TRANSPORT=/ {print $2}' "$c" 2>/dev/null)"
    p="$(awk -F'"' '/^ENCAP_PORT=/ {print $2}' "$c" 2>/dev/null)"
    case "$trn" in fou|faketcp) [ -n "$p" ] && FOU_WANT="${FOU_WANT}${p}"$'\n' ;; esac
done
FOU_WANT="$(printf '%s' "$FOU_WANT" | awk 'NF && !s[$0]++')"
if [ -n "$FOU_WANT" ]; then
    modprobe fou 2>/dev/null || true
    FOU_NOW="$(ip fou show 2>/dev/null || true)"
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        grep -qE "^port $p ipproto 47( |\$)" <<< "$FOU_NOW" && continue
        ip fou add port "$p" ipproto 47 2>/dev/null \
            || log "ERROR: could not open FOU port $p (something else is using it?)"
    done <<< "$FOU_WANT"
fi
if [ -f "$FOU_STATE" ]; then
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        grep -qxF "$p" <<< "$FOU_WANT" && continue
        ip fou del port "$p" 2>/dev/null || true
    done < "$FOU_STATE"
fi
if [ -n "$FOU_WANT" ]; then
    printf '%s\n' "$FOU_WANT" > "$FOU_STATE"
else
    rm -f "$FOU_STATE"
fi

sysctl -qw net.ipv4.ip_forward=1 2>/dev/null || true
# Loose reverse-path (2), not 0: still filters spoofing, but does not drop the
# real client source addresses arriving on a tunnel.
set_proc /proc/sys/net/ipv4/conf/all/rp_filter 2
set_proc /proc/sys/net/ipv4/conf/default/rp_filter 2
WAN_IF="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
[ -n "$WAN_IF" ] && set_proc "/proc/sys/net/ipv4/conf/$WAN_IF/rp_filter" 2

ANY_FOREIGN=0

for CONF in "${CONFS[@]}"; do

    SIDE=""; TUN_NAME=""; LOCAL_IP=""; REMOTE_IP=""
    TUN_LOCAL_IP=""; TUN_PEER_IP=""; TUN_LOCAL_CIDR=""
    MTU=""; MARK=""; RT_TABLE=""; EXTRA_PUBLIC_IPS=""
    TRANSPORT=""; ENCAP_PORT=""
    # shellcheck disable=SC1090
    . "$CONF"
    [ -n "$TUN_NAME" ] || continue
    case "${TRANSPORT:-gre}" in fou|faketcp) ;; *) TRANSPORT="gre" ;; esac
    if [ "$TRANSPORT" != "gre" ] && ! [[ "${ENCAP_PORT:-}" =~ ^[0-9]+$ ]]; then
        log "ERROR: $TUN_NAME uses $TRANSPORT but has no port. Reconfigure it with option 1."
        continue
    fi

    TAG="${SYS_TAG}:${TUN_NAME}"

    # ------------------------------------------------------------ tunnel --
    # Left alone when it already has these endpoints and this encapsulation,
    # so re-running never disturbs a working tunnel. Otherwise recreated:
    # "ip tunnel change" cannot add, drop or re-port FOU encapsulation.
    CUR="$(ip -d link show "$TUN_NAME" 2>/dev/null || true)"
    KEEP=0
    if [ -n "$CUR" ] && grep -q "remote $REMOTE_IP " <<< "$CUR" && grep -q "local $LOCAL_IP " <<< "$CUR"; then
        if [ "$TRANSPORT" = "gre" ]; then
            grep -q "encap fou" <<< "$CUR" || KEEP=1
        else
            # (iproute2 before 2018 printed no space between the two ports)
            grep -qE "encap fou encap-sport $ENCAP_PORT ?encap-dport $ENCAP_PORT( |\$)" <<< "$CUR" && KEEP=1
        fi
    fi
    if [ "$KEEP" -eq 0 ]; then
        if [ -n "$CUR" ]; then
            ip tunnel del "$TUN_NAME" 2>/dev/null || ip link del "$TUN_NAME" 2>/dev/null || true
        fi
        if [ "$TRANSPORT" = "gre" ]; then
            ip tunnel add "$TUN_NAME" mode gre local "$LOCAL_IP" remote "$REMOTE_IP" ttl 255
        else
            # Fixed source port, same as the destination: the whole tunnel is
            # one UDP flow, which mimic turns into one TCP connection.
            ip link add "$TUN_NAME" type gre local "$LOCAL_IP" remote "$REMOTE_IP" ttl 255 \
                encap fou encap-sport "$ENCAP_PORT" encap-dport "$ENCAP_PORT"
        fi
    fi

    # The kernel keys GRE tunnels on (local, remote, key) -- NOT on the
    # interface name. If another GRE tunnel already uses this exact pair of
    # endpoints, the add fails with EEXIST and, confusingly, reports the
    # fallback device "gre0" rather than the name that was asked for.
    if ! ip link show "$TUN_NAME" >/dev/null 2>&1; then
        log "ERROR: interface $TUN_NAME was not created."
        log "  Another GRE tunnel probably already uses $LOCAL_IP -> $REMOTE_IP."
        log "  Check:  ip -d tunnel show | grep -i gre"
        continue
    fi

    # An MTU above what the link underneath can carry never works: every
    # full-size packet would have to be fragmented. Versions before 1.4
    # accepted such values, so cap it here instead of applying it.
    case "$TRANSPORT" in fou) OVH=32 ;; faketcp) OVH=44 ;; *) OVH=24 ;; esac
    MTU="${MTU:-$((1500 - OVH))}"
    WAN_DEV="$(ip route get "$REMOTE_IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    LINK_MTU="$(cat "/sys/class/net/${WAN_DEV:-none}/mtu" 2>/dev/null || true)"
    if [[ "${LINK_MTU:-}" =~ ^[0-9]+$ ]] && [[ "$MTU" =~ ^[0-9]+$ ]] && [ "$MTU" -gt $((LINK_MTU - OVH)) ]; then
        log "WARNING: $TUN_NAME MTU $MTU is more than $TRANSPORT over $WAN_DEV can carry; using $((LINK_MTU - OVH))."
        log "  Fix it for good with option 1 (reconfigure), same MTU on both servers."
        MTU=$((LINK_MTU - OVH))
    fi

    ip link set "$TUN_NAME" mtu "$MTU" 2>/dev/null || true
    ip link set "$TUN_NAME" txqueuelen 2000 2>/dev/null || true
    ip link set "$TUN_NAME" up
    ip addr replace "$TUN_LOCAL_CIDR" dev "$TUN_NAME"
    set_proc "/proc/sys/net/ipv4/conf/$TUN_NAME/rp_filter" 2

    if [ "$TRANSPORT" = "faketcp" ]; then
        # mimic moves 12 bytes of every packet before the network card fills
        # in an offloaded inner TCP checksum, so that checksum lands in the
        # wrong place and the far end drops every TCP packet -- ping still
        # works, which makes it look like a firewall. Checksum in software.
        if command -v ethtool >/dev/null 2>&1; then
            ethtool -K "$TUN_NAME" tx off gso off >/dev/null 2>&1 \
                || log "WARNING: could not turn off checksum offload on $TUN_NAME"
        else
            log "ERROR: ethtool is missing, so TCP through $TUN_NAME will fail: apt-get install ethtool"
        fi
        reserve_port "$ENCAP_PORT"
        # The FOREIGN end waits for the fake TCP connection (local=), the
        # IRAN end opens it (remote=).
        if [ "$SIDE" = "FOREIGN" ]; then
            MIMIC_WANT="${MIMIC_WANT}${WAN_DEV:-?} filter = local=${LOCAL_IP}:${ENCAP_PORT}"$'\n'
        else
            MIMIC_WANT="${MIMIC_WANT}${WAN_DEV:-?} filter = remote=${REMOTE_IP}:${ENCAP_PORT}"$'\n'
        fi
    fi

    # --------------------------------------------------------- base rules --
    # The tunnel's own packets, from this peer only.
    case "$TRANSPORT" in
        gre)
            ipt filter INPUT -p gre -s "$REMOTE_IP" -m comment --comment "$TAG" -j ACCEPT ;;
        *)
            ipt filter INPUT -p udp -s "$REMOTE_IP" --dport "$ENCAP_PORT" -m comment --comment "$TAG" -j ACCEPT
            if [ "$TRANSPORT" = "faketcp" ]; then
                # mimic's own handshake and keepalives are real TCP packets.
                ipt filter INPUT -p tcp -s "$REMOTE_IP" --dport "$ENCAP_PORT" -m comment --comment "$TAG" -j ACCEPT
            fi ;;
    esac

    # Clamp MSS so forwarded TCP fits the tunnel MTU without fragmenting.
    ipt mangle FORWARD -o "$TUN_NAME" -p tcp --tcp-flags SYN,RST SYN \
        -m comment --comment "$TAG" -j TCPMSS --clamp-mss-to-pmtu
    ipt mangle FORWARD -i "$TUN_NAME" -p tcp --tcp-flags SYN,RST SYN \
        -m comment --comment "$TAG" -j TCPMSS --clamp-mss-to-pmtu

    # ------------------------------------------- FOREIGN: return routing --
    if [ "$SIDE" = "FOREIGN" ]; then
        ANY_FOREIGN=1
        MARK_HEX="$(printf '0x%x' "$MARK")"

        # Traffic arrives over the tunnel carrying the REAL client source IP.
        # Without this, replies would leave via the default route straight to
        # the client and be dropped as unsolicited. Each tunnel gets its own
        # mark and its own routing table, so a reply can only ever go back out
        # the tunnel it came in on.
        ipt mangle PREROUTING -i "$TUN_NAME" -m conntrack --ctstate NEW \
            -m comment --comment "$TAG" -j CONNMARK --set-mark "$MARK_HEX/$MASK_HEX"

        # This tunnel's marking rule from an earlier tunnel count carries
        # another mask. Drop it, so the current rule is the only one left.
        ( iptables-save -t mangle 2>/dev/null || true ) \
        | grep -- "--comment \"$TAG\"" | grep -- "--set-xmark" \
        | grep -v -- "--set-xmark $MARK_HEX/$MASK_HEX\$" \
        | sed -e 's/^-A /-D /' \
        | while IFS= read -r rule; do
            [ -n "$rule" ] || continue
            eval "iptables -t mangle $rule" 2>/dev/null || true
          done

        grep -q "fwmark $MARK_HEX/$MASK_HEX lookup $RT_TABLE" <<< "$(ip rule show 2>/dev/null)" \
            || { del_rules_for_table "$RT_TABLE"
                 ip rule add fwmark "$MARK_HEX/$MASK_HEX" lookup "$RT_TABLE"; }
        ip route replace default via "$TUN_PEER_IP" dev "$TUN_NAME" table "$RT_TABLE"

        log "$TUN_NAME (FOREIGN <- $REMOTE_IP, $TRANSPORT): up, mark $MARK_HEX/$MASK_HEX, table $RT_TABLE"
    fi

    # ------------------------------------------- IRAN: port forwarding ----
    if [ "$SIDE" = "IRAN" ]; then
        n_pf=0
        n_relay=0
        if [ -s "$PF_DB" ]; then
            # Record format: tunnel|proto|public_port|target_port|bind_ip
            # bind_ip empty -> publish on every public address of this server
            while IFS='|' read -r t proto lport tport bindip; do
                [ -n "${t:-}" ] || continue
                [ "$t" = "$TUN_NAME" ] || continue
                bindip="${bindip:-}"
                marker="${PF_TAG}:${TUN_NAME}:${proto}:${lport}:${tport}:${bindip:-all}"
                n_pf=$((n_pf + 1))

                if [ -n "$bindip" ]; then
                    ip_list="$bindip"
                else
                    ip_list="$(public_ips)"
                fi

                while IFS= read -r pubip; do
                    [ -n "$pubip" ] || continue
                    # DNAT only. No SNAT/MASQUERADE here -- that is what keeps
                    # the client's real source address intact for the peer.
                    ipt nat PREROUTING -d "$pubip" -p "$proto" --dport "$lport" \
                        -m comment --comment "$marker" \
                        -j DNAT --to-destination "${TUN_PEER_IP}:${tport}"
                done <<< "$ip_list"

                # Relay: the previous hop forwards to this server's TUNNEL IP
                # on an incoming tunnel, so a forward published on all
                # addresses has to answer there too. A forward bound to one
                # address stays on that address only.
                if [ -z "$bindip" ]; then
                    while read -r in_if in_ip; do
                        [ -n "${in_if:-}" ] || continue
                        ipt nat PREROUTING -i "$in_if" -d "$in_ip" -p "$proto" --dport "$lport" \
                            -m comment --comment "$marker" \
                            -j DNAT --to-destination "${TUN_PEER_IP}:${tport}"
                        RELAY_WANT="${RELAY_WANT}${in_if} ${in_ip}/32 ${marker}"$'\n'
                        n_relay=$((n_relay + 1))
                    done <<< "$RELAY_IN"
                fi

                ipt filter FORWARD -o "$TUN_NAME" -p "$proto" -d "$TUN_PEER_IP" --dport "$tport" \
                    -m conntrack --ctstate NEW,ESTABLISHED,RELATED \
                    -m comment --comment "$marker" -j ACCEPT
                ipt filter FORWARD -i "$TUN_NAME" -p "$proto" -s "$TUN_PEER_IP" \
                    -m conntrack --ctstate ESTABLISHED,RELATED \
                    -m comment --comment "$marker" -j ACCEPT
            done < "$PF_DB"
        fi
        if [ "$n_relay" -gt 0 ]; then
            log "$TUN_NAME (IRAN -> $REMOTE_IP, $TRANSPORT): up, $n_pf port-forward entries, $n_relay relayed from incoming tunnels"
        else
            log "$TUN_NAME (IRAN -> $REMOTE_IP, $TRANSPORT): up, $n_pf port-forward entries"
        fi
    fi
done

# Relay rules the current config no longer asks for: the incoming tunnel was
# removed or renumbered, or the forward is now bound to one address. Only
# relay rules carry "-i" in nat PREROUTING, so public ones are never touched.
( iptables-save -t nat 2>/dev/null || true ) \
| grep -- "--comment \"${PF_TAG}:" | grep -- " -i " \
| while IFS= read -r rule; do
    r_if="$(printf '%s\n' "$rule" | sed -n 's/.* -i \([^ ]*\).*/\1/p')"
    r_ip="$(printf '%s\n' "$rule" | sed -n 's/.* -d \([^ ]*\).*/\1/p')"
    r_mk="$(printf '%s\n' "$rule" | sed -n 's/.*--comment "\([^"]*\)".*/\1/p')"
    grep -qxF "$r_if $r_ip $r_mk" <<< "$RELAY_WANT" && continue
    eval "iptables -t nat ${rule/#-A /-D }" 2>/dev/null || true
  done

# Restoring the mark is global, not per tunnel: one pair of rules serves every
# tunnel because the mark value itself says which table to use. They are
# tagged :global so removing a single tunnel leaves them alone.
if [ "$ANY_FOREIGN" -eq 1 ]; then
    # Replies only (--ctdir REPLY). The forward direction of a connection must
    # keep mark 0: on a relay it is routed on to the next hop, and a restored
    # mark would send it to this tunnel's table instead -- which holds nothing
    # but a default route back into the tunnel it arrived through.
    ipt mangle PREROUTING -m conntrack --ctdir REPLY -m comment --comment "${SYS_TAG}:global" \
        -j CONNMARK --restore-mark --nfmask "$MASK_HEX" --ctmask "$MASK_HEX"
    ipt mangle OUTPUT -m conntrack --ctdir REPLY -m comment --comment "${SYS_TAG}:global" \
        -j CONNMARK --restore-mark --nfmask "$MASK_HEX" --ctmask "$MASK_HEX"
    KEEP_GLOBAL="--ctdir REPLY .*--nfmask $MASK_HEX "
else
    KEEP_GLOBAL='^$'    # no FOREIGN tunnel left here: keep none
fi

# Then drop every other global rule: one with a different mask (the tunnel
# count changed; a stale wider mask keeps clobbering mark bits that belong to
# other tools) or the pre-1.4 form without --ctdir. The new rules go in first,
# so replies are never left without a restore rule in between.
( iptables-save -t mangle 2>/dev/null || true ) \
| grep -- "--comment \"${SYS_TAG}:global\"" \
| grep -v -- "$KEEP_GLOBAL" \
| sed -e 's/^-A /-D /' \
| while IFS= read -r rule; do
    [ -n "$rule" ] || continue
    eval "iptables -t mangle $rule" 2>/dev/null || true
  done

# ----------------------------------------------------------------- mimic --
# One mimic instance per network interface, configured in
# /etc/mimic/<iface>.conf. This script owns only its marked block in there;
# interfaces that had a block but no longer need one get it removed.
MIMIC_FILES=("$MIMIC_DIR"/*.conf)
MIMIC_HAD=""
if [ "${#MIMIC_FILES[@]}" -gt 0 ]; then
    MIMIC_HAD="$(grep -lF -- "$MIMIC_BEGIN" "${MIMIC_FILES[@]}" 2>/dev/null \
        | sed 's#.*/##; s/\.conf$//' || true)"
fi
if [ -n "$MIMIC_WANT" ] && ! command -v mimic >/dev/null 2>&1; then
    log "ERROR: a tunnel uses fake TCP but mimic is not installed. Run legendary-gre.sh, option 1."
fi
for ifc in $( { awk '{print $1}' <<< "$MIMIC_WANT"; printf '%s\n' "$MIMIC_HAD"; } | awk 'NF && !s[$0]++' ); do
    [ "$ifc" = "?" ] && { log "ERROR: no route to a fake-TCP peer, mimic not configured"; continue; }
    lines="$(awk -v i="$ifc" '$1 == i {sub(/^[^ ]+ /, ""); print}' <<< "$MIMIC_WANT")"
    changed=0
    mimic_set_block "$ifc" "$lines" && changed=1
    command -v mimic >/dev/null 2>&1 && mimic_apply "$ifc" "$changed"
done

exit 0
UPEOF
    chmod 700 "$UP_SCRIPT"
}

write_down_script() {
    cat > "$DOWN_SCRIPT" <<DOWNSTAMP
#!/bin/bash
$HELPER_STAMP
DOWNSTAMP
    cat >> "$DOWN_SCRIPT" <<'DOWNEOF'
# Tears every managed tunnel down. Run by "systemctl stop legendary-gre".
set -uo pipefail

BASE_DIR="/etc/legendary-gre"
TUN_DIR="$BASE_DIR/tunnels"

for table in filter nat mangle raw; do
    ( iptables-save -t "$table" 2>/dev/null || true ) \
    | grep -- '--comment "LEGENDARY_GRE_' \
    | sed -e 's/^-A /-D /' \
    | while IFS= read -r rule; do
        eval "iptables -t $table $rule" 2>/dev/null || true
      done
done

shopt -s nullglob
for CONF in "$TUN_DIR"/*.conf; do
    TUN_NAME=""; MARK=""; RT_TABLE=""
    # shellcheck disable=SC1090
    . "$CONF"
    [ -n "$TUN_NAME" ] || continue

    if [ -n "$RT_TABLE" ]; then
        # Read the mark spec back rather than rebuilding it: "ip rule del"
        # only matches when the mark and its mask are given exactly as stored,
        # and the mask depends on how many tunnels existed at the time.
        for _ in 1 2 3 4 5 6 7 8; do
            line="$(ip rule show 2>/dev/null | grep -E "lookup $RT_TABLE( |\$)" | head -1 || true)"
            [ -n "$line" ] || break
            spec="$(printf '%s' "$line" | sed -n 's/.*fwmark \([^ ]*\).*/\1/p')"
            if [ -n "$spec" ]; then
                ip rule del fwmark "$spec" lookup "$RT_TABLE" 2>/dev/null || break
            else
                ip rule del lookup "$RT_TABLE" 2>/dev/null || break
            fi
        done
        ip route flush table "$RT_TABLE" 2>/dev/null || true
    fi

    ip tunnel del "$TUN_NAME" 2>/dev/null || ip link del "$TUN_NAME" 2>/dev/null || true
done

# FOU receivers this script opened. The list stays on disk: the next start
# rebuilds it anyway. mimic configs are left alone -- they only hold filters,
# and the next start rewrites them if anything changed.
if [ -f "$BASE_DIR/fou.ports" ]; then
    while IFS= read -r p; do
        [ -n "$p" ] && ip fou del port "$p" 2>/dev/null
    done < "$BASE_DIR/fou.ports"
fi
exit 0
DOWNEOF
    chmod 700 "$DOWN_SCRIPT"
}

write_service() {
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Legendary GRE Tunnels (real client IP preserving)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$UP_SCRIPT
ExecStop=-$DOWN_SCRIPT

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

# ------------------------------------------------------------- migration ---

# v1.1.x kept a single /etc/legendary-gre/state and a port-forward database
# with no tunnel column. Convert both, once, so an existing install keeps
# working after the upgrade without anyone re-entering anything.
migrate_legacy_state() {
    [ -f "$LEGACY_STATE" ] || return 0

    clear_tunnel_vars
    # shellcheck disable=SC1090
    . "$LEGACY_STATE"
    if [ -z "${TUN_NAME:-}" ]; then
        rm -f "$LEGACY_STATE"
        return 0
    fi

    echo "[i] Migrating the v1.1 single-tunnel config to the multi-tunnel layout."
    MARK="${MARK:-1}"
    RT_TABLE="${RT_TABLE:-100}"
    MTU="${MTU:-$DEFAULT_MTU}"
    save_tunnel

    # Port forwards gain a leading tunnel column.
    if [ -s "$PF_DB" ]; then
        local tmp
        tmp="$(mktemp)"
        awk -F'|' -v t="$TUN_NAME" 'NF {
            if (NF >= 5) { print $0 }
            else if (NF == 4) { print t "|" $1 "|" $2 "|" $3 "|" $4 }
            else if (NF == 3) { print t "|" $1 "|" $2 "|" $3 "|" }
        }' "$PF_DB" > "$tmp"
        mv "$tmp" "$PF_DB"
        chmod 600 "$PF_DB"
    fi

    rm -f "$LEGACY_STATE"
    echo "[i] Done: tunnel '$TUN_NAME' is now $TUN_DIR/$TUN_NAME.conf"
    echo
}

# ------------------------------------------------------------ create flow ---

create_tunnel() {
    local detected role iran_ip foreign_ip idx mtu_in extra existing reuse
    local conflict yn2 target

    echo
    echo "================================================"
    echo "            Add / Reconfigure a tunnel"
    echo "================================================"

    # Reconfigure an existing one, or set up a new one.
    #
    # The chosen tunnel is tracked in its own variable, never in TUN_NAME:
    # listing the tunnels below calls load_tunnel, which overwrites TUN_NAME
    # with whatever it read last. Deciding "new or existing?" from TUN_NAME
    # would therefore always see the last listed tunnel and silently
    # reconfigure it instead of adding a new one.
    target=""
    idx=""
    if [ "$(tunnel_count)" -gt 0 ]; then
        echo "Configured tunnels:"
        while IFS= read -r t; do
            [ -n "$t" ] || continue
            load_tunnel "$t" && printf "  %-10s %-8s %s <-> %s\n" "$t" "$SIDE" "$LOCAL_IP" "$REMOTE_IP"
        done < <(tunnel_names)
        echo
        read_choice "Reconfigure one of these instead of adding a new tunnel? [y/N]: " reuse
        if [[ "${reuse:-N}" =~ ^[Yy]$ ]]; then
            pick_tunnel existing "Tunnel to reconfigure" || return 0
            target="$existing"
            idx="${target#legend}"
        fi
    fi

    if [ -z "$target" ]; then
        if ! idx="$(next_free_index)"; then
            echo "All $MAX_TUNNELS tunnel slots are in use. Remove one first."
            return 0
        fi
        target="legend$idx"
        echo
        echo "[i] Adding a new tunnel in slot $idx: $target"
    fi

    if ! [[ "$idx" =~ ^[0-9]+$ ]]; then
        echo "[!] Could not work out a slot index for '$target'."
        return 0
    fi

    # Remember what an existing tunnel already uses, so reconfiguring it
    # without changing its endpoints keeps its subnet instead of renumbering a
    # working pair behind the other server's back.
    local old_local="" old_remote="" old_net="" old_side="" old_table="" old_mtu=""
    local old_transport="" old_port=""
    if [ -f "$TUN_DIR/$target.conf" ] && load_tunnel "$target" && [ -n "$TUN_LOCAL_IP" ]; then
        old_local="$LOCAL_IP"; old_remote="$REMOTE_IP"; old_side="$SIDE"; old_table="$RT_TABLE"
        old_mtu="$MTU"; old_transport="${TRANSPORT:-gre}"; old_port="${ENCAP_PORT:-}"
        old_net="$(int_to_ip $(( $(ip_to_int "$TUN_LOCAL_IP") & ~3 )))"
    fi

    clear_tunnel_vars
    TUN_NAME="$target"

    echo
    echo "1) IRAN server    (clients connect here)"
    echo "2) FOREIGN server (traffic exits here)"
    read_choice "Select server role [1/2]: " role
    case "$role" in
        1) SIDE="IRAN" ;;
        2) SIDE="FOREIGN" ;;
        *) echo "Invalid role."; return 0 ;;
    esac

    detected="$(detect_local_ip)"
    echo
    [ -n "$detected" ] && echo "Detected public IP of this server: $detected"

    read_choice "Enter IRAN server public IP: " iran_ip
    valid_ip "$iran_ip" || { echo "Invalid IP."; return 0; }
    read_choice "Enter FOREIGN server public IP: " foreign_ip
    valid_ip "$foreign_ip" || { echo "Invalid IP."; return 0; }

    if [ "$SIDE" = "IRAN" ]; then
        LOCAL_IP="$iran_ip"; REMOTE_IP="$foreign_ip"
    else
        LOCAL_IP="$foreign_ip"; REMOTE_IP="$iran_ip"
    fi

    # Catches the classic typo: an address that is not actually on this box
    # produces a tunnel that comes up fine and never passes a packet.
    if ! ip_is_local "$LOCAL_IP"; then
        echo
        echo "[!] $LOCAL_IP is NOT configured on any interface of this server."
        [ -n "$detected" ] && echo "    This server appears to be $detected."
        read_choice "Continue anyway? [y/N]: " yn2
        [[ "${yn2:-N}" =~ ^[Yy]$ ]] || { echo "Aborted."; return 0; }
    fi

    # The tunnel's /30 has to be identical on both servers, and each server
    # only knows its own tunnels. Taking it from the local slot number (as
    # v1.2 did) only worked while both ends happened to be in the same slot:
    # a server with two tunnels puts the second in slot 1, while the far end
    # may already be using slots 0 and 1 and puts it in slot 2.
    #
    # So it is derived from the two public IPs instead, in their IRAN/FOREIGN
    # order, which both servers are given the same way. Same two IPs in, same
    # /30 out, on either end, with nothing to coordinate. Interface name, mark
    # and routing table never leave this server, so they stay slot-based.
    local derived def_net net_in net hit base
    derived="$(pair_subnet "$iran_ip" "$foreign_ip")"
    if [ -n "$old_net" ] && [ "$old_local" = "$LOCAL_IP" ] && [ "$old_remote" = "$REMOTE_IP" ]; then
        def_net="$old_net"
    else
        def_net="$derived"
    fi

    echo
    echo "Tunnel subnet - must be the SAME /30 on both servers."
    echo "  For $iran_ip (IRAN) <-> $foreign_ip (FOREIGN) both servers derive"
    echo "  $derived/30 on their own, so pressing Enter on both is enough."
    if [ "$def_net" != "$derived" ]; then
        echo "  This tunnel currently uses $def_net/30; Enter keeps it."
    fi
    read_choice "Tunnel subnet [$def_net/30]: " net_in
    net="${net_in:-$def_net}"
    net="${net%/30}"
    if ! valid_ip "$net" || [ $(( $(ip_to_int "$net") & 3 )) -ne 0 ]; then
        echo "Invalid subnet. Give the network address of a /30, e.g. $derived"
        return 0
    fi

    if hit="$(subnet_conflict "$net" "$TUN_NAME")"; then
        echo
        echo "[!] $net/30 overlaps something already on this server: $hit"
        echo "    Pick another /30 here, and enter the SAME value on the other server."
        return 0
    fi

    # FOREIGN side takes .1 and IRAN side .2, as before.
    base="$(ip_to_int "$net")"
    if [ "$SIDE" = "IRAN" ]; then
        TUN_LOCAL_IP="$(int_to_ip $((base + 2)))"; TUN_PEER_IP="$(int_to_ip $((base + 1)))"
    else
        TUN_LOCAL_IP="$(int_to_ip $((base + 1)))"; TUN_PEER_IP="$(int_to_ip $((base + 2)))"
    fi
    MARK=$((idx + 1))
    RT_TABLE=$((100 + idx))

    # How the tunnel travels between the two servers. All three are the same
    # kernel GRE device, so real-IP routing, relays and port forwards behave
    # the same; only what the packets look like on the wire changes, which
    # is what counts on a route that throttles GRE, or everything but TCP.
    local tr_in tr_num=1
    case "${old_transport:-gre}" in fou) tr_num=2 ;; faketcp) tr_num=3 ;; esac
    echo
    echo "Transport - must be the SAME on both servers:"
    echo "  1) GRE                (IP protocol 47, the lightest)"
    echo "  2) GRE over UDP       (FOU: for routes that block or throttle GRE)"
    echo "  3) GRE over fake TCP  (FOU + mimic: for routes where only TCP passes cleanly)"
    read_choice "Transport [1-3, default $tr_num]: " tr_in
    case "${tr_in:-$tr_num}" in
        1) TRANSPORT="gre" ;;
        2) TRANSPORT="fou" ;;
        3) TRANSPORT="faketcp" ;;
        *) echo "Invalid transport."; return 0 ;;
    esac

    ENCAP_PORT=""
    if [ "$TRANSPORT" != "gre" ]; then
        local dport def_port port_in other
        dport="$(pair_port "$iran_ip" "$foreign_ip")"
        def_port="$dport"
        if [ -n "$old_port" ] && [ "$old_local" = "$LOCAL_IP" ] && [ "$old_remote" = "$REMOTE_IP" ]; then
            def_port="$old_port"
        fi
        echo
        echo "Tunnel port - must be the SAME on both servers. For these two IPs both"
        echo "  servers derive $dport on their own, so pressing Enter on both is enough."
        if [ "$def_port" != "$dport" ]; then
            echo "  This tunnel currently uses $def_port; Enter keeps it."
        fi
        read_choice "Tunnel port [$def_port]: " port_in
        ENCAP_PORT="${port_in:-$def_port}"
        if ! [[ "$ENCAP_PORT" =~ ^[0-9]+$ ]] || [ "$ENCAP_PORT" -lt 1024 ] || [ "$ENCAP_PORT" -gt 65535 ]; then
            echo "Invalid port. Use 1024-65535."
            return 0
        fi
        other="$(grep -lsxF "ENCAP_PORT=\"$ENCAP_PORT\"" "$TUN_DIR"/*.conf \
            | sed 's#.*/##; s/\.conf$//' | grep -vxF "$TUN_NAME" | head -1 || true)"
        if [ -n "$other" ]; then
            echo "[!] $other already uses port $ENCAP_PORT on this server."
            echo "    Pick another port, and enter the SAME value on the other server."
            return 0
        fi
        # This tunnel's own FOU receiver shows up as a listener, so only a
        # port it does not already hold is checked.
        if [ "$ENCAP_PORT" != "$old_port" ] && port_busy "$ENCAP_PORT"; then
            echo "[!] Something on this server already listens on port $ENCAP_PORT:"
            ss -Hlntup "sport = :$ENCAP_PORT" 2>/dev/null | sed 's/^/      /' || true
            echo "    Pick another port, and enter the SAME value on the other server."
            return 0
        fi
    fi

    if [ "$TRANSPORT" = "faketcp" ]; then
        install_if_missing ethtool ethtool || return 0
        ensure_mimic || return 0
    fi

    # The MTU has to fit in one packet of the link that carries the tunnel
    # (its MTU minus what the transport adds). Above that every full-size
    # packet has to be fragmented, so it is refused rather than accepted.
    local max_mtu min_mtu=1280 def_mtu="$DEFAULT_MTU" ovh
    ovh="$(transport_overhead "$TRANSPORT")"
    max_mtu="$(tunnel_max_mtu "$REMOTE_IP" "$TRANSPORT")"
    if [ "$max_mtu" -lt "$min_mtu" ]; then min_mtu=576; fi
    # A tuned MTU is kept, unless the transport changed: then its maximum,
    # which both servers arrive at the same way.
    if [ "$old_transport" = "$TRANSPORT" ] && [[ "$old_mtu" =~ ^[0-9]+$ ]] \
       && [ "$old_mtu" -ge "$min_mtu" ] && [ "$old_mtu" -le "$max_mtu" ]; then
        def_mtu="$old_mtu"
    fi
    if [ "$def_mtu" -gt "$max_mtu" ]; then def_mtu="$max_mtu"; fi

    echo
    echo "Tunnel MTU - use the SAME value on both servers (at most $max_mtu here)."
    read_choice "Tunnel MTU [$def_mtu]: " mtu_in
    MTU="${mtu_in:-$def_mtu}"
    if ! [[ "$MTU" =~ ^[0-9]+$ ]] || [ "$MTU" -lt "$min_mtu" ] || [ "$MTU" -gt "$max_mtu" ]; then
        echo "Invalid MTU. Use $min_mtu-$max_mtu: this transport adds $ovh bytes, so a bigger"
        echo "value does not fit in one packet of the $((max_mtu + ovh))-byte link underneath."
        return 0
    fi

    EXTRA_PUBLIC_IPS=""
    if [ "$SIDE" = "IRAN" ]; then
        echo
        echo "Port-forwards are published on every address of the default-route"
        echo "interface. Add extra addresses here only if this server has a routed"
        echo "IP that does not show up in 'ip addr' (space separated, or leave empty)."
        read_choice "Extra public IPs []: " extra
        EXTRA_PUBLIC_IPS="$extra"
    fi

    # A GRE tunnel is identified by its endpoints, not its name. Another tunnel
    # on the same local/remote pair -- typically one left over from a different
    # script -- makes the kernel refuse this one with EEXIST.
    conflict="$(ip -d tunnel show 2>/dev/null \
        | grep -i 'gre' \
        | grep -F "remote $REMOTE_IP" \
        | grep -F "local $LOCAL_IP" \
        | grep -v "^${TUN_NAME}:" || true)"
    if [ -n "$conflict" ]; then
        echo
        echo "[!] Another GRE tunnel already uses these endpoints:"
        printf '      %s\n' "$conflict"
        echo "    The kernel allows only one GRE tunnel per local/remote pair."
        echo
        read_choice "Delete the conflicting tunnel now? [y/N]: " yn2
        if [[ "${yn2:-N}" =~ ^[Yy]$ ]]; then
            printf '%s\n' "$conflict" | awk -F: '{print $1}' | while read -r old; do
                [ -n "$old" ] || continue
                echo "    removing $old"
                ip tunnel del "$old" 2>/dev/null || ip link del "$old" 2>/dev/null || true
            done
        else
            echo "Aborted. Remove it yourself with:  ip tunnel del <name>"
            return 0
        fi
    fi

    # The up-script only ever adds. Reconfiguring therefore has to clear what
    # the old config left live first, or it survives next to the new state:
    # a DNAT to the old peer address stays first in the chain and keeps
    # winning, and "ip addr replace" adds the new address without removing
    # the old one. If the addressing, endpoints or role changed, the link is
    # rebuilt from scratch; otherwise it stays up and only the port-forward
    # rules are cleared, since those are rebuilt from the database anyway
    # (and a dropped extra public IP must not leave its DNAT behind).
    if [ -n "$old_net" ]; then
        if [ "$old_net" != "$net" ] || [ "$old_local" != "$LOCAL_IP" ] \
           || [ "$old_remote" != "$REMOTE_IP" ] || [ "$old_side" != "$SIDE" ] \
           || [ "$old_transport" != "$TRANSPORT" ] || [ "$old_port" != "$ENCAP_PORT" ]; then
            echo
            echo "[i] Addressing or transport changed - rebuilding $TUN_NAME from scratch."
            teardown_tunnel_live "$TUN_NAME" "$old_table"
        else
            remove_tagged_rules "${PF_TAG}:${TUN_NAME}:"
        fi
    fi

    save_tunnel
    write_up_script
    write_down_script
    write_service

    echo
    if "$UP_SCRIPT"; then
        systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true
        echo
        echo "================================================"
        echo "                   Configured"
        echo "================================================"
        echo "Tunnel      : $TUN_NAME   (slot $idx of $MAX_TUNNELS)"
        echo "Role        : $SIDE"
        echo "Local  WAN  : $LOCAL_IP"
        echo "Remote WAN  : $REMOTE_IP"
        echo "Tunnel IP   : $TUN_LOCAL_IP   peer: $TUN_PEER_IP"
        echo "Subnet      : $net/30   (the other server must show the same)"
        if [ "$TRANSPORT" = "gre" ]; then
            echo "Transport   : GRE   (the other server must show the same)"
        else
            echo "Transport   : $(transport_label "$TRANSPORT"), port $ENCAP_PORT   (same on the other server)"
        fi
        echo "MTU         : $MTU"
        if [ "$SIDE" = "FOREIGN" ]; then
            echo "Return path : fwmark $(printf '0x%x' "$MARK"), routing table $RT_TABLE"
        fi
        echo "Persistence : enabled ($SERVICE_NAME)"
        echo
        echo "Run the same script on the other server with the other role."
        echo "Then test:  ping -c4 $TUN_PEER_IP"
        case "$TRANSPORT" in
            fou) echo "If a firewall or security group sits in front: allow UDP $ENCAP_PORT on both." ;;
            faketcp) echo "If a firewall or security group sits in front: allow TCP and UDP $ENCAP_PORT on both." ;;
        esac

        # A server with tunnels in both roles is a hop in a chain.
        local rl
        rl="$(relay_pairs)"
        if [ -n "$rl" ]; then
            echo
            echo "Relay - this server passes these on (a hop in a chain):"
            print_relays "$rl"
        elif [ -n "$(incoming_tunnels)" ] && grep -qs '^SIDE="IRAN"' "$TUN_DIR"/*.conf; then
            echo
            echo "[i] This server has incoming and outgoing tunnels. To pass traffic from"
            echo "    an incoming one on, add a port forward on the outgoing tunnel"
            echo "    (option 4) published on all addresses."
        fi
    else
        echo "[!] Setup script failed. See the error above."
    fi
}

# ---------------------------------------------------------------- status ---

show_status() {
    echo
    echo "================ Tunnels =========================="
    if [ "$(tunnel_count)" -eq 0 ]; then
        echo "No tunnels configured."
    else
        printf "%-10s %-8s %-16s %-16s %-14s %-14s %s\n" \
            "Name" "Role" "Local WAN" "Remote WAN" "Tunnel IP" "Transport" "Link"
        while IFS= read -r t; do
            [ -n "$t" ] || continue
            load_tunnel "$t" || continue
            local up="DOWN" trs="${TRANSPORT:-gre}"
            ip link show "$t" >/dev/null 2>&1 && up="up"
            [ "$trs" = "gre" ] || trs="$trs/$ENCAP_PORT"
            printf "%-10s %-8s %-16s %-16s %-14s %-14s %s\n" \
                "$t" "$SIDE" "$LOCAL_IP" "$REMOTE_IP" "$TUN_LOCAL_IP" "$trs" "$up"
        done < <(tunnel_names)
    fi

    echo
    echo "================ Service =========================="
    if [ -f "$SERVICE_FILE" ]; then
        echo "enabled : $(systemctl is-enabled "$SERVICE_NAME" 2>/dev/null || echo no)"
        echo "active  : $(systemctl is-active "$SERVICE_NAME" 2>/dev/null || echo no)"
        echo "(oneshot units correctly report 'active (exited)')"
    else
        echo "Not installed."
    fi

    echo
    echo "================ Managed rules ===================="
    ( iptables-save 2>/dev/null || true ) | grep -c -- "--comment \"$TAG_PREFIX" \
        | sed 's/^/rules: /' || echo "rules: 0"

    echo
    echo "================ Return routing ==================="
    local any=0
    while IFS= read -r t; do
        [ -n "$t" ] || continue
        load_tunnel "$t" || continue
        [ "$SIDE" = "FOREIGN" ] || continue
        any=1
        printf "  %-10s mark %-6s table %-5s %s\n" "$t" \
            "$(printf '0x%x' "$MARK")" "$RT_TABLE" \
            "$(ip route show table "$RT_TABLE" 2>/dev/null | head -1)"
    done < <(tunnel_names)
    [ "$any" -eq 1 ] || echo "  (no FOREIGN-side tunnels on this server)"

    # Only meaningful on a server with tunnels in both roles.
    if [ -n "$(incoming_tunnels)" ] && grep -qs '^SIDE="IRAN"' "$TUN_DIR"/*.conf; then
        echo
        echo "================ Relay (chain hop) ================"
        local rl
        rl="$(relay_pairs)"
        if [ -n "$rl" ]; then
            print_relays "$rl"
        else
            echo "  nothing relayed yet: add a port forward on the outgoing tunnel,"
            echo "  published on all addresses (option 4)"
        fi
    fi
    return 0
}

# -------------------------------------------------------------- diagnose ---

diagnose() {
    local ok="  [ OK ]" bad="  [FAIL]" warn="  [WARN]"
    local t

    if [ "$(tunnel_count)" -eq 0 ]; then
        echo "No tunnels configured. Use option 1 first."
        return 0
    fi

    echo
    echo "================ Shared checks ===================="
    if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)" = "1" ]; then
        echo "$ok ip_forward enabled"
    else
        echo "$bad ip_forward disabled"
    fi

    local rpf
    rpf="$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || echo ?)"
    [ "$rpf" = "1" ] \
        && echo "$warn rp_filter=1 (strict) -- can drop real client IPs; 2 is wanted" \
        || echo "$ok rp_filter=$rpf on all"

    # The rules that historically broke things.
    if ( iptables-save -t nat 2>/dev/null || true ) | grep -q '^-A POSTROUTING -j MASQUERADE$'; then
        echo "$bad catch-all MASQUERADE present -- this REWRITES every client IP"
        echo "       remove with: iptables -t nat -D POSTROUTING -j MASQUERADE"
    else
        echo "$ok no catch-all MASQUERADE"
    fi
    if ( iptables-save -t nat 2>/dev/null || true ) | grep -qE '^-A PREROUTING -j DNAT'; then
        echo "$bad catch-all DNAT present -- redirects ALL inbound traffic (can cut SSH)"
    else
        echo "$ok no catch-all DNAT"
    fi
    if ( iptables-save -t filter 2>/dev/null || true ) | grep -qE '^-A INPUT -p icmp -j DROP$'; then
        echo "$warn blanket 'DROP icmp' present -- ping through a tunnel will fail"
    fi

    while IFS= read -r t; do
        [ -n "$t" ] || continue
        load_tunnel "$t" || continue
        echo
        echo "================ $t ($SIDE) ==================="

        if ip link show "$TUN_NAME" >/dev/null 2>&1; then
            echo "$ok interface exists"
            grep -q "remote $REMOTE_IP" <<< "$(ip -d link show "$TUN_NAME" 2>/dev/null || true)" \
                && echo "$ok remote endpoint is $REMOTE_IP" \
                || echo "$bad remote endpoint does NOT match $REMOTE_IP"
            grep -qF "$TUN_LOCAL_IP/" <<< "$(ip -4 -o addr show "$TUN_NAME" 2>/dev/null || true)" \
                && echo "$ok tunnel address $TUN_LOCAL_IP assigned" \
                || echo "$bad tunnel address $TUN_LOCAL_IP missing"
        else
            echo "$bad interface $TUN_NAME does not exist"
        fi

        local trd="${TRANSPORT:-gre}" wd
        wd="$(ip route get "$REMOTE_IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
        if [ "$trd" = "gre" ]; then
            echo "$ok transport: GRE"
        else
            echo "$ok transport: $(transport_label "$trd"), port $ENCAP_PORT"
            grep -qE "encap fou encap-sport $ENCAP_PORT ?encap-dport $ENCAP_PORT( |\$)" \
                <<< "$(ip -d link show "$TUN_NAME" 2>/dev/null || true)" \
                && echo "$ok GRE is wrapped in UDP port $ENCAP_PORT" \
                || echo "$bad $TUN_NAME is not wrapped in UDP $ENCAP_PORT. Restart: systemctl restart $SERVICE_NAME"
            grep -qE "^port $ENCAP_PORT ipproto 47( |\$)" <<< "$(ip fou show 2>/dev/null || true)" \
                && echo "$ok FOU receiver open on UDP $ENCAP_PORT" \
                || echo "$bad no FOU receiver on UDP $ENCAP_PORT: everything arriving is dropped"
        fi
        if [ "$trd" = "faketcp" ]; then
            local want_f
            if [ "$SIDE" = "FOREIGN" ]; then want_f="local=$LOCAL_IP:$ENCAP_PORT"; else want_f="remote=$REMOTE_IP:$ENCAP_PORT"; fi
            if ! have_cmd mimic; then
                echo "$bad mimic is not installed. Run option 1 for $TUN_NAME again."
            else
                grep -qF "filter = $want_f" "$MIMIC_DIR/${wd:-none}.conf" 2>/dev/null \
                    && echo "$ok mimic filter $want_f in $MIMIC_DIR/$wd.conf" \
                    || echo "$bad mimic filter $want_f missing. Restart: systemctl restart $SERVICE_NAME"
                systemctl is-active --quiet "mimic@$wd" 2>/dev/null \
                    && echo "$ok mimic@$wd running" \
                    || echo "$bad mimic@$wd not running. Check: journalctl -u mimic@$wd -n 30"
            fi
            if grep -q 'tx-checksum-ip-generic: off' <<< "$(ethtool -k "$TUN_NAME" 2>/dev/null || true)"; then
                echo "$ok checksum offload off on $TUN_NAME"
            else
                echo "$bad checksum offload is on: ping works but TCP through the tunnel fails."
                echo "       Restart: systemctl restart $SERVICE_NAME"
            fi
        fi

        local maxm livem
        maxm="$(tunnel_max_mtu "$REMOTE_IP" "$trd")"
        livem="$(cat "/sys/class/net/$TUN_NAME/mtu" 2>/dev/null || echo '?')"
        if [[ "${MTU:-}" =~ ^[0-9]+$ ]] && [ "$MTU" -gt "$maxm" ]; then
            echo "$bad MTU $MTU is more than $trd over this link can carry (max $maxm)"
            echo "       Run option 1 for $TUN_NAME with MTU $maxm or lower, the same on both servers."
        else
            echo "$ok MTU ${MTU:-?} (live $livem, max $maxm) - must match the other server"
        fi

        if [ "$SIDE" = "FOREIGN" ]; then
            local mh
            mh="$(printf '0x%x' "$MARK")"
            grep -q "fwmark $mh.*lookup $RT_TABLE" <<< "$(ip rule show 2>/dev/null || true)" \
                && echo "$ok fwmark $mh -> table $RT_TABLE" \
                || echo "$bad fwmark rule MISSING -- replies will not return via this tunnel"
            grep -q "default" <<< "$(ip route show table "$RT_TABLE" 2>/dev/null || true)" \
                && echo "$ok table $RT_TABLE has a default route" \
                || echo "$bad table $RT_TABLE has no default route"
            ( iptables-save -t mangle 2>/dev/null || true ) | grep -q "${SYS_TAG}:${TUN_NAME}" \
                && echo "$ok CONNMARK marking rule present" \
                || echo "$bad CONNMARK rule missing"
        fi

        if [ "$SIDE" = "IRAN" ]; then
            local n nr
            n="$( ( iptables-save -t nat 2>/dev/null || true ) | grep -c "\"$PF_TAG:$TUN_NAME:" || true )"
            nr="$( ( iptables-save -t nat 2>/dev/null || true ) | grep "\"$PF_TAG:$TUN_NAME:" | grep -c -- " -i " || true )"
            if [ "$nr" -gt 0 ]; then
                echo "$ok $n port-forward DNAT rules ($nr of them relay incoming-tunnel traffic)"
            else
                echo "$ok $n port-forward DNAT rules"
            fi
        fi

        if ping -c 2 -W 2 "$TUN_PEER_IP" >/dev/null 2>&1; then
            echo "$ok peer $TUN_PEER_IP answers ping"
        else
            echo "$warn peer $TUN_PEER_IP does not answer ping. Usually one of:"
            echo "       - the other server has no tunnel for $LOCAL_IP yet"
            echo "       - the other server uses a different tunnel subnet; both"
            echo "         must use the same /30 (here: $TUN_LOCAL_IP <-> $TUN_PEER_IP)"
            echo "       - the other server uses another transport or port (both: $trd${ENCAP_PORT:+ $ENCAP_PORT})"
            case "$trd" in
                gre)     echo "       - GRE (IP protocol 47) is blocked by a provider firewall" ;;
                fou)     echo "       - UDP $ENCAP_PORT is blocked by a provider firewall" ;;
                faketcp) echo "       - TCP $ENCAP_PORT is blocked, or mimic is not running on the other server" ;;
            esac
            echo "       TCP test instead:  nc -zv $TUN_PEER_IP 22"

            # Tunnels made before v1.3 took their subnet from the local slot,
            # so the two ends can disagree. Name the value both would derive.
            local d_iran d_foreign d_net cur_net
            if [ "$SIDE" = "IRAN" ]; then d_iran="$LOCAL_IP"; d_foreign="$REMOTE_IP"
            else d_iran="$REMOTE_IP"; d_foreign="$LOCAL_IP"; fi
            d_net="$(pair_subnet "$d_iran" "$d_foreign")"
            cur_net="$(int_to_ip $(( $(ip_to_int "$TUN_LOCAL_IP") & ~3 )))"
            if [ "$cur_net" != "$d_net" ]; then
                echo "       This tunnel is on $cur_net/30, but for its two IPs both"
                echo "       servers derive $d_net/30. Run option 1 on BOTH servers"
                echo "       for this pair and enter $d_net as the subnet."
            fi
        fi
    done < <(tunnel_names)

    local rl
    rl="$(relay_pairs)"
    if [ -n "$rl" ]; then
        echo
        echo "================ Relay (chain hop) ================"
        if [ "$(grep -F -- "\"${SYS_TAG}:global\"" <<< "$(iptables-save -t mangle 2>/dev/null || true)" \
             | grep -c -- "--ctdir REPLY" || true)" -gt 0 ]; then
            echo "$ok mark restore is reply-only, so relayed packets keep their route"
        else
            echo "$bad mark restore is not reply-only: relayed connections loop back"
            echo "       into the tunnel they came from. Restart: systemctl restart $SERVICE_NAME"
        fi
        local in_tun in_remote in_ip proto port out_tun out_peer out_port sflag
        while read -r in_tun in_remote in_ip proto port out_tun out_peer out_port; do
            [ -n "${in_tun:-}" ] || continue
            if [ "$(grep -F -- " -i $in_tun " <<< "$(iptables-save -t nat 2>/dev/null || true)" \
                 | grep -F -- "--dport $port " | grep -cF -- "--to-destination $out_peer:$out_port" || true)" -gt 0 ]; then
                echo "$ok $in_tun $in_ip:$port/$proto -> $out_tun $out_peer:$out_port"
            else
                echo "$bad relay rule missing: $in_tun $in_ip:$port/$proto -> $out_tun"
            fi
            sflag="-t"
            if [ "$proto" = "udp" ]; then sflag="-u"; fi
            if have_cmd ss && [ -n "$(ss -Hln "$sflag" "sport = :$port" 2>/dev/null || true)" ]; then
                echo "$warn a local service also listens on $port/$proto. What arrives"
                echo "       through $in_tun on that port is relayed, not delivered to it."
            fi
        done <<< "$rl"
    fi

    if [ -r /proc/sys/net/netfilter/nf_conntrack_count ]; then
        echo
        echo "conntrack: $(cat /proc/sys/net/netfilter/nf_conntrack_count)/$(cat /proc/sys/net/netfilter/nf_conntrack_max)"
    fi
}

# ---------------------------------------------------------- port forwards ---

list_port_forwards() {
    echo
    echo "================ Saved port forwards =============="
    if [ -s "$PF_DB" ]; then
        printf "%-4s %-10s %-8s %-14s %-14s %s\n" \
            "#" "Tunnel" "Proto" "Public port" "Target port" "Bound to"
        local i=0 inc bound
        inc="$(incoming_tunnels)"
        while IFS='|' read -r t proto lport tport bindip; do
            [ -n "${t:-}" ] || continue
            i=$((i + 1))
            bound="${bindip:-all public IPs}"
            if [ -z "${bindip:-}" ] && [ -n "$inc" ] && [ "$(conf_get "$t" SIDE)" = "IRAN" ]; then
                bound="all public IPs + relay from ${inc// /, }"
            fi
            printf "%-4s %-10s %-8s %-14s %-14s %s\n" \
                "$i" "$t" "$proto" "$lport" "$tport" "$bound"
        done < "$PF_DB"
    else
        echo "None."
    fi
    echo
    echo "================ Active rules ====================="
    ( iptables-save 2>/dev/null || true ) | grep -- "--comment \"$PF_TAG" \
        || echo "None active."
}

add_port_forward() {
    local tun lport tport proto_sel bindip ip_sel n yn

    pick_tunnel tun "Tunnel to forward into" || return 0
    load_tunnel "$tun" || return 0

    if [ "$SIDE" != "IRAN" ]; then
        echo "Port forwards are configured on the IRAN side of a tunnel."
        echo "'$tun' is the $SIDE side here."
        return 0
    fi
    if ! ip link show "$TUN_NAME" >/dev/null 2>&1; then
        echo "Tunnel $TUN_NAME is not up."
        return 0
    fi

    echo
    read_choice "Public port on this server: " lport
    valid_port "$lport" || { echo "Invalid port."; return 0; }

    if [ "$lport" = "22" ]; then
        echo "[!] Forwarding port 22 will send your SSH to the other server."
        read_choice "    Really do that? [y/N]: " yn
        [[ "${yn:-N}" =~ ^[Yy]$ ]] || return 0
    fi

    read_choice "Destination port on the FOREIGN server [$lport]: " tport
    tport="${tport:-$lport}"
    valid_port "$tport" || { echo "Invalid port."; return 0; }

    echo
    echo "1) TCP    2) UDP    3) TCP + UDP"
    read_choice "Protocol [1-3]: " proto_sel

    local -a protos=()
    case "$proto_sel" in
        1) protos=(tcp) ;;
        2) protos=(udp) ;;
        3) protos=(tcp udp) ;;
        *) echo "Invalid selection."; return 0 ;;
    esac

    # Which address should answer on this port. With several addresses on the
    # server you usually want the forward on exactly one of them, so the others
    # stay free for whatever else is listening there.
    local -a ips=()
    while IFS= read -r line; do
        [ -n "$line" ] && ips+=("$line")
    done < <(public_ips)

    bindip=""
    if [ "${#ips[@]}" -eq 0 ]; then
        echo
        echo "[!] Could not read this server's public addresses, so there is"
        echo "    nothing to choose from. The forward will be published on"
        echo "    every public address. Check 'ip route show default'."
    elif [ "${#ips[@]}" -gt 1 ]; then
        echo
        echo "This server has more than one public address."
        echo "  0) all of them"
        n=0
        for a in "${ips[@]}"; do
            n=$((n + 1))
            echo "  $n) $a"
        done
        read_choice "Publish this forward on [0-$n, default 0]: " ip_sel
        ip_sel="${ip_sel:-0}"
        if [ "$ip_sel" != "0" ]; then
            if [[ "$ip_sel" =~ ^[0-9]+$ ]] && [ "$ip_sel" -ge 1 ] && [ "$ip_sel" -le "$n" ]; then
                bindip="${ips[$((ip_sel - 1))]}"
            else
                echo "Invalid selection."
                return 0
            fi
        fi
    fi

    local p
    for p in "${protos[@]}"; do
        grep -Fxq "${tun}|${p}|${lport}|${tport}|${bindip}" "$PF_DB" \
            || echo "${tun}|${p}|${lport}|${tport}|${bindip}" >> "$PF_DB"
    done

    "$UP_SCRIPT" >/dev/null
    echo
    echo "[+] $tun: forwarding ${protos[*]} ${lport} -> ${TUN_PEER_IP}:${tport}"
    if [ -n "$bindip" ]; then
        echo "[i] Published on $bindip only. Other addresses of this server are untouched."
    else
        echo "[i] Published on every public address of this server."
    fi
    local inc
    inc="$(incoming_tunnels)"
    if [ -n "$inc" ]; then
        if [ -z "$bindip" ]; then
            echo "[i] Relay: traffic arriving through ${inc// /, } on port ${lport} is passed on too."
        else
            echo "[i] Not relayed: only forwards on all addresses also take traffic"
            echo "    arriving through ${inc// /, }."
        fi
    fi
    echo "[i] No SNAT is applied, so the foreign server sees the real client IP."
    echo "[i] Make sure the FOREIGN server is listening on port ${tport}."
}

delete_port_forward() {
    list_port_forwards
    echo
    local sel tmp total
    total="$(grep -c . "$PF_DB" 2>/dev/null || echo 0)"
    if [ "$total" -eq 0 ]; then
        echo "Nothing to remove."
        return 0
    fi

    # Deleting by line number, not by port: the same port can be published on
    # two addresses and on two different tunnels, so a port is not unique.
    read_choice "Entry number to remove [1-$total]: " sel
    if ! [[ "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "$total" ]; then
        echo "Invalid entry number."
        return 0
    fi

    tmp="$(mktemp)"
    awk -v n="$sel" 'NF { c++ } c != n || !NF' "$PF_DB" > "$tmp"
    mv "$tmp" "$PF_DB"
    chmod 600 "$PF_DB"

    remove_tagged_rules "$PF_TAG"
    "$UP_SCRIPT" >/dev/null
    echo "[+] Removed entry $sel."
}

remove_all_port_forwards() {
    remove_tagged_rules "$PF_TAG"
    : > "$PF_DB"
    echo "[+] All port forwards removed."
}

port_forward_menu() {
    while true; do
        echo
        echo "================================================"
        echo "              Port Forward Manager"
        echo "================================================"
        echo "1) Add port forward"
        echo "2) List"
        echo "3) Delete one"
        echo "4) Remove all"
        echo "0) Back"
        echo
        read_choice "Select [0-4]: " sel
        case "$sel" in
            1) add_port_forward || true; pause ;;
            2) list_port_forwards || true; pause ;;
            3) delete_port_forward || true; pause ;;
            4) remove_all_port_forwards || true; pause ;;
            0) return 0 ;;
            "") echo "Nothing entered." ;;
            *) printf 'Invalid selection: %q\n' "$sel" ;;
        esac
    done
}

# ------------------------------------------------------------ mtu / speed ---

tools_menu() {
    local tun sel m best payload

    pick_tunnel tun "Tunnel to work on" || return 0
    load_tunnel "$tun" || return 0

    if ! ip link show "$TUN_NAME" >/dev/null 2>&1; then
        echo "Tunnel $TUN_NAME is not up."
        return 0
    fi

    echo
    echo "1) Set MTU manually"
    echo "2) Auto MTU scan"
    echo "3) Start iperf3 server (run this on the peer first)"
    echo "4) Speed test to peer"
    read_choice "Select [1-4]: " sel

    case "$sel" in
        1)
            local max_mtu
            max_mtu="$(tunnel_max_mtu "$REMOTE_IP" "${TRANSPORT:-gre}")"
            echo "Use the SAME value on both servers (at most $max_mtu here)."
            read_choice "New MTU: " m
            if ! [[ "$m" =~ ^[0-9]+$ ]] || [ "$m" -lt 576 ] || [ "$m" -gt "$max_mtu" ]; then
                echo "Invalid MTU. Use 576-$max_mtu: this transport adds $(transport_overhead "${TRANSPORT:-gre}") bytes to every packet."
                return 0
            fi
            ip link set "$TUN_NAME" mtu "$m"
            sed -i "s/^MTU=.*/MTU=\"$m\"/" "$TUN_DIR/$TUN_NAME.conf"
            echo "[+] MTU set to $m and saved."
            ;;
        2)
            install_if_missing iputils-ping ping || return 0
            best=""
            echo
            printf "%-8s %s\n" "MTU" "Result"
            local top
            top="$(tunnel_max_mtu "$REMOTE_IP" "${TRANSPORT:-gre}")"
            for m in "$top" 1460 1440 1420 1400 1380 1360 1320 1280; do
                [ "$m" -le "$top" ] || continue
                ip link set "$TUN_NAME" mtu "$m" 2>/dev/null || continue
                payload=$((m - 28))
                if ping -I "$TUN_NAME" -M do -c 3 -W 1 -s "$payload" "$TUN_PEER_IP" >/dev/null 2>&1; then
                    printf "%-8s %s\n" "$m" "OK"
                    [ -z "$best" ] && best="$m"
                else
                    printf "%-8s %s\n" "$m" "fail"
                fi
            done
            if [ -n "$best" ]; then
                ip link set "$TUN_NAME" mtu "$best"
                sed -i "s/^MTU=.*/MTU=\"$best\"/" "$TUN_DIR/$TUN_NAME.conf"
                echo
                echo "[+] Best MTU: $best (applied and saved)"
            else
                echo
                echo "[!] No MTU passed. Is the peer up?"
                ip link set "$TUN_NAME" mtu "${MTU:-$DEFAULT_MTU}" 2>/dev/null || true
            fi
            ;;
        3)
            install_if_missing iperf3 iperf3 || return 0
            pkill -x iperf3 >/dev/null 2>&1 || true
            iperf3 -s -D -B "$TUN_LOCAL_IP"
            echo "[+] iperf3 listening on $TUN_LOCAL_IP:5201"
            ;;
        4)
            install_if_missing iperf3 iperf3 || return 0
            echo "The peer must be running option 3 first."
            echo
            echo "---- forward ----"
            iperf3 -c "$TUN_PEER_IP" -t 10 -P 4 || true
            echo
            echo "---- reverse ----"
            iperf3 -c "$TUN_PEER_IP" -t 10 -P 4 -R || true
            ;;
        *) echo "Invalid selection." ;;
    esac
}

# ----------------------------------------------------------------- remove ---

# Take one tunnel's live state down -- its tagged rules, its policy route and
# the interface itself -- without touching its saved config or its entries in
# the port-forward database. Scoped tags keep every other tunnel untouched.
teardown_tunnel_live() {
    local tun="$1" tbl="${2:-}"
    remove_tagged_rules "${SYS_TAG}:${tun}"
    remove_tagged_rules "${PF_TAG}:${tun}:"
    if [ -n "$tbl" ]; then
        del_rules_for_table "$tbl"
        ip route flush table "$tbl" 2>/dev/null || true
    fi
    ip tunnel del "$tun" 2>/dev/null || ip link del "$tun" 2>/dev/null || true
    return 0
}

remove_one_tunnel() {
    local tun yn tmp
    pick_tunnel tun "Tunnel to remove" || return 0

    echo
    read_choice "Remove tunnel '$tun' and its rules? [y/N]: " yn
    [[ "${yn:-N}" =~ ^[Yy]$ ]] || { echo "Cancelled."; return 0; }

    load_tunnel "$tun" || return 0
    teardown_tunnel_live "$tun" "${RT_TABLE:-}"

    tmp="$(mktemp)"
    awk -F'|' -v t="$tun" '$1 != t' "$PF_DB" > "$tmp"
    mv "$tmp" "$PF_DB"
    chmod 600 "$PF_DB"

    rm -f "$TUN_DIR/$tun.conf"

    if [ "$(tunnel_count)" -gt 0 ]; then
        "$UP_SCRIPT" >/dev/null 2>&1 || true
        echo "[+] Removed $tun. $(tunnel_count) tunnel(s) still configured."
    else
        # Last one out: the shared restore-mark rules have nothing left to serve,
        # and neither do the FOU receivers or this script's mimic filters.
        remove_tagged_rules "${SYS_TAG}:global"
        encap_cleanup_all
        systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
        rm -f "$SERVICE_FILE" "$UP_SCRIPT" "$DOWN_SCRIPT"
        systemctl daemon-reload
        systemctl reset-failed >/dev/null 2>&1 || true
        echo "[+] Removed $tun. No tunnels left; service removed too."
    fi
}

remove_everything() {
    local yn
    echo
    read_choice "Remove ALL tunnels, rules and the service? [y/N]: " yn
    [[ "${yn:-N}" =~ ^[Yy]$ ]] || { echo "Cancelled."; return 0; }

    systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
    rm -f "$SERVICE_FILE"
    systemctl daemon-reload
    systemctl reset-failed >/dev/null 2>&1 || true

    remove_tagged_rules "$TAG_PREFIX"

    while IFS= read -r t; do
        [ -n "$t" ] || continue
        load_tunnel "$t" || continue
        if [ -n "${MARK:-}" ] && [ -n "${RT_TABLE:-}" ]; then
            del_rules_for_table "$RT_TABLE"
            ip route flush table "$RT_TABLE" 2>/dev/null || true
        fi
        ip tunnel del "$t" 2>/dev/null || ip link del "$t" 2>/dev/null || true
    done < <(tunnel_names)

    encap_cleanup_all
    rm -f "$UP_SCRIPT" "$DOWN_SCRIPT" "$LEGACY_STATE"
    rm -f "$TUN_DIR"/*.conf 2>/dev/null || true
    : > "$PF_DB"

    clear_tunnel_vars
    echo "[+] Removed."
    echo "[i] ip_forward and rp_filter were left as they are; other services may need them."
}

# ------------------------------------------------------------------- menu ---

main_menu() {
    local sel n
    while true; do
        echo
        echo "================================================"
        echo "      Legendary GRE Tunnel Manager  v$VERSION"
        echo "      (real client IP preserving)"
        echo "================================================"
        n="$(tunnel_count)"
        if [ "$n" -gt 0 ]; then
            while IFS= read -r t; do
                [ -n "$t" ] || continue
                load_tunnel "$t" || continue
                printf "  %-10s %-8s peer %-14s %-4s %s\n" \
                    "$t" "$SIDE" "$TUN_PEER_IP" \
                    "$(ip link show "$t" >/dev/null 2>&1 && echo up || echo DOWN)" \
                    "$([ "${TRANSPORT:-gre}" = "gre" ] || echo "${TRANSPORT}:${ENCAP_PORT}")"
            done < <(tunnel_names)
            echo "------------------------------------------------"
        fi
        echo "1) Add / reconfigure a tunnel"
        echo "2) Show status"
        echo "3) Diagnose"
        echo "4) Port forward manager"
        echo "5) MTU / speed tools"
        echo "6) Remove one tunnel"
        echo "7) Remove everything"
        echo "0) Exit"
        echo
        read_choice "Select [0-7]: " sel
        case "$sel" in
            1) create_tunnel || true; pause ;;
            2) show_status || true; pause ;;
            3) diagnose || true; pause ;;
            4) port_forward_menu || true ;;
            5) tools_menu || true; pause ;;
            6) remove_one_tunnel || true; pause ;;
            7) remove_everything || true; pause ;;
            0) exit 0 ;;
            "") echo "Nothing entered." ;;
            *) printf 'Invalid selection: %q\n' "$sel" ;;
        esac
    done
}

# An upgrade only replaces this file. The helper scripts it generated live in
# /usr/local/sbin and keep whatever logic the old version wrote, so a new
# feature here would silently run against old logic there.
ensure_helpers_current() {
    [ "$(tunnel_count)" -gt 0 ] || return 0

    local stale=0
    grep -qxF "$HELPER_STAMP" "$UP_SCRIPT" 2>/dev/null || stale=1
    grep -qxF "$HELPER_STAMP" "$DOWN_SCRIPT" 2>/dev/null || stale=1
    [ "$stale" -eq 1 ] || return 0

    echo "[i] Helper scripts on disk are from an older version - regenerating for v$VERSION."
    write_up_script
    write_down_script
    write_service
    systemctl daemon-reload >/dev/null 2>&1 || true
    local out
    if out="$("$UP_SCRIPT" 2>&1)"; then
        echo "[i] Done. Existing tunnels and port-forwards re-applied."
    else
        echo "[!] Regenerated, but re-applying failed. Run option 3 (Diagnose)."
    fi
    # Quiet otherwise, but a warning (e.g. an MTU that had to be capped) is
    # exactly what someone upgrading needs to see.
    printf '%s\n' "$out" | awk '/WARNING|ERROR/ {p=1; print; next}
        p && /^\[legendary-gre\]   / {print; next} {p=0}' || true
    echo
}

migrate_legacy_state
ensure_helpers_current
main_menu
