#!/system/bin/sh
# Routes the guest's tap through the phone's active network (IPv4 NAT). Root only; One UI's own
# rules and chains are not edited: everything added is in chains and rules named here and removed
# by `down`, and every delete names our selector so a rule of netd's with another purpose stays.
# Used by xnuhost's `wifi=tap` (the raw route) and `wifi=cell` (a made-up joined network over it,
# so iOS's data runs on the phone's uplink, mobile data included). Run on the SM-S938B since
# 2026-11-30 (`oneios-net: up: oneios0 192.168.77.1/24 -> wlan0 (table 1044)`; docs/s25.md).
#   oneios-net.sh up [TAP]      address, forwarding, policy rules and NAT for TAP (default oneios0)
#   oneios-net.sh down [TAP]    removes all of it
#   oneios-net.sh status [TAP]  what is there
#   oneios-net.sh follow [TAP]  `up` again when the default network is not the one our rule routes to (xnuhost runs
#                               it each minute: Wi-Fi gone -> mobile data, or back); silent when it is
# `up` ends with `oneios-net: gateway: A.B.C.D` (or `none`): xnuhost's DNS relay asks that server first.
# The tap itself is made by xnuhost (br_net_open_tap); run `up` once it exists.
set -u
TAP=${2:-oneios0}
# The two roots the script reads and writes (a test's stand-in phone; the defaults are the phone's).
SYS=${ONEIOS_NET_SYS:-/sys}
PROC=${ONEIOS_NET_PROC:-/proc}
RT_TABLES=${ONEIOS_NET_RT_TABLES:-/data/misc/net/rt_tables}
HOST=192.168.77.1
NET=192.168.77.0/24
PRIO_OUT=16010      # guest -> uplink: before netd's own rules (they start at 10000 for VPNs; none run in a session)
PRIO_BACK=16020     # uplink -> guest: the tap's connected route is in main, which netd's rules do not consult.
                    # Not 16000: netd owns that priority (fwmark 0x10063/0x1ffff iif lo lookup local_network)
CHAIN=oneios_fwd
TTL_CHAIN=oneios_ttl
# No state file: the table our rule routes to is the state (0.1.53-s25u.19: the file's folder is not in xnuhost's
# mount namespace, so every `follow` found none and ran `up` again each minute).

say() { echo "oneios-net: $*"; }

route_v4_get() {
  ip -4 route get 1.1.1.1 2>/dev/null
}

# Queries `ip -4 route get 1.1.1.1` matching `dev $1`, retrying with `oif $1` when an override like
# `ONEIOS_NET_UPLINK` picked a different interface than Android's default rule (`wlan0`), keeping continuation lines
# (`cache mtu ...`) intact.
route_v4_info_for() {
  r=$(route_v4_get)
  if printf '%s\n' "$r" | grep -q " dev $1 "; then
    printf '%s\n' "$r"
    return
  fi
  r=$(ip -4 route get 1.1.1.1 oif "$1" 2>/dev/null || true)
  if printf '%s\n' "$r" | grep -q " dev $1 "; then
    printf '%s\n' "$r"
  fi
}

route_v6_get() {
  ip -6 route get 2606:4700:4700::1111 2>/dev/null
}

uplink() {
  # The interface of the default network: what a root socket without a mark would use. ONEIOS_NET_UPLINK (xnuhost, when
  # One UI had no Wi-Fi but mobile data at the switch) names it instead: netd's default route may still name wlan0.
  if [ -n "${ONEIOS_NET_UPLINK:-}" ]; then echo "$ONEIOS_NET_UPLINK"; return; fi
  route_v4_get | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1
}

uplink_v6() {
  route_v6_get | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1
}

route_table_for() {
  route_v4_info_for "$1" | sed -n "s/.* dev $1 .* table \([^ ]*\).*/\1/p" | head -n 1
}

# Resolves a table name via /data/misc/net/rt_tables or 1000 + sysfs ifindex.
lookup_named_table() {
  t=$1
  if [ -n "$t" ] && [ -r "$RT_TABLES" ]; then
    num=$(sed -n "s/^[[:space:]]*\([0-9][0-9]*\)[[:space:]]\{1,\}$t\([[:space:]]\|$\).*/\1/p" "$RT_TABLES" 2>/dev/null | head -n 1)
    if [ -n "$num" ]; then echo "$num"; return 0; fi
  fi
  if [ -n "$t" ] && [ -r "$SYS/class/net/$t/ifindex" ]; then
    echo $((1000 + $(cat "$SYS/class/net/$t/ifindex")))
    return 0
  fi
  return 1
}

# Resolves the uplink's netd routing table number: prefers an explicit `table NAME` from `ip -4 route get` (mapping
# named tables like `rmnet_data7` via /data/misc/net/rt_tables or 1000 + ifindex so mount namespaces without rt_tables
# still work). For Android 464XLAT `v4-<base>` interfaces, resolves `<base>` before `v4-<base>`'s own ifindex because
# netd installs CLAT routes in `<base>`'s table (e.g. `rmnet_data7` -> 1037).
resolve_table() {
  rt=$(route_table_for "$1")
  case "$rt" in
    ''|*[!0-9]*)
      if [ -n "$rt" ]; then
        if lookup_named_table "$rt"; then return; fi
        if [ "$rt" != "$1" ]; then echo "$rt"; return; fi
      fi
      case "$1" in
        v4-*)
          base=${1#v4-}
          if lookup_named_table "$base"; then return; fi
          ;;
      esac
      if ! lookup_named_table "$1"; then
        echo "$rt"
      fi
      ;;
    *) echo "$rt" ;;
  esac
}

# Returns the uplink's effective MTU clamped to 1500 (e.g. 1436 for 464XLAT on rmnet_data7, 1280 on v4-rmnet_data*).
resolve_mtu() {
  m=$(route_v4_info_for "$1" | sed -n 's/.* mtu \([0-9][0-9]*\).*/\1/p' | head -n 1)
  if [ -z "$m" ] && [ -r "$SYS/class/net/$1/mtu" ]; then
    m=$(cat "$SYS/class/net/$1/mtu" 2>/dev/null)
  fi
  case "$1" in
    v4-*)
      if [ -z "$m" ] && [ -r "$SYS/class/net/${1#v4-}/mtu" ]; then
        m=$(cat "$SYS/class/net/${1#v4-}/mtu" 2>/dev/null)
      fi
      ;;
  esac
  case "$m" in
    ''|*[!0-9]*) echo 1500 ;;
    *) if [ "$m" -gt 0 ] && [ "$m" -lt 1500 ]; then echo "$m"; else echo 1500; fi ;;
  esac
}

up() {
  [ -d "$SYS/class/net/$TAP" ] || { say "no interface $TAP (xnuhost makes it)"; exit 1; }
  UP=$(uplink)
  if [ -z "$UP" ] || [ "$UP" = "$TAP" ]; then
    UP6=$(uplink_v6)
    if [ -n "$UP6" ] && [ "$UP6" != "$TAP" ]; then
      say "no uplink: $UP6 has IPv6 only (no IPv4/464XLAT route for NAT)"
    else
      say "no uplink: the phone has no default network"
    fi
    exit 1
  fi
  TABLE=$(resolve_table "$UP")
  TAP_MTU=$(resolve_mtu "$UP")
  ip addr replace "$HOST/24" dev "$TAP" || exit 1
  CUR_MTU=1500
  [ -r "$SYS/class/net/$TAP/mtu" ] && CUR_MTU=$(cat "$SYS/class/net/$TAP/mtu" 2>/dev/null || echo 1500)
  if [ "$TAP_MTU" -lt 1500 ] || [ "$CUR_MTU" != "$TAP_MTU" ]; then
    ip link set "$TAP" mtu "$TAP_MTU" 2>/dev/null || true
  fi
  ip link set "$TAP" up || exit 1
  ip link set dev "$TAP" txqueuelen 1000 2>/dev/null || true
  ETHTOOL=
  if [ -x /system/bin/ethtool ]; then
    ETHTOOL=/system/bin/ethtool
  elif command -v ethtool >/dev/null 2>&1; then
    ETHTOOL=ethtool
  fi
  if [ -n "$ETHTOOL" ]; then
    for feat in gro rx-gro-hw rx-lro gso tso tx-udp-segmentation; do
      "$ETHTOOL" -K "$UP" "$feat" off >/dev/null 2>&1 || true
    done
    case "$UP" in
      v4-*)
        for feat in gro rx-gro-hw rx-lro gso tso tx-udp-segmentation; do
          "$ETHTOOL" -K "${UP#v4-}" "$feat" off >/dev/null 2>&1 || true
        done
        ;;
    esac
  fi
  echo 1 > "$PROC/sys/net/ipv4/ip_forward"
  if [ -w "$PROC/sys/net/ipv4/conf/$TAP/rp_filter" ]; then
    echo 0 > "$PROC/sys/net/ipv4/conf/$TAP/rp_filter" 2>/dev/null || true
  fi
  # Only the rules this script adds: a delete by priority alone would take netd's rule of that priority with it.
  # The guest's rule by its tap and priority, whatever table it named: an `up` after the uplink changed replaces it.
  ip rule del from all iif "$TAP" priority $PRIO_OUT 2>/dev/null
  ip rule del to "$NET" lookup main priority $PRIO_BACK 2>/dev/null
  ip rule add from all iif "$TAP" lookup "$TABLE" priority $PRIO_OUT || exit 1
  ip rule add to "$NET" lookup main priority $PRIO_BACK || exit 1
  iptables -w -N $CHAIN 2>/dev/null || iptables -w -F $CHAIN
  iptables -w -A $CHAIN -i "$TAP" -o "$UP" -j ACCEPT
  iptables -w -A $CHAIN -i "$UP" -o "$TAP" -m state --state RELATED,ESTABLISHED -j ACCEPT
  iptables -w -C FORWARD -j $CHAIN 2>/dev/null || iptables -w -I FORWARD 1 -j $CHAIN
  iptables -w -t nat -N $CHAIN 2>/dev/null || iptables -w -t nat -F $CHAIN
  iptables -w -t nat -A $CHAIN -s "$NET" -o "$UP" -j MASQUERADE
  iptables -w -t nat -C POSTROUTING -j $CHAIN 2>/dev/null || iptables -w -t nat -I POSTROUTING 1 -j $CHAIN
  if [ "$TAP_MTU" -lt 1500 ]; then
    (iptables -w -t mangle -N $CHAIN 2>/dev/null || iptables -w -t mangle -F $CHAIN) 2>/dev/null || true
    iptables -w -t mangle -A $CHAIN -i "$TAP" -o "$UP" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
    iptables -w -t mangle -A $CHAIN -i "$UP" -o "$TAP" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
    iptables -w -t mangle -C FORWARD -j $CHAIN 2>/dev/null || iptables -w -t mangle -I FORWARD 1 -j $CHAIN 2>/dev/null || true
  else
    iptables -w -t mangle -D FORWARD -j $CHAIN 2>/dev/null || true
    iptables -w -t mangle -F $CHAIN 2>/dev/null || true
    iptables -w -t mangle -X $CHAIN 2>/dev/null || true
  fi
  # Host mangle safety net: clamp egress TTL/HL to 64 on the upstream interface (never --ttl-inc 1).
  TTL_WARNED=0
  (iptables -w -t mangle -N $TTL_CHAIN 2>/dev/null || iptables -w -t mangle -F $TTL_CHAIN) 2>/dev/null || true
  if iptables -w -t mangle -A $TTL_CHAIN -o "$UP" -j TTL --ttl-set 64 2>/dev/null; then
    iptables -w -t mangle -C POSTROUTING -j $TTL_CHAIN 2>/dev/null || iptables -w -t mangle -I POSTROUTING 1 -j $TTL_CHAIN 2>/dev/null || true
  else
    say "ttl mangle unavailable in host kernel; relying on net.rs hop-limit compensation"
    TTL_WARNED=1
  fi
  UP6_MANGLE=$UP
  UP6=$(uplink_v6)
  if [ -n "$UP6" ] && [ "$UP6" != "$TAP" ]; then
    UP6_MANGLE=$UP6
  fi
  (ip6tables -w -t mangle -N $TTL_CHAIN 2>/dev/null || ip6tables -w -t mangle -F $TTL_CHAIN) 2>/dev/null || true
  if ip6tables -w -t mangle -A $TTL_CHAIN -o "$UP6_MANGLE" -j HL --hl-set 64 2>/dev/null; then
    ip6tables -w -t mangle -C POSTROUTING -j $TTL_CHAIN 2>/dev/null || ip6tables -w -t mangle -I POSTROUTING 1 -j $TTL_CHAIN 2>/dev/null || true
  elif [ "$TTL_WARNED" = 0 ]; then
    say "ttl mangle unavailable in host kernel; relying on net.rs hop-limit compensation"
  fi
  say "uplink: $UP"
  say "mtu: $TAP_MTU"
  if [ "$TAP_MTU" -lt 1500 ]; then
    say "up: $TAP $HOST/24 -> $UP (table $TABLE, mtu $TAP_MTU)"
  else
    say "up: $TAP $HOST/24 -> $UP (table $TABLE)"
  fi
  check
}

check() {
  # What the kernel does with the guest's first packet out (its DNS server), as it would forward it: the route the
  # rules give, or the error (an "unreachable" here is what iOS's frames meet). One line, at every `up`.
  GUEST=${HOST%.*}.2
  ROUTE=$(ip -4 route get 8.8.8.8 from "$GUEST" iif "$TAP" 2>&1 | head -n 1)
  say "route check: 8.8.8.8 from $GUEST iif $TAP: ${ROUTE:-no answer}"
  say "forwarding $(cat "$PROC/sys/net/ipv4/ip_forward" 2>/dev/null), rp_filter of $TAP $(cat "$PROC/sys/net/ipv4/conf/$TAP/rp_filter" 2>/dev/null)"
  UP6=$(uplink_v6)
  [ -n "$UP6" ] && say "ipv6 uplink: $UP6"
  GW=$(ip -4 route show table "$TABLE" 2>/dev/null | sed -n 's/^default via \([0-9.]*\).*/\1/p' | head -n 1)
  case "$UP:$GW" in
    *:192.0.0.*)
      say "464xlat: peer $GW, mtu $TAP_MTU"
      say "gateway: none"
      ;;
    rmnet*:*|v4-rmnet*:*|ccmni*:*|v4-ccmni*:*)
      say "gateway: none"
      ;;
    *) say "gateway: ${GW:-none}" ;;
  esac
}

follow() {
  [ -d "$SYS/class/net/$TAP" ] || exit 0
  NOW=$(uplink)
  [ -n "$NOW" ] && [ "$NOW" != "$TAP" ] || exit 0
  WANT=$(resolve_table "$NOW")
  [ -n "$WANT" ] || exit 0
  ROUTE_TABLE=$(route_table_for "$NOW")
  WANT_MTU=$(resolve_mtu "$NOW")
  MTU_OK=1
  if [ -r "$SYS/class/net/$TAP/mtu" ]; then
    CUR_MTU=$(cat "$SYS/class/net/$TAP/mtu" 2>/dev/null || echo 1500)
    [ "$CUR_MTU" = "$WANT_MTU" ] || MTU_OK=0
  fi
  # Our rule's table as `ip rule` prints it: a number, or the interface's name where netd named the table (for
  # `v4-<base>` CLAT interfaces, netd names the table `<base>`).
  WAS=$(ip rule show 2>/dev/null | sed -n "s/^$PRIO_OUT:.* iif $TAP lookup \([^ ]*\).*/\1/p" | head -n 1)
  BASE=${NOW#v4-}
  if [ "$MTU_OK" = 1 ] && { [ "$WAS" = "$WANT" ] || [ "$WAS" = "$NOW" ] || { [ "$BASE" != "$NOW" ] && [ "$WAS" = "$BASE" ]; } || { [ -n "$ROUTE_TABLE" ] && [ "$WAS" = "$ROUTE_TABLE" ]; }; }; then
    exit 0
  fi
  say "the default network changed: ${WAS:-no rule} -> $NOW (table $WANT)"
  up
}

down() {
  # By selector, for the same reason as in up: netd's own rules are never touched.
  ip rule del from all iif "$TAP" priority $PRIO_OUT 2>/dev/null
  ip rule del to "$NET" lookup main priority $PRIO_BACK 2>/dev/null
  iptables -w -D FORWARD -j $CHAIN 2>/dev/null
  iptables -w -F $CHAIN 2>/dev/null; iptables -w -X $CHAIN 2>/dev/null
  iptables -w -t nat -D POSTROUTING -j $CHAIN 2>/dev/null
  iptables -w -t nat -F $CHAIN 2>/dev/null; iptables -w -t nat -X $CHAIN 2>/dev/null
  iptables -w -t mangle -D FORWARD -j $CHAIN 2>/dev/null
  iptables -w -t mangle -F $CHAIN 2>/dev/null; iptables -w -t mangle -X $CHAIN 2>/dev/null
  iptables -w -t mangle -D POSTROUTING -j $TTL_CHAIN 2>/dev/null || true
  iptables -w -t mangle -F $TTL_CHAIN 2>/dev/null || true
  iptables -w -t mangle -X $TTL_CHAIN 2>/dev/null || true
  ip6tables -w -t mangle -D POSTROUTING -j $TTL_CHAIN 2>/dev/null || true
  ip6tables -w -t mangle -F $TTL_CHAIN 2>/dev/null || true
  ip6tables -w -t mangle -X $TTL_CHAIN 2>/dev/null || true
  if [ -d "$SYS/class/net/$TAP" ]; then
    ip link set "$TAP" mtu 1500 2>/dev/null || true
    ip addr flush dev "$TAP" 2>/dev/null
  fi
  say "down: $TAP"
}

status() {
  say "uplink: $(uplink)"
  say "uplink v6: $(uplink_v6)"
  ip -4 addr show dev "$TAP" 2>&1 | sed 's/^/  /'
  ip rule show | grep -E "^($PRIO_OUT|$PRIO_BACK):" | sed 's/^/  /'
  iptables -w -S $CHAIN 2>/dev/null | sed 's/^/  /'
  iptables -w -t nat -S $CHAIN 2>/dev/null | sed 's/^/  /'
  iptables -w -t mangle -S $CHAIN 2>/dev/null | sed 's/^/  /'
  iptables -w -t mangle -S $TTL_CHAIN 2>/dev/null | sed 's/^/  /'
  ip6tables -w -t mangle -S $TTL_CHAIN 2>/dev/null | sed 's/^/  /'
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) status ;;
  follow) follow ;;
  *) echo "usage: oneios-net.sh up|down|status|follow [TAP]"; exit 2 ;;
esac
