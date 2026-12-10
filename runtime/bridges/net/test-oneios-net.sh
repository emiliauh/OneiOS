#!/bin/sh
# The tap's script against a stand-in phone: a fake `ip` and `iptables` record every change, and a stand-in
# /sys and /proc hold an interface. What it checks: `up` builds the address, forwarding, policy rules and NAT
# from the tap's name and the uplink's ifindex; every rule delete names our selector, so netd's own rule at
# priority 16000 (fwmark 0x10063/0x1ffff iif lo lookup local_network) is never touched; `down` removes only ours.
#   sh runtime/bridges/net/test-oneios-net.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
script=$here/oneios-net.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
log=$tmp/log
mkdir -p "$tmp/bin" "$tmp/sys/class/net/oneios0" "$tmp/sys/class/net/rmnet0" "$tmp/sys/class/net/wlan0" "$tmp/sys/class/net/rmnet_data7" "$tmp/sys/class/net/v4-rmnet_data7" "$tmp/proc/sys/net/ipv4"
echo 5 > "$tmp/sys/class/net/rmnet0/ifindex"
echo 44 > "$tmp/sys/class/net/wlan0/ifindex"
echo 37 > "$tmp/sys/class/net/rmnet_data7/ifindex"
echo 45 > "$tmp/sys/class/net/v4-rmnet_data7/ifindex"
echo 1436 > "$tmp/sys/class/net/rmnet_data7/mtu"
echo 1280 > "$tmp/sys/class/net/v4-rmnet_data7/mtu"
echo 1500 > "$tmp/sys/class/net/wlan0/mtu"
echo 1500 > "$tmp/sys/class/net/oneios0/mtu"
printf '1037 rmnet_data7\n' > "$tmp/rt_tables"
echo rmnet0 > "$tmp/uplink"   # the default network the stand-in `ip route get` names
: > "$tmp/proc/sys/net/ipv4/ip_forward"
{
  printf '%s\n' '#!/bin/sh'
  printf 'echo "ip $*" >> %s\n' "$log"
  printf 'up=$(cat %s 2>/dev/null)\n' "$tmp/uplink"
  printf 'case "$*" in\n'
  printf '  *"-4 route get"*) case "$up" in\n'
  printf '    none) echo "RTNETLINK answers: Network is unreachable" >&2; exit 2;;\n'
  printf '    rmnet_data7) printf "1.1.1.1 via 192.0.0.7 dev rmnet_data7 table rmnet_data7 src 192.0.0.8 uid 0\\n    cache mtu 1436\\n";;\n'
  printf '    *) echo "1.1.1.1 via 10.77.0.1 dev $up src 10.77.0.2";;\n'
  printf '  esac;;\n'
  printf '  *"-6 route get"*) [ -s %s ] && cat %s;;\n' "$tmp/route6" "$tmp/route6"
  printf '  "link set oneios0 mtu "*) echo "$5" > %s;;\n' "$tmp/sys/class/net/oneios0/mtu"
  # The guest's rule as the kernel keeps it (follow reads it back with `ip rule show`), and the uplink table's route.
  printf '  "rule add from all iif oneios0 lookup "*) printf "16010:\\tfrom all iif oneios0 lookup %%s\\n" "$8" > %s;;\n' "$tmp/rule"
  printf '  "rule del from all iif oneios0 priority 16010") rm -f %s;;\n' "$tmp/rule"
  printf '  "rule show") cat %s 2>/dev/null;;\n' "$tmp/rule"
  printf '  "-4 route show table "*) case "$up" in\n'
  printf '    rmnet_data7) echo "default via 192.0.0.7 dev rmnet_data7 proto static mtu 1436";;\n'
  printf '    *) echo "default via 10.77.0.1 dev $up proto static";;\n'
  printf '  esac;;\n'
  printf 'esac\n'
  printf '%s\n' 'exit 0'
} > "$tmp/bin/ip"
{
  printf '%s\n' '#!/bin/sh'
  printf 'echo "iptables $*" >> %s\n' "$log"
  printf '%s\n' 'case "$*" in *" -C "*) exit 1;; esac' # a fresh phone: no chain jump or rule yet
  printf '%s\n' 'exit 0'
} > "$tmp/bin/iptables"
{
  printf '%s\n' '#!/bin/sh'
  printf 'echo "ip6tables $*" >> %s\n' "$log"
  printf '%s\n' 'case "$*" in *" -C "*) exit 1;; esac'
  printf '%s\n' 'exit 0'
} > "$tmp/bin/ip6tables"
chmod +x "$tmp/bin/ip" "$tmp/bin/iptables" "$tmp/bin/ip6tables"

run() {
  PATH=$tmp/bin:$PATH ONEIOS_NET_SYS=$tmp/sys ONEIOS_NET_PROC=$tmp/proc ONEIOS_NET_RT_TABLES=$tmp/rt_tables sh "$script" "$@"
}
check() { # DESCRIPTION PATTERN: the log has a line matching the pattern (grep -F: no regex metacharacters in the calls)
  if ! grep -qF -- "$2" "$log"; then
    echo "FAIL: $1: no line with: $2"
    echo "--- the calls were:"
    cat "$log"
    exit 1
  fi
}
refuse() { # DESCRIPTION PATTERN: no line matches
  if grep -qF -- "$2" "$log"; then
    echo "FAIL: $1: found: $2"
    cat "$log"
    exit 1
  fi
}

: > "$log"
run up > "$tmp/up"
grep -qF "oneios-net: gateway: none" "$tmp/up" || { echo "FAIL: rmnet0 must emit gateway: none"; cat "$tmp/up"; exit 1; }
if grep -qF "oneios-net: gateway: 10.77.0.1" "$tmp/up"; then echo "FAIL: rmnet0 emitted carrier gateway"; cat "$tmp/up"; exit 1; fi
check "the tap's address" "ip addr replace 192.168.77.1/24 dev oneios0"
check "the tap is up" "ip link set oneios0 up"
check "the uplink's table" "lookup 1005"
check "the delete names the tap and the priority (any table: the uplink may have changed)" \
  "ip rule del from all iif oneios0 priority 16010"
check "the guest's rule" "ip rule add from all iif oneios0 lookup 1005 priority 16010"
check "the delete to the guest's net" "ip rule del to 192.168.77.0/24 lookup main priority 16020"
check "the way back" "ip rule add to 192.168.77.0/24 lookup main priority 16020"
refuse "no delete by priority alone" "ip rule del priority "
check "the forward chain" "iptables -w -I FORWARD 1 -j oneios_fwd"
check "the NAT" "iptables -w -t nat -A oneios_fwd -s 192.168.77.0/24 -o rmnet0 -j MASQUERADE"
check "the NAT jumps" "iptables -w -t nat -I POSTROUTING 1 -j oneios_fwd"
check "the IPv4 TTL clamp" "iptables -w -t mangle -A oneios_ttl -o rmnet0 -j TTL --ttl-set 64"
check "the IPv4 TTL jump" "iptables -w -t mangle -I POSTROUTING 1 -j oneios_ttl"
check "the IPv6 HL clamp" "ip6tables -w -t mangle -A oneios_ttl -o rmnet0 -j HL --hl-set 64"
check "the IPv6 HL jump" "ip6tables -w -t mangle -I POSTROUTING 1 -j oneios_ttl"
refuse "never use --ttl-inc" "--ttl-inc"
check "the route check after up" "ip -4 route get 8.8.8.8 from 192.168.77.2 iif oneios0"
if [ "$(cat "$tmp/proc/sys/net/ipv4/ip_forward")" != 1 ]; then echo "FAIL: forwarding not written"; exit 1; fi

# follow: nothing while our rule routes to the default network (read back from `ip rule show`, no state file); up
# again on the new one when it changed.
: > "$log"
run follow > "$tmp/out"
refuse "follow, same uplink: no rule touched" "ip rule add"
refuse "follow, same uplink: no rule deleted" "ip rule del"
[ ! -s "$tmp/out" ] || { echo "FAIL: follow said something with the same uplink"; cat "$tmp/out"; exit 1; }
echo wlan0 > "$tmp/uplink"
: > "$log"
run follow > "$tmp/out"
grep -qF "the default network changed: 1005 -> wlan0 (table 1044)" "$tmp/out" || { echo "FAIL: follow: no change line"; cat "$tmp/out"; exit 1; }
check "follow: the old rule goes by its selector" "ip rule del from all iif oneios0 priority 16010"
check "follow: the new uplink's table" "ip rule add from all iif oneios0 lookup 1044 priority 16010"
check "follow: the NAT on the new uplink" "iptables -w -t nat -A oneios_fwd -s 192.168.77.0/24 -o wlan0 -j MASQUERADE"
run up > "$tmp/up_wifi"
grep -qF "oneios-net: gateway: 10.77.0.1" "$tmp/up_wifi" || { echo "FAIL: wlan0 must emit gateway: 10.77.0.1"; cat "$tmp/up_wifi"; exit 1; }
: > "$log"
run follow > "$tmp/out"
refuse "follow, after the change: nothing more" "ip rule add"

: > "$log"
run down
check "the guest's rule is deleted by its selector" "ip rule del from all iif oneios0 priority 16010"
check "the way back is deleted by its selector" "ip rule del to 192.168.77.0/24 lookup main priority 16020"
refuse "no delete by priority alone (down)" "ip rule del priority "
check "the forward jump removed" "iptables -w -D FORWARD -j oneios_fwd"
check "the NAT jump removed" "iptables -w -t nat -D POSTROUTING -j oneios_fwd"
check "the IPv4 TTL jump removed" "iptables -w -t mangle -D POSTROUTING -j oneios_ttl"
check "the IPv6 HL jump removed" "ip6tables -w -t mangle -D POSTROUTING -j oneios_ttl"
[ ! -e "$tmp/rule" ] || { echo "FAIL: down left the guest rule"; exit 1; }

# 464XLAT (192.0.0.8 via 192.0.0.7 on rmnet_data7, table rmnet_data7 -> 1037, MTU 1436, dual-stack IPv6).
echo rmnet_data7 > "$tmp/uplink"
echo "2606:4700:4700::1111 via fe80::1 dev rmnet_data7 table rmnet_data7 proto ra src 2607:fb91::1" > "$tmp/route6"
: > "$log"
run up > "$tmp/up464"
grep -qF "oneios-net: up: oneios0 192.168.77.1/24 -> rmnet_data7 (table 1037, mtu 1436)" "$tmp/up464" || { echo "FAIL: 464XLAT up line"; cat "$tmp/up464"; exit 1; }
grep -qF "oneios-net: 464xlat: peer 192.0.0.7, mtu 1436" "$tmp/up464" || { echo "FAIL: 464XLAT peer line"; cat "$tmp/up464"; exit 1; }
grep -qF "oneios-net: gateway: none" "$tmp/up464" || { echo "FAIL: 464XLAT must not advertise 192.0.0.7 as DNS gateway"; cat "$tmp/up464"; exit 1; }
grep -qF "oneios-net: ipv6 uplink: rmnet_data7" "$tmp/up464" || { echo "FAIL: ipv6 uplink line"; cat "$tmp/up464"; exit 1; }
check "464XLAT tap MTU lowered to 1436" "ip link set oneios0 mtu 1436"
check "464XLAT resolves table rmnet_data7 to 1037" "ip rule add from all iif oneios0 lookup 1037 priority 16010"
check "464XLAT TCPMSS clamp" "iptables -w -t mangle -A oneios_fwd -i oneios0 -o rmnet_data7 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
# follow recognizes named `lookup rmnet_data7` when MTU also matches (no churn).
printf '16010:\tfrom all iif oneios0 lookup rmnet_data7\n' > "$tmp/rule"
: > "$log"
run follow > "$tmp/out"
refuse "follow on named table rmnet_data7: no churn" "ip rule add"
[ ! -s "$tmp/out" ] || { echo "FAIL: follow churned on rmnet_data7"; cat "$tmp/out"; exit 1; }
# Switching back to wlan0 restores MTU 1500 and tears down mangle chain.
echo wlan0 > "$tmp/uplink"
: > "$tmp/route6"
: > "$log"
run follow > "$tmp/out"
check "restore tap MTU to 1500 on wlan0" "ip link set oneios0 mtu 1500"
check "remove mangle jump on wlan0" "iptables -w -t mangle -D FORWARD -j oneios_fwd"
run down
[ "$(cat "$tmp/sys/class/net/oneios0/mtu")" = 1500 ] || { echo "FAIL: down left MTU != 1500"; exit 1; }

# IPv6-only cellular (no IPv4 route): fails with explicit IPv6-only diagnostic.
echo none > "$tmp/uplink"
echo "2606:4700:4700::1111 via fe80::1 dev rmnet_data7 table rmnet_data7" > "$tmp/route6"
if run up > "$tmp/v6only" 2>&1; then
  echo "FAIL: IPv6-only should fail IPv4 NAT up"
  exit 1
fi
grep -qF "rmnet_data7 has IPv6 only" "$tmp/v6only" || { echo "FAIL: missing IPv6-only diagnostic"; cat "$tmp/v6only"; exit 1; }

# ONEIOS_NET_UPLINK=v4-rmnet_data7 while wlan0 wins `ip -4 route get 1.1.1.1`: must still resolve base table
# rmnet_data7 (1037, not v4-rmnet_data7's ifindex 1045 and not wlan0's 1044), honor v4-rmnet_data7 MTU (1280), and
# let follow stay idle when ip rule prints `lookup rmnet_data7`.
echo wlan0 > "$tmp/uplink"
: > "$tmp/route6"
: > "$log"
ONEIOS_NET_UPLINK=v4-rmnet_data7 run up > "$tmp/v4clat"
grep -qF "oneios-net: uplink: v4-rmnet_data7" "$tmp/v4clat" || { echo "FAIL: v4-rmnet uplink line"; cat "$tmp/v4clat"; exit 1; }
grep -qF "oneios-net: mtu: 1280" "$tmp/v4clat" || { echo "FAIL: v4-rmnet mtu line"; cat "$tmp/v4clat"; exit 1; }
check "v4-rmnet resolves base rmnet_data7 table 1037" "ip rule add from all iif oneios0 lookup 1037 priority 16010"
refuse "v4-rmnet must not use its own ifindex table 1045" "lookup 1045"
check "v4-rmnet tap MTU lowered to 1280" "ip link set oneios0 mtu 1280"
printf '16010:\tfrom all iif oneios0 lookup rmnet_data7\n' > "$tmp/rule"
: > "$log"
ONEIOS_NET_UPLINK=v4-rmnet_data7 run follow > "$tmp/out"
refuse "follow on v4-rmnet_data7 with lookup rmnet_data7: no churn" "ip rule add"
[ ! -s "$tmp/out" ] || { echo "FAIL: follow churned on v4-rmnet_data7"; cat "$tmp/out"; exit 1; }

echo "oneios-net: pass (up, follow, 464XLAT mtu 1436, v4-rmnet override, ipv6-only diagnostic, and down; only our rules, never netd's 16000)"
