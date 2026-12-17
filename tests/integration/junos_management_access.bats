#!/usr/bin/env bats
# Integration tests for docs/devices/junos-management-access.md: the recipe of
# the page (a new poller network: a list entry, a filter term with its place and
# a community client, for the Junos devices of a scope) and the refusals it
# explains, run command by command against the fake Junos device with a
# configure model of a test build (tests/fixtures/devconf/fake/README.md). The
# blocks are the page's own, read out of its fenced code blocks
# (`junos-block <block> <tag>`), so the page and the test cannot drift apart.
# What the page quotes of the output is asserted here; JMA_OUT=<dir> writes each
# command's output to <dir>/<name>.txt, which is how the page's output blocks
# are made.

load ../helpers/setup
load ../helpers/tmpenv
load ../helpers/mocks
load ../helpers/fixtures
load ../helpers/fakedev

PAGE="${BATS_TEST_DIRNAME}/../../docs/devices/junos-management-access.md"

setup() {
    tacctl_tmpenv_init
    tacctl_mocks_init
    stub_cmd chown
    stub_cmd systemctl
    stub_cmd logger
    # the tacctl server's address, as its route to the devices says
    stub_cmd ip 'if [[ "$*" == *"route get 1.0.0.0"* ]]; then echo "1.0.0.0 via 10.0.0.1 dev eth0 src 192.0.2.10 uid 0"; fi'
    load_fixture tacquito.multiscope.yaml
    unset FAKEDEV_USER FAKEDEV_PASSWORD FAKEDEV_PID
    JDIR=$(fakedev_dir junos-apply)
    # the CLI echoes a command as typed, with no trailing blank
    : > "${JDIR}/echo.plain"
    export SUDO_USER=alice
    T="$TACCTL_BIN_SCRIPT"
}

teardown() {
    fakedev_stop
}

# block <name> <tag> <file>: the text of the page's fenced block `junos-block
# <name> <tag>`.
block() {
    awk -v n="$1" -v t="$2" '
        on && $0 == "```" { on = 0; next }
        on { print; next }
        $1 == "```junos-block" && $2 == n && $3 == t { on = 1; found = 1 }
        END { exit found ? 0 : 1 }' "$PAGE" > "$3"
    [[ -s "$3" ]]
}

plain() {
    output=$(sed -E 's/\x1b\[[0-9;]*m//g; s/\r$//' <<< "$output")
    mapfile -t lines <<< "$output"
}

# cap <name> <tacctl arguments...>: runs tacctl; with JMA_OUT set, keeps the
# command and its output (stdout and stderr, no colour) as <name>.txt.
cap() {
    local name="$1"
    shift
    run "$T" "$@"
    plain
    if [[ -n "${JMA_OUT:-}" ]]; then
        mkdir -p "$JMA_OUT"
        { printf '$ tacctl %s\n' "$*"; printf '%s\n' "$output"; } > "${JMA_OUT}/${name}.txt"
    fi
}

# typed <name> <typed text> <tacctl arguments...>: the same on a terminal, with
# the lines of <typed text> typed at it.
typed() {
    local name="$1" in="$2" cmd rc=0
    shift 2
    printf -v cmd '%q' "$T"
    local a
    for a in "$@"; do printf -v cmd '%s %q' "$cmd" "$a"; done
    # shellcheck disable=SC2059
    printf "$in" | script -qec "$cmd" /dev/null > "${BATS_TEST_TMPDIR}/typed.out" 2>&1 || rc=$?
    status=$rc
    output=$(sed -E 's/\r$//; s/\x1b\[[0-9;]*m//g' "${BATS_TEST_TMPDIR}/typed.out")
    mapfile -t lines <<< "$output"
    if [[ -n "${JMA_OUT:-}" ]]; then
        mkdir -p "$JMA_OUT"
        { printf '$ tacctl %s\n' "$*"; printf '%s\n' "$output"; } > "${JMA_OUT}/${name}.txt"
    fi
}

# device_config <file>: the configuration of the fake device `jsw1`: a Junos
# switch whose routing-engine filter protect-re, attached on lo0, has the terms
# of the page but the one for SNMP. 127.0.0.1 is in the managers list only
# because the fake device is reached from there: a real device is reached from
# the tacctl server's address.
device_config() {
    cat > "$1" <<'EOF'
set system host-name jsw1
set system authentication-order tacplus
set system tacplus-server 192.0.2.10 secret "$9$fakeSecretValue1"
set system login class eng permissions view
set system login user alice class super-user
set system login user alice uid 2001
set system login user alice authentication encrypted-password "$6$fakeSalt$fakeHashValue"
set system ntp server 192.0.2.123
set system name-server 192.0.2.53
set snmp location "Rack 4, DC1"
set snmp community example-ro authorization read-only
set snmp community example-ro clients 198.51.100.0/24
set policy-options prefix-list mgmt-hosts 192.0.2.10/32
set policy-options prefix-list mgmt-hosts 10.0.0.0/24
set policy-options prefix-list mgmt-hosts 127.0.0.1/32
set policy-options prefix-list snmp-pollers 192.0.2.10/32
set policy-options prefix-list snmp-pollers 198.51.100.0/24
set policy-options prefix-list aaa-servers 192.0.2.10/32
set policy-options prefix-list ntp-servers 192.0.2.123/32
set policy-options prefix-list dns-servers 192.0.2.53/32
set firewall family inet filter protect-re term allow-ssh from source-prefix-list mgmt-hosts
set firewall family inet filter protect-re term allow-ssh from protocol tcp
set firewall family inet filter protect-re term allow-ssh from destination-port ssh
set firewall family inet filter protect-re term allow-ssh then accept
set firewall family inet filter protect-re term allow-netconf from source-prefix-list mgmt-hosts
set firewall family inet filter protect-re term allow-netconf from protocol tcp
set firewall family inet filter protect-re term allow-netconf from destination-port 830
set firewall family inet filter protect-re term allow-netconf then accept
set firewall family inet filter protect-re term allow-tacacs from source-prefix-list aaa-servers
set firewall family inet filter protect-re term allow-tacacs from protocol tcp
set firewall family inet filter protect-re term allow-tacacs from source-port tacacs
set firewall family inet filter protect-re term allow-tacacs from tcp-established
set firewall family inet filter protect-re term allow-tacacs then accept
set firewall family inet filter protect-re term allow-ntp from source-prefix-list ntp-servers
set firewall family inet filter protect-re term allow-ntp from protocol udp
set firewall family inet filter protect-re term allow-ntp from source-port ntp
set firewall family inet filter protect-re term allow-ntp then accept
set firewall family inet filter protect-re term allow-dns from source-prefix-list dns-servers
set firewall family inet filter protect-re term allow-dns from protocol udp
set firewall family inet filter protect-re term allow-dns from source-port domain
set firewall family inet filter protect-re term allow-dns then accept
set firewall family inet filter protect-re term allow-icmp from protocol icmp
set firewall family inet filter protect-re term allow-icmp then accept
set firewall family inet filter protect-re term discard-rest then count re-discarded
set firewall family inet filter protect-re term discard-rest then log
set firewall family inet filter protect-re term discard-rest then discard
set interfaces lo0 unit 0 family inet filter input protect-re
EOF
    printf 'hostname jsw1\nmodel ex4300-48mp\njunos 25.4R1-S2.3\n' > "${JDIR}/device"
}

# start: the fake device with the configuration above, registered as jsw1 (and
# the names after it, which the fake answers for as well).
start() {
    device_config "${JDIR}/config.set"
    fakedev_start "$JDIR"
    local name args=()
    for name in "$@"; do args+=("$name" 192.168.1.2${#args[@]} juniper); done
    fakedev_register "${args[@]}"
}

# make_editor <file>: an editor that puts <file> in place of the private copy it
# is given (the editor runs with a trimmed environment, so the path is in it)
make_editor() {
    printf '#!/bin/sh\nfor f; do :; done\ncp %q "$f"\n' "$1" > "${BATS_TEST_TMPDIR}/editor"
    chmod +x "${BATS_TEST_TMPDIR}/editor"
}

# flat: the output as one line, the report's wrapping and comment marks gone
flat() {
    output=$(sed -E 's/^# ?//' <<< "$output" | tr '\n' ' ' | sed -E 's/  +/ /g')
}

@test "recipe: a new poller network for the devices of a scope, block by block" {
    start jsw1
    for b in policy-options firewall snmp; do block "$b" recipe "${BATS_TEST_TMPDIR}/$b.txt"; done

    # the list, through the editor
    make_editor "${BATS_TEST_TMPDIR}/policy-options.txt"
    export VISUAL="${BATS_TEST_TMPDIR}/editor"
    typed edit-policy-options 'y\n' scope block lab juniper edit policy-options
    [[ "$status" -eq 0 ]]
    assert_output --partial "The policy-options block of scope 'lab' is set"
    unset VISUAL

    # the term and the community client, from files
    cap check-firewall scope block lab juniper check firewall --file "${BATS_TEST_TMPDIR}/firewall.txt"
    assert_success
    assert_output --partial "term allow-snmp is placed relative to term discard-rest, which this block does not state"
    assert_output --partial "ok."
    cap set-firewall scope block lab juniper set firewall --file "${BATS_TEST_TMPDIR}/firewall.txt" --yes
    assert_success
    cap check-snmp scope block lab juniper check snmp --file "${BATS_TEST_TMPDIR}/snmp.txt"
    assert_success
    assert_output --partial "add snmp community <secret:1> clients 203.0.113.0/24"
    cap set-snmp scope block lab juniper set snmp --file "${BATS_TEST_TMPDIR}/snmp.txt" --yes
    assert_success
    cap list scope block lab juniper list
    assert_success
    assert_line --regexp '^  snmp +in force +[0-9]+ B +1 community added to \(not owned\)$'
    assert_line --regexp '^  policy-options +in force +[0-9]+ B +1 prefix list, 3 entries$'
    assert_line --regexp '^  firewall +in force +[0-9]+ B +1 filter, 1 term$'

    # pull and plan
    cap pull device config pull --scope lab
    assert_success
    assert_line --regexp '^  jsw1  ok, differs in .*policy-options.*firewall'
    cap plan device config plan jsw1 --blocks --from 192.0.2.10
    assert_success
    assert_output --partial "set policy-options prefix-list snmp-pollers 203.0.113.0/24"
    assert_output --partial "insert firewall family inet filter protect-re term allow-snmp before term discard-rest"
    assert_output --partial "set snmp community example-ro clients 203.0.113.0/24"

    # the check of the scope: nothing is committed
    cap apply-check device config apply --scope lab --blocks --check
    assert_success
    assert_line --regexp '^  jsw1  checked: shape [0-9a-f]{12} \(new\) \(.*policy-options.*: 6 set, 0 delete, 1 insert\); kept [0-9]+; check ok; blocks only: [0-9]+ other differences left$'
    assert_output --partial "Nothing was committed"

    # one device, the name typed back
    typed apply-one 'jsw1\n' device config apply jsw1 --blocks
    [[ "$status" -eq 0 ]]
    assert_output --partial "Type the device name to apply to jsw1:"
    assert_output --regexp "jsw1  applied \(.*: 6 set, 0 delete, 1 insert\) \[tacctl-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{4}\]"
    assert_output --partial "1 applied"
    # the term stands before the last term; the entry and the client are on the device
    committed=$(cat "${JDIR}/committed.set")
    [[ "$committed" == *"term allow-snmp then accept"*"term discard-rest then count re-discarded"* ]]
    [[ "$committed" == *"set policy-options prefix-list snmp-pollers 203.0.113.0/24"* ]]
    [[ "$committed" == *"set snmp community example-ro clients 203.0.113.0/24"* ]]

    # the shape is confirmed on the device that proved it
    cap shapes device config shapes
    assert_success
    assert_line --regexp '^  [0-9a-f]{12} +confirmed +1 device '

    # the run for the scope: the device that is done reads no change, and any
    # other device of the shape would be applied without a question
    cap apply-scope device config apply --scope lab --blocks --confirmed --yes --max 20
    assert_success
    assert_output --partial "jsw1  no change"
    assert_output --partial "1 no change"
}

@test "held back: a term with no place is not typed, the entry is, and the run exits 0" {
    start jsw1
    # a filter whose last term has another name than the insert line says
    grep -v 'term discard-rest' "${JDIR}/config.set" > "${BATS_TEST_TMPDIR}/c.set"
    cp "${BATS_TEST_TMPDIR}/c.set" "${JDIR}/config.set"
    printf '%s\n' 'set firewall family inet filter protect-re term discard-everything then discard' >> "${JDIR}/config.set"
    fakedev_stop
    fakedev_start "$JDIR"
    for b in policy-options firewall; do
        block "$b" recipe "${BATS_TEST_TMPDIR}/$b.txt"
        "$T" scope block lab juniper set "$b" --file "${BATS_TEST_TMPDIR}/$b.txt" --yes > /dev/null 2>&1
    done
    "$T" device config pull --scope lab > /dev/null 2>&1
    typed held 'jsw1\n' device config apply jsw1 --blocks
    [[ "$status" -eq 0 ]]
    assert_output --regexp "jsw1  applied \(policy-options: 1 set, 0 delete\) \[tacctl-[0-9T]+Z-[0-9a-f]{4}\]; held back, not typed: the firewall filter protect-re \(inet\): the term allow-snmp of the firewall filter protect-re \(inet\) has no place: it is to stand before the term discard-rest, which the device's filter lacks"
    assert_output --partial "1 applied, 1 with changes held back"
}

@test "retire: an address that no attached filter needs goes, the tacctl server's own does not" {
    start jsw1
    block policy-options retire "${BATS_TEST_TMPDIR}/retire.txt"
    "$T" scope block lab juniper set policy-options --file "${BATS_TEST_TMPDIR}/retire.txt" --yes > /dev/null 2>&1
    "$T" device config pull --scope lab > /dev/null 2>&1
    cap retire device config plan jsw1 --blocks --from 192.0.2.10
    assert_success
    assert_output --partial "delete policy-options prefix-list mgmt-hosts 10.0.0.0/24"
    assert_output --partial "set policy-options prefix-list mgmt-hosts 10.0.2.0/24"
    # the server's own address, the one the login and the proof come from
    block policy-options refused "${BATS_TEST_TMPDIR}/server.txt"
    "$T" scope block lab juniper set policy-options --file "${BATS_TEST_TMPDIR}/server.txt" --yes > /dev/null 2>&1
    "$T" device config pull --scope lab > /dev/null 2>&1
    cap retire-server device config plan jsw1 --blocks --from 192.0.2.10
    assert_success
    flat
    assert_output --partial "Not removed: the firewall filter protect-re (applied on lo0 unit 0 family inet input) accepts tcp from 192.0.2.10 to port 22 (opening a connection) by its term allow-ssh and would not after this plan: the address you are logged in from (192.0.2.10) reaching tcp port 22 could be cut off (lo0 filters all the traffic to the routing engine) (judged with every change of this plan to the filter and the prefix lists it reads)."
}

@test "names: a filter named like tacctl's management filter is refused by check and by set" {
    start jsw1
    printf '%s\n' 'set firewall family inet filter MGMT-ACL term allow-ssh from protocol tcp' \
        'set firewall family inet filter MGMT-ACL term allow-ssh then accept' > "${BATS_TEST_TMPDIR}/fw.txt"
    cap names-check scope block lab juniper check firewall --file "${BATS_TEST_TMPDIR}/fw.txt"
    assert_failure
    assert_output --partial "the firewall block names the filter MGMT-ACL, which is the management filter tacctl renders for scope 'lab' (the mgmt-acl section)"
    cap names-set scope block lab juniper set firewall --file "${BATS_TEST_TMPDIR}/fw.txt" --yes
    assert_failure
    assert_output --partial "Nothing was written."
    # nothing is in force, so the pull of the device is the same as without a block
    "$T" scope mgmt-acl lab add 10.0.0.0/24 > /dev/null 2>&1
    cap names-pull device config pull jsw1
    assert_success
}
