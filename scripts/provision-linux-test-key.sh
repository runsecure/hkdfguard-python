#!/usr/bin/env bash
#
# Provisions the TPM-backed KEKs the native integration tests use on Linux. Needs hkdfguard 0.9.4
# or later.
#
# The libhkdfguard1 package installs no policy, so on a fresh host every call fails with "no KEK is
# provisioned" (-17). This script, run with sudo from the account that runs the tests:
#
#   1. checks the installed hkdfguard packages (0.9.4 or later, matching their package manager's
#      checksums: dpkg on Debian and Ubuntu, rpm on Fedora, RHEL and SUSE), and
#      that the test account can open the TPM (tss group) and read the TPM key directory (its
#      group, hkdfguard as packaged);
#   2. writes /etc/hkdfguard/policy.toml: the TPM required, the developer security model (key
#      files the test account writes in its own directories are trusted), every TPM Name pinned,
#      and each test service's authValue file readable by the test account's own group;
#   3. runs "hkdfguard provision" for two services - the test service and "<service>.other", for
#      the cross-service checks - creating each KEK that doesn't exist and pinning what the
#      library reports: the TPM's storage root key, which 0.9.4 requires before it creates a
#      key, and each service key's Name;
#   4. creates /var/lib/hkdfguard/keys/<test user>-tests, owned by the test account, mode 0700:
#      the tests' key files go there, since the library reads key files only beneath its key
#      file roots (by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys), and only root may
#      create a folder in one;
#   5. runs "hkdfguard provision" again as the test account to confirm it can use both KEKs.
#
# A TPM KEK is a random key, kept as /var/lib/hkdfguard/tpm/<service>.tpmkey beside its authValue
# file <service>.tpmauth; nothing re-derives it. Re-running this script keeps both keys and the
# pins it wrote before. A pin that no longer matches its key file (the key was replaced, or the
# TPM cleared) stops it: --reprovision then retires the two test keys and creates new ones.
#
# Then run the native tests as the test account, from the repository root:
#
#   HKDFGUARD_TEST_SERVICE=com.hkdfguard.integration.test.221 \
#   HKDFGUARD_TEST_SERVICE_OTHER=com.hkdfguard.integration.test.221.other \
#   uv run pytest
#
# Add HKDFGUARD_TEST_KEY_FILE_ROOTS=1 where the installed library enforces key file roots (status
# -40), to also test that a key file outside them is refused.
#
# The policy is host-wide. Its developer security model applies to every application on this host
# that uses the library, not only the tests: any of them will trust key files its own account wrote
# in its own directories. Run this only on a machine kept for development and testing, never one
# that also runs production workloads; --remove puts the host back to the packaged default.
#
# Every HkdfGuard port's copy of this script (.NET, Go, Java, Node, Python) writes its policy under
# its own marker, and each accepts the others', so one host can run every port's native tests.
#
# Usage:
#   sudo scripts/provision-linux-test-key.sh [--service <name>] [--group <group>]
#   sudo scripts/provision-linux-test-key.sh --reprovision [--service <name>] [--group <group>]
#   sudo scripts/provision-linux-test-key.sh --remove [--service <name>]
#
#   --service       the test service (default com.hkdfguard.integration.test.221); its second
#                   service is always <service>.other
#   --group         the group allowed to read the services' authValue files (default: the test
#                   account's primary group). It must be the test account's alone: any member
#                   can use the test KEKs.
#   --reprovision   retire both test keys, then provision new ones. Every DEK wrapped under
#                   the old keys becomes unrecoverable.
#   --remove        retire both test keys and remove the policy this script wrote.

set -euo pipefail

SERVICE="com.hkdfguard.integration.test.221"
readonly TOOL="/usr/bin/hkdfguard"
readonly TPM_DEVICE="/dev/tpmrm0"
readonly ETC_DIR="/etc/hkdfguard"
readonly POLICY="${ETC_DIR}/policy.toml"
readonly KEY_DIR="/var/lib/hkdfguard/tpm"
# A default key file root, which the package creates root:root 0755.
readonly KEY_FILE_ROOT="/var/lib/hkdfguard/keys"
readonly MINIMUM_VERSION="0.9.4"
# Written by builds before 0.9.4, which derived TPM keys from it. 0.9.4 never reads it.
readonly OLD_SECRET="${ETC_DIR}/tpm.derivation-secret"
readonly MARKER="# Written by hkdfguard-python scripts/provision-linux-test-key.sh - test hosts only."
# Every port's copy of this script writes its policy under its own marker; any of them counts as
# ours.
readonly KNOWN_MARKERS=(
    "# Written by hkdfguard-dotnet scripts/provision-linux-test-key.sh - test hosts only."
    "# Written by hkdfguard-go keywrapping/nativev1/scripts/provision-linux-test-key.sh - test hosts only."
    "# Written by hkdfguard-java scripts/provision-linux-test-key.sh - test hosts only."
    "# Written by hkdfguard-node packages/keywrapping-native-v1/scripts/provision-linux-test-key.sh - test hosts only."
    "# Written by hkdfguard-python scripts/provision-linux-test-key.sh - test hosts only."
)

die() { echo "error: $*" >&2; exit 1; }
note() { echo "==> $*"; }

# Dies unless the folder $1 and every folder above it is a folder itself, not a symbolic link,
# owned by root and writable by root alone. This script acts as root on the files in KEY_DIR and
# KEY_FILE_ROOT; an account that could write one of those folders, or one above them, could swap a
# link in for a file or folder between a check and the chgrp, shred or rm that follows it.
require_root_only() {
    local path=$1 owner mode
    while :; do
        [[ ! -L ${path} ]] || die "${path} is a symbolic link; this script acts as root only in real folders, so fix it by hand"
        [[ -d ${path} ]] || die "${path} is not a folder"
        read -r owner mode < <(stat -c '%u %a' -- "${path}")
        if [[ ${owner} != 0 ]] || (( (8#${mode} & 8#022) != 0 )); then
            die "${path} is owned by uid ${owner} with mode ${mode}; it must be root-owned and writable by root alone, since this script changes and deletes files beneath it as root"
        fi
        [[ ${path} != / ]] || return 0
        path="$(dirname -- "${path}")"
    done
}

# Dies if the key file $1 exists as anything but a regular file: a link, or a folder, planted by
# whoever could write KEY_DIR would have chgrp or shred act on what it points to.
require_regular_or_absent() {
    [[ ! -L $1 ]] || die "$1 is a symbolic link; remove it by hand and run this again"
    [[ ! -e $1 || -f $1 ]] || die "$1 is not a regular file; remove it by hand and run this again"
}

mode=provision
GROUP=""
while (($# > 0)); do
    case "$1" in
        --reprovision) mode=reprovision ;;
        --remove) mode=remove ;;
        --service) [[ $# -ge 2 ]] || die "--service needs a name"; SERVICE="$2"; shift ;;
        --group) [[ $# -ge 2 ]] || die "--group needs a name"; GROUP="$2"; shift ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument '$1' (see --help)" ;;
    esac
    shift
done

[[ ${EUID} -eq 0 ]] || die "run this with sudo, from the account that runs the tests: sudo $0"

# Also keeps the names safe to put in the sed patterns and TOML keys below.
[[ ${SERVICE} =~ ^[a-z0-9][a-z0-9._-]{0,120}$ ]] \
    || die "--service must be lowercase letters, digits, '.', '_' and '-' (got '${SERVICE}')"
readonly SERVICE
readonly OTHER="${SERVICE}.other"
readonly SERVICES=("${SERVICE}" "${OTHER}")

policy_is_ours() {
    [[ -f ${POLICY} ]] || return 1
    local first marker
    first="$(head -n 1 "${POLICY}")"
    for marker in "${KNOWN_MARKERS[@]}"; do
        [[ ${first} == "${marker}" ]] && return 0
    done
    return 1
}

if [[ -e ${POLICY} ]] && ! policy_is_ours; then
    die "${POLICY} already exists and was not written by this script; refusing to change an operator's policy"
fi

[[ -x ${TOOL} ]] || die "${TOOL} is not installed; install the hkdfguard and libhkdfguard1 packages first"

# The CLI's output, without the memory-lock warning it prints when not run with an unlimited
# RLIMIT_MEMLOCK. Never fails: callers read what it said.
hkdfguard_says() { "$@" 2>&1 | grep -v 'memory not locked' || true; }

# A pinned value in the current policy: $1 is the key as it appears there, a TOML bare key or a
# quoted service name.
read_pin() {
    [[ -f ${POLICY} ]] || return 0
    local key="${1//./\\.}"
    sed -n "s/^${key} = \"\\([0-9a-f]\\{1,\\}\\)\"\$/\\1/p" -- "${POLICY}" | head -n 1
}

# Retires a test service's KEK. With its key loading under the current policy, through hkdfguard
# retire, which confirms the fingerprint and audits it. Otherwise (a stale pin, a missing
# authValue file) the key can't be loaded to confirm anything; a TPM KEK exists only as its two
# files, so deleting them retires it.
retire() {
    local svc=$1 output fingerprint
    if [[ ! -e ${KEY_DIR}/${svc}.tpmkey && ! -e ${KEY_DIR}/${svc}.tpmauth ]]; then
        note "${svc}: no key to retire"
        return
    fi
    output="$(hkdfguard_says "${TOOL}" provision --service-name "${svc}")"
    fingerprint="$(grep -oE '\b[0-9a-f]{64}\b' <<<"${output}" | tail -n 1 || true)"
    if [[ -n ${fingerprint} ]] && "${TOOL}" retire --service-name "${svc}" --fingerprint "${fingerprint}" >/dev/null 2>&1; then
        note "${svc}: retired KEK ${fingerprint}"
        return
    fi
    require_regular_or_absent "${KEY_DIR}/${svc}.tpmauth"
    require_regular_or_absent "${KEY_DIR}/${svc}.tpmkey"
    if [[ -e ${KEY_DIR}/${svc}.tpmauth ]]; then shred -u -- "${KEY_DIR}/${svc}.tpmauth"; fi
    rm -f -- "${KEY_DIR}/${svc}.tpmkey"
    note "${svc}: its key wouldn't load to be retired, so its key file and authValue file were deleted"
}

if [[ ${mode} == remove ]]; then
    if [[ -e ${KEY_DIR} || -L ${KEY_DIR} ]]; then require_root_only "${KEY_DIR}"; fi
    for svc in "${SERVICES[@]}"; do retire "${svc}"; done
    # Holds nothing but the tests' own key files, which are useless once the KEKs are gone.
    tests_dir="${KEY_FILE_ROOT}/${SUDO_USER-}-tests"
    if [[ -n ${SUDO_USER-} && -d ${tests_dir} && ! -L ${tests_dir} ]]; then
        require_root_only "${KEY_FILE_ROOT}"
        rm -rf --one-file-system -- "${tests_dir}"
        note "removed ${tests_dir}"
    fi
    if [[ -e ${POLICY} ]]; then
        rm -f -- "${POLICY}"
        note "removed ${POLICY}"
    else
        note "no ${POLICY}; nothing more to remove"
    fi
    exit 0
fi

# The tests' account: whoever invoked sudo. Root itself is refused, because the tests must prove an
# ordinary account can reach the TPM and use the keys.
TEST_USER="${SUDO_USER-}"
[[ -n ${TEST_USER} && ${TEST_USER} != root ]] || die "run this through sudo from the (non-root) account that runs the tests"
[[ -n ${GROUP} ]] || GROUP="$(id -gn -- "${TEST_USER}")"

# --- Preflight ---------------------------------------------------------------------------------

if command -v dpkg-query >/dev/null; then
    version="$(dpkg-query -W -f='${Version}' libhkdfguard1 2>/dev/null || true)"
    [[ -n ${version} ]] || die "the libhkdfguard1 package is not installed"
    dpkg --compare-versions "${version}" ge "${MINIMUM_VERSION}" \
        || die "libhkdfguard1 ${version} is installed; this script needs ${MINIMUM_VERSION} or later"
    # The tool runs below and the library reads the policy written here, so make sure both are the
    # files the packages installed. dpkg --verify prints nothing when every checksum matches.
    changed="$(dpkg --verify hkdfguard libhkdfguard1 2>&1 || true)"
    [[ -z ${changed} ]] || die "the installed hkdfguard packages don't match their checksums:"$'\n'"${changed}"
elif command -v rpm >/dev/null; then
    # The library package is hkdfguard-libs on Fedora and RHEL, libhkdfguard1 on SUSE.
    lib_package=""
    for candidate in hkdfguard-libs libhkdfguard1; do
        if rpm -q --quiet "${candidate}"; then lib_package="${candidate}"; break; fi
    done
    [[ -n ${lib_package} ]] || die "neither hkdfguard-libs nor libhkdfguard1 is installed"
    rpm -q --quiet hkdfguard || die "the hkdfguard package is not installed"
    version="$(rpm -q --qf '%{VERSION}' "${lib_package}")"
    [[ "$(printf '%s\n%s\n' "${MINIMUM_VERSION}" "${version}" | sort -V | head -n 1)" == "${MINIMUM_VERSION}" ]] \
        || die "${lib_package} ${version} is installed; this script needs ${MINIMUM_VERSION} or later"
    # rpm -V prints a line for each file that differs from what the package installed; the policy
    # and other configuration files (%config) are expected to change, so they are left out.
    changed="$(rpm -V --noconfig hkdfguard "${lib_package}" 2>&1 || true)"
    [[ -z ${changed} ]] || die "the installed hkdfguard packages don't match their checksums:"$'\n'"${changed}"
else
    die "neither dpkg nor rpm is here, so the installed hkdfguard packages can't be checked"
fi

# grep reads a here-string, not a pipe: with pipefail, grep -q quitting early could fail the pipe.
in_group() { grep -qx -- "$2" <<<"$(id -nG -- "$1" | tr ' ' '\n')"; }

[[ -c ${TPM_DEVICE} ]] || die "${TPM_DEVICE} is not present; this host has no usable TPM 2.0 resource manager"
in_group "${TEST_USER}" tss \
    || die "${TEST_USER} is not in the tss group, so it can't open ${TPM_DEVICE}: sudo usermod -aG tss ${TEST_USER}, then sign out and in"

[[ -e ${KEY_DIR} || -L ${KEY_DIR} ]] || die "${KEY_DIR} is missing; the hkdfguard package creates it - reinstall the package"
require_root_only "${KEY_DIR}"
key_group="$(stat -c '%G' -- "${KEY_DIR}")"
in_group "${TEST_USER}" "${key_group}" \
    || die "${TEST_USER} is not in ${key_group}, the group that may read ${KEY_DIR}: sudo usermod -aG ${key_group} ${TEST_USER}, then sign out and in"

# The authValue group is what lets an account use a KEK, so it must be the test account's alone.
# Members listed in the group, and accounts with it as their primary group, count; accounts a
# directory service (LDAP, SSSD) won't enumerate can't be seen, so on such a host use a group that
# exists only locally.
gid="$(getent group -- "${GROUP}" | cut -d: -f3)"
[[ -n ${gid} ]] || die "the group ${GROUP} doesn't exist"
[[ ${GROUP} != "${key_group}" ]] \
    || die "${GROUP} is the key directory's group, which every TPM-using account is in; the library refuses it for an authValue file. Pass --group with a group of ${TEST_USER}'s own"
in_group "${TEST_USER}" "${GROUP}" || die "${TEST_USER} is not in ${GROUP}"
sharers="$({
    getent group -- "${GROUP}" | cut -d: -f4 | tr ',' '\n'
    getent passwd | awk -F: -v gid="${gid}" '$4 == gid { print $1 }'
} | grep -v -x -e '' -e "${TEST_USER}" | sort -u || true)"
[[ -z ${sharers} ]] \
    || die "${GROUP} is shared with: $(paste -sd ' ' <<<"${sharers}"), who could then use the test KEKs. Give ${TEST_USER} a group of its own - sudo groupadd hkdfguard-tests && sudo usermod -aG hkdfguard-tests ${TEST_USER}, then sign out and in - and rerun with --group hkdfguard-tests"

# --- Policy ------------------------------------------------------------------------------------

install -d -m 0755 -o root -g root "${ETC_DIR}"

# The pins this script wrote before; a key that is replaced or retired loses its pin below.
srk_pin="$(read_pin pinned_session_salt_key_name)"
declare -A pins=()
for svc in "${SERVICES[@]}"; do
    pin="$(read_pin "\"${svc}\"")"
    [[ -n ${pin} ]] && pins[${svc}]="${pin}"
done

# Written beside the destination and renamed over it, so the library never reads a partial file.
write_policy() {
    local tmp svc
    tmp="$(mktemp "${ETC_DIR}/.policy.toml.XXXXXX")"
    {
        echo "${MARKER}"
        cat <<'EOF'
# The native integration tests' KEKs live on this host's TPM and nowhere else. The developer model
# trusts key files the test account writes in its own directories; production trusts only root's
# and deployers'.

security_model = "developer"

[selection]
mode = "require"
provider = "tpm2"

[tpm]
require_pinned_names = true
EOF
        [[ -n ${srk_pin} ]] && echo "pinned_session_salt_key_name = \"${srk_pin}\""
        echo
        echo "[tpm.pinned_names]"
        for svc in "${SERVICES[@]}"; do
            [[ -n ${pins[${svc}]-} ]] && echo "\"${svc}\" = \"${pins[${svc}]}\""
        done
        echo
        echo "[tpm.auth_groups]"
        for svc in "${SERVICES[@]}"; do echo "\"${svc}\" = \"${GROUP}\""; done
    } > "${tmp}"
    if command -v python3 >/dev/null; then
        # -I: isolated, so a tomllib.py (or anything else) in the directory this runs from, or on
        # PYTHONPATH, isn't imported - this runs as root.
        python3 -I -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' "${tmp}" \
            || { rm -f -- "${tmp}"; die "the policy this script built is not valid TOML"; }
    fi
    chown root:root "${tmp}"
    chmod 0644 "${tmp}"
    mv -- "${tmp}" "${POLICY}"
}

if [[ ${mode} == reprovision ]]; then
    for svc in "${SERVICES[@]}"; do
        retire "${svc}"
        unset "pins[${svc}]"
    done
    # Learned again, and printed to check: a TPM that was cleared has a new storage root key.
    srk_pin=""
fi

[[ -e ${OLD_SECRET} ]] && note "${OLD_SECRET} is left from a build before ${MINIMUM_VERSION}, which no longer reads it; delete it once nothing needs the old keys: sudo rm ${OLD_SECRET}"

write_policy
note "wrote ${POLICY}"
echo "warning: ${POLICY} sets the developer security model for every application on this host that uses" >&2
echo "         the library, not only the tests. Keep this host for development; --remove restores the default." >&2

# An existing authValue file keeps the group it was provisioned with; the library refuses it
# unless that is the group policy names.
for svc in "${SERVICES[@]}"; do
    auth="${KEY_DIR}/${svc}.tpmauth"
    require_regular_or_absent "${auth}"
    if [[ -e ${auth} && $(stat -c '%G' -- "${auth}") != "${GROUP}" ]]; then
        chgrp -h -- "${GROUP}" "${auth}"
        note "${svc}: its authValue file is now readable by ${GROUP}"
    fi
done

# --- Provision ---------------------------------------------------------------------------------

# provision as root, pinning what each refusal reports: the storage root key's Name (asked once,
# before the first key is created) and the service key's Name (for a key just created, or one
# that exists but isn't pinned). A pin that doesn't match stops here.
provision() {
    local svc=$1 attempt output name status
    for attempt in 1 2 3; do
        status=0
        output="$("${TOOL}" provision --service-name "${svc}" 2>&1)" || status=$?
        output="$(grep -v 'memory not locked' <<<"${output}" || true)"
        if ((status == 0)); then
            note "${svc}: provisioned on the TPM"
            return
        elif name="$(grep -oE 'pinned_session_salt_key_name = "[0-9a-f]+"' <<<"${output}" | head -n 1 | cut -d'"' -f2)" && [[ -n ${name} ]]; then
            srk_pin="${name}"
            note "pinned this TPM's storage root key: ${name}. If you recorded its Name when the host was set up, check it against that"
        elif name="$(grep -oE "\"${svc//./\\.}\" = \"[0-9a-f]+\"" <<<"${output}" | head -n 1 | cut -d'"' -f4)" && [[ -n ${name} ]]; then
            pins[${svc}]="${name}"
            note "${svc}: pinned its key's Name ${name}"
        elif grep -q 'not the Name pinned in policy\|does not match the Name pinned' <<<"${output}"; then
            die "${svc}: the key no longer matches its pin (the key file was replaced, or the TPM cleared). If that is expected, rerun with --reprovision; hkdfguard said:"$'\n'"${output}"
        else
            die "provision failed for ${svc}; hkdfguard said:"$'\n'"${output}"
        fi
        write_policy
    done
    die "${svc}: still not provisioned after pinning what hkdfguard asked for; it said:"$'\n'"${output}"
}

for svc in "${SERVICES[@]}"; do provision "${svc}"; done

# --- The tests' key file folder ----------------------------------------------------------------

# The package creates the root; an older one didn't. Only root may write in a root, so the test
# account gets a folder of its own inside it.
if [[ -L ${KEY_FILE_ROOT} ]]; then
    die "${KEY_FILE_ROOT} is a symbolic link; the library compares key file roots as written, so fix it by hand"
fi
[[ -d ${KEY_FILE_ROOT} ]] || install -d -m 0755 -o root -g root "${KEY_FILE_ROOT}"
# The library trusts no key file in a root anyone else can write, and the chown below acts on it.
require_root_only "${KEY_FILE_ROOT}"

tests_dir="${KEY_FILE_ROOT}/${TEST_USER}-tests"
if [[ -L ${tests_dir} ]]; then
    die "${tests_dir} is a symbolic link; remove it and run this again"
fi
install -d -m 0700 -o "${TEST_USER}" -g "$(id -gn -- "${TEST_USER}")" "${tests_dir}"
chown -- "${TEST_USER}:$(id -gn -- "${TEST_USER}")" "${tests_dir}"
chmod 0700 -- "${tests_dir}"
note "the tests' key files go in ${tests_dir} (${TEST_USER}, 0700)"

# --- Confirm -----------------------------------------------------------------------------------

# As the test account, provision only loads each existing key and checks it against its pin.
for svc in "${SERVICES[@]}"; do
    output="$(sudo -u "${TEST_USER}" -- "${TOOL}" provision --service-name "${svc}" 2>&1)" \
        || die "${TEST_USER} can't use the KEK of ${svc}:"$'\n'"${output}"
done
note "${TEST_USER} can use both KEKs"

cat <<EOF

Done. Run the native integration tests as ${TEST_USER}, from the hkdfguard-python repository root:

  HKDFGUARD_TEST_SERVICE=${SERVICE} \\
  HKDFGUARD_TEST_SERVICE_OTHER=${OTHER} \\
  uv run pytest

Add HKDFGUARD_TEST_KEY_FILE_ROOTS=1 if this library enforces key file roots (status -40).
EOF
