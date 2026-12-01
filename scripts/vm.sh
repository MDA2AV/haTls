#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# Run haTls in a throwaway VM that boots the host's own kernel (virtme-ng).
# The VM sees this directory read-only and the rest of the host filesystem
# through an overlay that vanishes on exit. A kernel crash only takes down
# the VM.
#
#   scripts/vm.sh test    build, load the module, run scripts/tests.sh,
#                         unload, and fail on any kernel warning or new
#                         taint flag
#   scripts/vm.sh shell   root shell in the VM, in this directory
#
# Environment:
#   HATLS_VM_PIN    host CPUs to run QEMU on, e.g. 16-31 (default: no pinning)
#   HATLS_VM_CPUS   guest CPUs (default 4)
#   HATLS_VM_MEM    guest memory (default 2G)
set -euo pipefail
cd "$(dirname "$0")/.."

# Loading an out-of-tree (O) unsigned (E) module sets these taint flags by
# design. Any other new flag means the kernel hit a problem.
EXPECTED_TAINT=$(( (1 << 12) | (1 << 13) ))

vm() {
	# --rodir: the guest gets a fresh /tmp, so a checkout there would vanish.
	local cmd=(vng --run --user root --cpus "${HATLS_VM_CPUS:-4}"
		   --memory "${HATLS_VM_MEM:-2G}" --rodir="$PWD" "$@")

	if [[ -n "${HATLS_VM_PIN:-}" ]]; then
		cmd=(taskset -c "$HATLS_VM_PIN" "${cmd[@]}")
	fi
	"${cmd[@]}"
}

# Runs inside the VM.
guest_test() {
	local taint_before taint_new status=0

	ip link set lo up
	taint_before=$(</proc/sys/kernel/tainted)
	dmesg --clear

	# insmod doesn't resolve dependencies: load the X25519 code first.
	modprobe -a libcurve25519-generic curve25519-x86_64
	insmod module/hatls.ko dyndbg=+p || status=1
	if (( status == 0 )); then
		scripts/tests.sh || status=1

		# Sockets hold module references until TCP is done with them.
		for _ in $(seq 40); do
			rmmod hatls 2>/dev/null && break
			sleep 0.25
		done
		if grep -q '^hatls ' /proc/modules; then
			echo "FAIL: rmmod hatls: $(grep '^hatls ' /proc/modules)"
			status=1
		fi
		if [[ -e /dev/hatls ]]; then
			echo "FAIL: /dev/hatls still exists after rmmod"
			status=1
		fi
	fi

	echo "--- kernel log"
	dmesg
	if dmesg | grep -qE 'BUG:|WARNING:|Oops|Call Trace|KASAN|UBSAN|KFENCE'; then
		echo "FAIL: the kernel reported a problem"
		status=1
	fi
	taint_new=$(( $(</proc/sys/kernel/tainted) & ~taint_before & ~EXPECTED_TAINT ))
	if (( taint_new )); then
		echo "FAIL: new kernel taint flags: $taint_new"
		status=1
	fi

	(( status == 0 )) && echo "PASS"
	return "$status"
}

case "${1:-test}" in
test)
	make -s
	vm --exec "scripts/vm.sh guest-test"
	;;
shell)
	make -s
	vm
	;;
guest-test)
	guest_test
	;;
*)
	echo "usage: $0 [test|shell]" >&2
	exit 2
	;;
esac
