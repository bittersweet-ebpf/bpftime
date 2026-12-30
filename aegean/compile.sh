#!/usr/bin/env bash
# Compile bpftime and the official micro-benchmarks.
# On the host this re-execs itself inside the toolchain container with
# the bpftime tree bind-mounted at /bpftime.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BPFTIME_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKSPACE_ROOT="$(cd "${BPFTIME_ROOT}/../.." && pwd)"
RUNTIME_ROOT="${AEGEAN_RUNTIME:-${WORKSPACE_ROOT}/runtime}"
IMAGE="${AEGEAN_BPFTIME_IMAGE:-aegean-bpftime:ubuntu24.04}"
REBUILD=0

for arg in "$@"; do
	case "${arg}" in
	--rebuild) REBUILD=1 ;;
	-h|--help)
		echo "Usage: $0 [--rebuild]"
		exit 0
		;;
	*)
		echo "[compile] unknown argument: ${arg}" >&2
		exit 1
		;;
	esac
done

in_container() {
	[[ -f /.dockerenv || "${AEGEAN_IN_CONTAINER:-}" == "1" ]]
}

docker_cmd() {
	if docker info >/dev/null 2>&1; then
		docker "$@"
	else
		sudo docker "$@"
	fi
}

if ! in_container; then
	if ! docker_cmd image inspect "${IMAGE}" >/dev/null 2>&1; then
		echo "[compile] image ${IMAGE} missing; run ${SCRIPT_DIR}/env.sh first" >&2
		exit 1
	fi
	# Submodule .git files point outside the bpftime tree, so init on the host.
	echo "[compile] initializing submodules on host"
	git -C "${BPFTIME_ROOT}" submodule update --init --recursive
	exec_args=()
	[[ ${REBUILD} -eq 1 ]] && exec_args+=(--rebuild)
	if [[ ! -d "${RUNTIME_ROOT}/hook/user" ]]; then
		echo "[compile] runtime tree missing: ${RUNTIME_ROOT}" >&2
		exit 1
	fi
	docker_cmd run --rm \
		-e AEGEAN_IN_CONTAINER=1 \
		-e AEGEAN_RUNTIME=/runtime \
		-v "${BPFTIME_ROOT}:/bpftime" \
		-v "${RUNTIME_ROOT}:/runtime:ro" \
		-w /bpftime \
		"${IMAGE}" \
		/bpftime/aegean/compile.sh "${exec_args[@]}"
	exit $?
fi

cd "${BPFTIME_ROOT}"

if [[ ${REBUILD} -eq 1 ]]; then
	echo "[compile] cleaning previous build artifacts"
	cargo clean || true
	rm -rf target build
	rm -f target/release/libbpftime-syscall-backends.so
	rm -f benchmark/test benchmark/uprobe/uprobe benchmark/syscall/syscall \
		benchmark/syscall/victim
	rm -rf benchmark/uprobe/.output benchmark/syscall/.output
fi

need_bpftime=(
	target/release/libbpftime-agent.so
	target/release/libbpftime-syscall-server.so
	target/release/libbpftime-agent-transformer.so
	target/release/libbpftime-syscall-backends.so
	target/release/bpftime
	benchmark/test
	benchmark/uprobe/uprobe
	benchmark/uprobe/.output/uprobe.bpf.o
	benchmark/syscall/syscall
	benchmark/syscall/victim
)

bpftime_ready=1
if [[ ${REBUILD} -eq 1 ]]; then
	bpftime_ready=0
else
	for f in "${need_bpftime[@]}"; do
		if [[ ! -e "${f}" ]]; then
			bpftime_ready=0
			break
		fi
	done
fi

if [[ ${bpftime_ready} -eq 1 ]]; then
	echo "[compile] bpftime artifacts already present; skip rebuild"
else
	echo "[compile] fetching cargo crates"
	cargo fetch --locked

	echo "[compile] fetching Frida devkits for the official benchmark build"
	make deps

	echo "[compile] building bpftime with server-side LLVM AOT and unchecked probe helpers"
	export LLVM_CONFIG="${LLVM_CONFIG:-llvm-config}"
	# Paper Table 3 / official benchmark builds disable per-access probe checks.
	export BPFTIME_CHECK_READ=0
	export BPFTIME_CHECK_WRITE=0
	make release FEATURES=llvm-aot FRIDA=1

	echo "[compile] building benchmark/test"
	cc -O3 -g benchmark/test.c -pthread -o benchmark/test

	echo "[compile] building uprobe benchmark"
	make -C benchmark/uprobe

	echo "[compile] building syscall benchmark"
	make -C benchmark/syscall
fi

echo "[compile] building aegean runtime trampoline and Table 3 policy"
RUNTIME_ROOT="${AEGEAN_RUNTIME:-/runtime}"
if [[ ! -f "${RUNTIME_ROOT}/hook/user/user_tramp.c" ]]; then
	echo "[compile] runtime sources missing at ${RUNTIME_ROOT}" >&2
	exit 1
fi
make -C "${BPFTIME_ROOT}/aegean" RUNTIME="${RUNTIME_ROOT}"

need=(
	"${need_bpftime[@]}"
	aegean/build/libaegean_hook_user.so
	aegean/build/libaegean_bench_policy.so
)
for f in "${need[@]}"; do
	if [[ ! -e "${f}" ]]; then
		echo "[compile] missing artifact: ${f}" >&2
		exit 1
	fi
done

echo "[compile] done"
printf '  %s\n' "${need[@]}"
