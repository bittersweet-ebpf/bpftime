#!/usr/bin/env bash
# Compile bpftime and the official micro-benchmarks.
# On the host this re-execs itself inside the toolchain container with
# the bpftime tree bind-mounted at /bpftime.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BPFTIME_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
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
	docker_cmd run --rm \
		-e AEGEAN_IN_CONTAINER=1 \
		-v "${BPFTIME_ROOT}:/bpftime" \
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

need=(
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
for f in "${need[@]}"; do
	if [[ ! -e "${f}" ]]; then
		echo "[compile] missing artifact: ${f}" >&2
		exit 1
	fi
done

echo "[compile] done"
printf '  %s\n' "${need[@]}"
