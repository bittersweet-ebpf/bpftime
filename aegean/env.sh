#!/usr/bin/env bash
# Build the Ubuntu 24.04 toolchain image used by compile.sh and bench.py.
# Source stays on the host and is bind-mounted at /bpftime.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${AEGEAN_BPFTIME_IMAGE:-aegean-bpftime:ubuntu24.04}"

docker_cmd() {
	if docker info >/dev/null 2>&1; then
		docker "$@"
	else
		sudo docker "$@"
	fi
}

if ! command -v docker >/dev/null 2>&1; then
	echo "[env] docker is not installed" >&2
	exit 1
fi

if ! docker_cmd info >/dev/null 2>&1; then
	echo "[env] docker daemon is not running" >&2
	exit 1
fi

if [[ "${1:-}" == "--rebuild" ]]; then
	echo "[env] rebuilding ${IMAGE}"
	docker_cmd build --no-cache -t "${IMAGE}" "${SCRIPT_DIR}"
elif docker_cmd image inspect "${IMAGE}" >/dev/null 2>&1; then
	echo "[env] image ${IMAGE} already exists"
else
	echo "[env] building ${IMAGE}"
	docker_cmd build -t "${IMAGE}" "${SCRIPT_DIR}"
fi

echo "[env] ready"
echo "  image : ${IMAGE}"
echo "  mount : $(cd "${SCRIPT_DIR}/.." && pwd) -> /bpftime"
echo
echo "Next:"
echo "  ${SCRIPT_DIR}/compile.sh"
echo "  python3 ${SCRIPT_DIR}/bench.py --exp table3 --iterations 10"
