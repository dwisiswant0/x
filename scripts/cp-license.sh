#!/bin/bash

set -euo pipefail

# copy the root LICENSE into every directory that contains a go.mod file,
# skipping testdata and underscore-prefixed directories, where a go.mod is a
# test fixture or a tool the go command ignores, not a module.
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
license_file="${repo_root}/LICENSE"

if [[ ! -f "${license_file}" ]]; then
	echo "LICENSE not found at ${license_file}" >&2
	exit 1
fi

# search from the repo root so that its own path is never matched by the
# exclusions.
(cd "${repo_root}" && find . -name go.mod -not -path '*/testdata/*' -not -path '*/_*' -print0) | while IFS= read -r -d '' modfile; do
	mod_dir="$(dirname "${modfile}")"
	# avoid copying the root LICENSE to itself if the repo root has a go.mod.
	if [[ "${mod_dir}" == "." ]]; then
		continue
	fi
	mod_dir="${mod_dir#./}"

	echo "go.dw1.io/x/${mod_dir}"

	cp "${license_file}" "${repo_root}/${mod_dir}/LICENSE"
done
