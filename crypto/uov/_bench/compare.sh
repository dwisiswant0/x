#!/usr/bin/env bash
#
# compare.sh benchmarks this module against rust-uov, the crate it ports, and
# prints a benchstat table of Rust against Go.
#
# Usage:
#
#	_bench/compare.sh -tier NAME [-count N] [-keygen N] [-iterations N] [-out DIR]
#
#	-tier        The Go tier to run. rust-uov always runs its fastest backend,
#	             so name the tier that matches it: avx2 on an amd64 CPU
#	             without GFNI, and neon on arm64. On a CPU with GFNI, rust-uov
#	             runs its gfni backend, which this module doesn't have, so the
#	             comparison isn't like for like.
#	-count       How many times to repeat each Rust and Go run, for benchstat.
#	             The default is 10.
#	-keygen      Iterations of key generation per run. The default is 200.
#	-iterations  Iterations of the other operations per run. The default is
#	             2000.
#	-out         The output directory. The default is a new temporary
#	             directory.
#
# For each count, the script runs Rust and Go back to back, so that drift in
# the machine's speed hits both sides. Both run one thread (Go with
# -test.cpu 1) and the same operations: key generation from a seed of zeros,
# signing and verifying a 256-byte message of zeros, and loading a compressed
# public key. _bench/rust holds the Rust side, which prints Go benchmark lines.
#
# Go runs each operation of each set in its own process. The garbage that the
# setup of a benchmark leaves changes how many of the timed loop's allocations
# fault on fresh pages: Verify of UOV-V measured up to 16% slower after Sign in
# the same process than alone. Short runs also time the growth of the heap, so
# the defaults run long enough to reach a steady state.
#
# Output files in DIR:
#
#	env.txt          the compilers, CPU, versions and parameters
#	rust.bench       Rust results
#	go.bench         Go results, with the tier dropped from the names
#	raw/             the unconverted output of every run
#	benchstat.txt    the table, which the script also prints
#
# Run it on a quiet machine, not a laptop. It needs go, cargo, git and network
# access for the crate and for benchstat.

set -euo pipefail

# RUST_UOV_SHA is the rust-uov commit that NOTICE names, and that
# _bench/rust/Cargo.toml pins.
RUST_UOV_SHA=6ac149a6c2fe619b8b3a0fc7845dda4ea78a5888
BENCHSTAT=golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce

tier=
count=10
keygen=200
iterations=2000
out=

die() {
	echo "compare.sh: $*" >&2
	exit 1
}

while (($# > 0)); do
	case $1 in
	-tier | -count | -keygen | -iterations | -out)
		(($# >= 2)) || die "$1 needs a value"
		case $1 in
		-tier) tier=$2 ;;
		-count) count=$2 ;;
		-keygen) keygen=$2 ;;
		-iterations) iterations=$2 ;;
		-out) out=$2 ;;
		esac
		shift 2
		;;
	-h | -help | --help)
		sed -n '2,/^$/{/^$/d;s/^# \{0,1\}//;p;}' "$0"
		exit 0
		;;
	*) die "unknown flag $1" ;;
	esac
done

[[ $tier =~ ^[a-z0-9_]+$ ]] || die "-tier must name a tier"
for n in "$count" "$keygen" "$iterations"; do
	[[ $n =~ ^[1-9][0-9]*$ ]] || die "-count, -keygen and -iterations must be positive integers"
done

cpu_model() {
	if command -v lscpu >/dev/null 2>&1; then
		lscpu | sed -n 's/^Model name:[[:space:]]*//p'
	elif command -v sysctl >/dev/null 2>&1; then
		sysctl -n machdep.cpu.brand_string
	else
		echo unknown
	fi
}

mod=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

grep -q "rev = \"$RUST_UOV_SHA\"" "$mod/_bench/rust/Cargo.toml" ||
	die "_bench/rust/Cargo.toml doesn't pin $RUST_UOV_SHA"

if [[ -z $out ]]; then
	out=$(mktemp -d "${TMPDIR:-/tmp}/uov-bench.XXXXXX")
fi
mkdir -p "$out/raw"
out=$(cd "$out" && pwd)

echo "output directory: $out" >&2

cargo build --quiet --release --locked --manifest-path "$mod/_bench/rust/Cargo.toml" --target-dir "$out/target"
rustbin=$out/target/release/uov-bench

gobin=$out/uov.test
(cd "$mod" && go test -c -o "$gobin" .)

{
	echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "cpu: $(cpu_model)"
	echo "machine: $(uname -sm)"
	rustc --version
	go version
	echo "rust-uov: $RUST_UOV_SHA"
	echo "uov: $(git -C "$mod" rev-parse HEAD 2>/dev/null || echo unknown)"
	echo "benchstat: $BENCHSTAT"
	echo "tier: $tier"
	echo "count: $count"
	echo "keygen: $keygen"
	echo "iterations: $iterations"
} >"$out/env.txt"
cat "$out/env.txt" >&2

: >"$out/rust.bench"
: >"$out/go.bench"

run_rust() {
	local tmp=$out/raw/rust.run

	"$rustbin" "$keygen" "$iterations" >"$tmp" || {
		cat "$tmp" >&2
		die "the Rust benchmark failed"
	}
	# There are 4 operations of 4 sets.
	[[ $(grep -c '^Benchmark' "$tmp") -eq 16 ]] || {
		cat "$tmp" >&2
		die "the Rust benchmark didn't report 16 results"
	}

	cat "$tmp" >>"$out/raw/rust.txt"
	cat "$tmp" >>"$out/rust.bench"
}

# run_go runs the Go benchmark that the regular expression bench selects,
# iters times, and expects one result line. A tier that this CPU can't run
# makes the benchmark skip, and the line count catches that.
run_go() {
	local bench=$1 iters=$2 tmp=$out/raw/go.run

	UOV_IMPLEMENTATION=$tier "$gobin" -test.run '^$' -test.bench "$bench" \
		-test.cpu 1 -test.benchtime "${iters}x" >"$tmp" || {
		cat "$tmp" >&2
		die "the Go benchmark failed"
	}
	[[ $(grep -c '^Benchmark' "$tmp") -eq 1 ]] || {
		cat "$tmp" >&2
		die "the Go benchmark didn't report one result"
	}

	cat "$tmp" >>"$out/raw/go.txt"
	sed -n -e "s|^\(Benchmark[A-Za-z]*\)/$tier/|\1/|" -e '/^Benchmark/p' "$tmp" >>"$out/go.bench"
}

for ((i = 1; i <= count; i++)); do
	echo "run $i of $count" >&2
	run_rust
	for set in UOV-Is UOV-Ip UOV-III UOV-V; do
		run_go "^BenchmarkKeyGen\$/^$tier\$/^$set\$" "$keygen"
		run_go "^BenchmarkSign\$/^$tier\$/^$set\$" "$iterations"
		run_go "^BenchmarkVerify\$/^$tier\$/^$set\$" "$iterations"
		run_go "^BenchmarkNewPublicKeyCompressed\$/^$set\$" "$iterations"
	done
done

(cd "$out" && go run "$BENCHSTAT" Rust=rust.bench Go=go.bench) | tee "$out/benchstat.txt"
