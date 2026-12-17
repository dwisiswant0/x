#!/usr/bin/env bash
#
# compare.sh benchmarks this module against libfaest, the C implementation it
# ports, and prints a benchstat table of C against Go for each tier.
#
# Usage:
#
#	_bench/compare.sh [-tiers LIST] [-count N] [-samples N] [-out DIR]
#
#	-tiers    Comma-separated Go tier names. The default is generic. The C
#	          side runs the tier of the same name, except that generic maps
#	          to C's soft.
#	-count    How many times to repeat each C and Go run, for benchstat. The
#	          default is 10.
#	-samples  Samples per run. C takes this many samples of each operation,
#	          and Go runs sign and verify this many times. Pubkey runs 100
#	          times as many iterations, because each C sample averages 100
#	          calls. The default is 20.
#	-out      The output directory. The default is a new temporary directory.
#
# For each count and tier, the script runs C and Go back to back, so that
# drift in the machine's speed hits both sides. Go runs one thread
# (-test.cpu 1) on the benchmark that BenchmarkFAEST defines. Both sides use
# the same keys and messages, as bench_internal_test.go describes.
#
# C reports a mean per operation, and the script rewrites it as a Go benchmark
# line over the same number of iterations as Go ran, so both sides are means
# over equal counts.
#
# Output files in DIR:
#
#	env.txt              the compiler, CPU, Go version and parameters
#	c-<tier>.bench       C results in Go benchmark format
#	go-<tier>.bench      Go results, with the tier dropped from the names
#	raw/                 the unconverted output of every run
#	benchstat-<tier>.txt the table, which the script also prints
#
# The script clones libfaest and builds it with cmake and a C compiler. Run
# it on a quiet machine, not a laptop. It needs go, git, cmake, awk and
# network access for the clone and for benchstat.

set -euo pipefail

# LIBFAEST_SHA is the libfaest commit that NOTICE names. The tables job in
# .github/workflows/faest.yaml pins the same commit.
LIBFAEST_SHA=${LIBFAEST_SHA:-2bb864ca7e60be832a1958c8c52a2c227cd4cd22}
BENCHSTAT=golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce

tiers=generic
count=10
samples=20
out=

die() {
	echo "compare.sh: $*" >&2
	exit 1
}

while (($# > 0)); do
	case $1 in
	-tiers | -count | -samples | -out)
		(($# >= 2)) || die "$1 needs a value"
		case $1 in
		-tiers) tiers=$2 ;;
		-count) count=$2 ;;
		-samples) samples=$2 ;;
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

[[ $count =~ ^[1-9][0-9]*$ ]] || die "-count must be a positive integer"
[[ $samples =~ ^[1-9][0-9]*$ ]] || die "-samples must be a positive integer"

IFS=, read -r -a tier_list <<<"$tiers"
((${#tier_list[@]} > 0)) || die "-tiers is empty"
for tier in "${tier_list[@]}"; do
	[[ $tier =~ ^[a-z0-9_]+$ ]] || die "bad tier name \"$tier\""
done

# c_tier prints the name that libfaest gives the tier.
c_tier() {
	if [[ $1 == generic ]]; then
		echo soft
	else
		echo "$1"
	fi
}

# to_bench reads faest-benchmark output and prints Go benchmark lines. A C
# line looks like
#
#	faest128s    sign    median    1234.56 us   mean    1300.00 us   min ...
#
# and the name FAEST-EM-128s is faestem128s in C.
to_bench() {
	awk -v samples="$samples" '
		$3 == "median" && $6 == "mean" {
			name = $1
			sub(/^faestem/, "FAEST-EM-", name)
			sub(/^faest/, "FAEST-", name)
			mean = $7
			if ($8 == "us") {
				mean *= 1000
			} else if ($8 != "ns") {
				print "unknown unit " $8 > "/dev/stderr"
				exit 1
			}
			iters = ($2 == "pubkey") ? 100 * samples : samples
			printf "BenchmarkFAEST/%s/%s %d %.2f ns/op\n", name, $2, iters, mean
		}
	'
}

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

if [[ -z $out ]]; then
	out=$(mktemp -d "${TMPDIR:-/tmp}/faest-bench.XXXXXX")
fi
mkdir -p "$out/raw"
out=$(cd "$out" && pwd)

echo "output directory: $out" >&2

src=$out/libfaest
if [[ ! -d $src/.git ]]; then
	git init -q "$src"
	git -C "$src" fetch -q --depth 1 https://github.com/jedisct1/libfaest "$LIBFAEST_SHA"
	git -C "$src" checkout -q --detach FETCH_HEAD
fi
[[ $(git -C "$src" rev-parse HEAD) == "$LIBFAEST_SHA" ]] || die "$src is not at $LIBFAEST_SHA"

cmake -S "$src" -B "$src/build" -DCMAKE_BUILD_TYPE=Release -DFAEST_BUILD_BENCHMARK=ON >"$out/raw/cmake.txt"
cmake --build "$src/build" --target faest-benchmark -j "$(getconf _NPROCESSORS_ONLN)" >>"$out/raw/cmake.txt"
cbin=$src/build/faest-benchmark

gobin=$out/faest.test
(cd "$mod" && go test -c -o "$gobin" .)

cc_cmd=$(sed -n 's/^CMAKE_C_COMPILER:[A-Z]*=//p' "$src/build/CMakeCache.txt")
{
	echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "cpu: $(cpu_model)"
	echo "machine: $(uname -sm)"
	"$cc_cmd" --version | sed -n 1p
	go version
	echo "libfaest: $LIBFAEST_SHA"
	echo "faest: $(git -C "$mod" rev-parse HEAD 2>/dev/null || echo unknown)"
	echo "benchstat: $BENCHSTAT"
	echo "tiers: $tiers"
	echo "count: $count"
	echo "samples: $samples"
} >"$out/env.txt"
cat "$out/env.txt" >&2

for tier in "${tier_list[@]}"; do
	: >"$out/c-$tier.bench"
	: >"$out/go-$tier.bench"
done

# run_c runs the C benchmark for one tier. libfaest falls back to another tier
# when FAEST_IMPLEMENTATION names one that this CPU can't run, so the check of
# the name on the first line is what proves that the right tier ran.
run_c() {
	local tier=$1 ctier tmp
	ctier=$(c_tier "$tier")
	tmp=$out/raw/c-$tier.run

	FAEST_IMPLEMENTATION=$ctier "$cbin" all "$samples" >"$tmp" || {
		cat "$tmp" >&2
		die "faest-benchmark failed for tier $tier"
	}
	[[ $(sed -n 1p "$tmp") == "implementation: $ctier" ]] ||
		die "faest-benchmark ran \"$(sed -n 1p "$tmp")\", not $ctier"

	cat "$tmp" >>"$out/raw/c-$tier.txt"
	to_bench <"$tmp" >>"$out/c-$tier.bench"
}

# run_go runs the Go benchmark for one tier. ops is a regular expression for
# the operations, iters the iteration count, and want the number of result
# lines to expect. A tier that this CPU can't run makes the test skip, and the
# line count catches that.
run_go() {
	local tier=$1 ops=$2 iters=$3 want=$4 tmp
	tmp=$out/raw/go-$tier.run

	FAEST_IMPLEMENTATION=$tier "$gobin" -test.run '^$' \
		-test.bench "^BenchmarkFAEST\$/^$tier\$/.*/^($ops)\$" \
		-test.cpu 1 -test.benchtime "${iters}x" >"$tmp" || {
		cat "$tmp" >&2
		die "the Go benchmark failed for tier $tier"
	}
	[[ $(grep -c '^BenchmarkFAEST/' "$tmp") -eq $want ]] || {
		cat "$tmp" >&2
		die "the Go benchmark for tier $tier didn't report $want results"
	}

	cat "$tmp" >>"$out/raw/go-$tier.txt"
	sed -n -e "s|^BenchmarkFAEST/$tier/|BenchmarkFAEST/|p" "$tmp" >>"$out/go-$tier.bench"
}

for ((i = 1; i <= count; i++)); do
	for tier in "${tier_list[@]}"; do
		echo "run $i of $count, tier $tier" >&2
		run_c "$tier"
		# There are 12 parameter sets.
		run_go "$tier" 'sign|verify' "$samples" 24
		run_go "$tier" pubkey $((100 * samples)) 12
	done
done

for tier in "${tier_list[@]}"; do
	{
		echo "tier $tier (C $(c_tier "$tier"))"
		(cd "$out" && go run "$BENCHSTAT" "C=c-$tier.bench" "Go=go-$tier.bench")
		echo
	} | tee "$out/benchstat-$tier.txt"
done
