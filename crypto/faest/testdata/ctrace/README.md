# libfaest golden vectors

`trace.c` prints one JSON document of golden test vectors for a pure-Go FAEST
port. `libfaest-vectors.json` is its output, and `run.log` records the run that
produced it.

- Upstream: <https://github.com/jedisct1/libfaest>, pinned at commit
  `2bb864ca7e60be832a1958c8c52a2c227cd4cd22` (MIT, FAEST 3.0, all 12 parameter
  sets).
- Every value comes from running libfaest. `trace.c` calls the vtable of
  `faest_soft_implementation` in the order of `faest_generic_sign` and
  `faest_generic_verify`, then aborts unless the signature is byte-identical to
  the real `faest_generic_sign`, its SHA-256 equals `src/test/vectors.h`, and the
  real `faest_generic_verify` accepts it.
- The output is valid only if the exit status is 0. Diagnostics go to stderr.

## Contents

| Key | Entries | Meaning |
|---|---|---|
| `signature_vectors` | 12 | sk, pk, msg and rho (`tv_message`, `tv_rho`) from `vectors.h`, and every signing intermediate. Large values (`c`, `u`, `v`, `witness`, `d`, `decom`, `signature`) appear as SHA-256 digests. `verify` holds `delta`, `q_sha256` (before `d` is applied), `q_tilde`, `d_tilde`, `a0`, plus the extras `q_after_d_sha256` and `q_bar`. `u_bar`, `v_bar` and `q_bar` are 10 masks of lambda/8 bytes, concatenated. |
| `keygen` | 24 | `faest_generic_keypair` for each set with seed 00..1f and with 32 bytes of 0xa5. |
| `prg` | 55 | `prg_many`, one key per lambda (key byte i = i), iv byte i = 15 - i, tweaks 0, 1, 0x80000000, 0x7fffffff, 0xffffffff, and len in {16, 2l/8, 4l/8, 128} without duplicates. |
| `leaf_hash` | 6 | Per lambda two pairs, all bytes mod 256. Pair 0: uhash[i] = i, x[i] = 37i. Pair 1: uhash[i] = 37i, x[i] = i. uhash is 3l/8 bytes, x is 4l/8, out is 3l/8. |
| `field_mul` | 12 | Per lambda four pairs: (0, 37i), (1, 37i), (all ones, all ones), (i, 37i). Byte 0 is the low byte; 1 is `01 00 ..`. |
| `rijndael` | 16 | `soft_expand_key` plus `soft_rijndael_encrypt` for (nk,nb) in (4,4), (6,4), (8,4), (6,6), (8,8), two patterns each. Pattern 0: key[i] = i, in[i] = 17i, which for nb=4 is FIPS 197 appendix C. Pattern 1: key[i] = 37i, in[i] = 255 - i. Entries with `"vartime":true` use the T-table path (nb=4 only) and equal their `"vartime":false` twins. |

## Rebuild and rerun

Needs a C compiler. Run from a checkout of libfaest at the pinned commit;
`<dir>` is the directory that holds `trace.c`.

```sh
git clone https://github.com/jedisct1/libfaest && cd libfaest
git checkout 2bb864ca7e60be832a1958c8c52a2c227cd4cd22
cp <dir>/trace.c src/test/trace.c    # it includes ../faest/sign.h and vectors.h
gcc -std=c99 -O2 -Wall -Wextra -Isrc/include -o trace \
    src/common/*.c src/faest/*.c src/test/trace.c
./trace > libfaest-vectors.json
FAEST_IMPLEMENTATION=soft ./trace > soft.json && cmp libfaest-vectors.json soft.json
```

The default run takes about 6 s and the soft run about 12 s on one core. The
two outputs must be identical, because `trace.c` only calls soft vtable
functions explicitly. The upstream tests build with:

```sh
cmake -S . -B build -DFAEST_BUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build && ./build/faest-test    # prints "all tests passed"
```

`gcc` also warns about four spots in upstream files (`fast/qs.h`, `soft.c`,
`soft_aes.h`); none is in `trace.c`.

## Signature layout

`layout.c` prints the sizes and signature offsets of the 12 parameter sets, as
the rows of `cLayout` in `internal/params/params_internal_test.go`. It links
upstream's `params.c` and `tables.c`, so the values come from the real
`faest_params` structs, not from a copy of the macros. The Go test compares its
derived values with them.

```sh
git clone https://github.com/jedisct1/libfaest && git -C libfaest checkout 2bb864ca7e60be832a1958c8c52a2c227cd4cd22
mkdir build && cd build            # outside the checkout
cc -std=c99 -O2 -Wall -Wextra -I../libfaest/src/faest -o layout \
    ../libfaest/src/faest/params.c ../libfaest/src/faest/tables.c <dir>/layout.c
./layout > layout.out              # 12 rows, exit status 0
```

`<dir>` is the directory that holds `layout.c`. The exit status is 0 only if
`sig_length == off_ctr + 4` holds for every set. The output must equal the rows
of `cLayout`:

```sh
sed -n '/^var cLayout/,/^}$/p' internal/params/params_internal_test.go \
    | grep '^\s{"FAEST' | diff - layout.out
```
