# libfaest golden vectors

`trace.c` prints one JSON document of golden test vectors for a pure-Go FAEST
port. `libfaest-vectors.json` is its output, and `run.log` records the runs that
produced it. With `--full FILE` it also writes `libfaest-full.json`: the large
intermediates of two parameter sets in full, not as digests.

- Upstream: <https://github.com/jedisct1/libfaest>, pinned at commit
  `2bb864ca7e60be832a1958c8c52a2c227cd4cd22` (MIT, FAEST 3.0, all 12 parameter
  sets).
- Every value comes from running libfaest. `trace.c` calls the vtable of
  `faest_soft_implementation` in the order of `faest_generic_sign` and
  `faest_generic_verify`, then aborts unless the signature is byte-identical to
  the real `faest_generic_sign`, its SHA-256 equals `src/test/vectors.h`, and the
  real `faest_generic_verify` accepts it.
- The output is valid only if the exit status is 0. Diagnostics go to stderr.
- `--full` changes nothing on stdout. The run with and without it prints the
  same bytes.

## Contents

| Key | Entries | Meaning |
|---|---|---|
| `signature_vectors` | 12 | sk, pk, msg and rho (`tv_message`, `tv_rho`) from `vectors.h`, and every signing intermediate. Large values (`c`, `u`, `v`, `witness`, `d`, `decom`, `signature`) appear as SHA-256 digests. `verify` holds `delta`, `q_sha256` (before `d` is applied), `q_tilde`, `d_tilde`, `a0`, plus the extras `q_after_d_sha256` and `q_bar`. `u_bar`, `v_bar` and `q_bar` are 10 masks of lambda/8 bytes, concatenated. |
| `keygen` | 24 | `faest_generic_keypair` for each set with seed 00..1f and with 32 bytes of 0xa5. |
| `prg` | 55 | `prg_many`, one key per lambda (key byte i = i), iv byte i = 15 - i, tweaks 0, 1, 0x80000000, 0x7fffffff, 0xffffffff, and len in {16, 2l/8, 4l/8, 128} without duplicates. |
| `leaf_hash` | 6 | Per lambda two pairs, all bytes mod 256. Pair 0: uhash[i] = i, x[i] = 37i. Pair 1: uhash[i] = 37i, x[i] = i. uhash is 3l/8 bytes, x is 4l/8, out is 3l/8. |
| `field_mul` | 12 | Per lambda four pairs: (0, 37i), (1, 37i), (all ones, all ones), (i, 37i). Byte 0 is the low byte; 1 is `01 00 ..`. |
| `rijndael` | 16 | `soft_expand_key` plus `soft_rijndael_encrypt` for (nk,nb) in (4,4), (6,4), (8,4), (6,6), (8,8), two patterns each. Pattern 0: key[i] = i, in[i] = 17i, which for nb=4 is FIPS 197 appendix C. Pattern 1: key[i] = 37i, in[i] = 255 - i. Entries with `"vartime":true` use the T-table path (nb=4 only) and equal their `"vartime":false` twins. |

## Full intermediates

`libfaest-vectors.json` lists the large intermediates (`c`, `u`, `v`, `witness`,
`d`, `decom`, `signature`, `q`, `q_after_d`) as SHA-256 digests. A digest says
where a port diverges, not what the right bytes are. `libfaest-full.json` holds
those values in full for `FAEST-128f` and `FAEST-EM-128f`, one FAEST and one
FAEST-EM set at lambda = 128. The file is about 190 KB.

```json
{"libfaest": "<sha>", "sets": [
  {"name": "FAEST-128f", "c": "..", "u": "..", "v": "..", "witness": "..",
   "d": "..", "decom": "..", "signature": "..",
   "verify": {"q": "..", "q_after_d": ".."}},
  {"name": "FAEST-EM-128f", ...}]}
```

Each value is the libfaest buffer, byte for byte, as lowercase hex. `trace.c`
copies it when it prints the digest, then aborts unless SHA-256 of the copy
equals that digest and the length is the expected one. So every full value
hashes to the matching `*_sha256` in `libfaest-vectors.json`, and
`internal/faesttest` checks this again in Go. As with stdout, the file is valid
only if the exit status is 0.

In the table, `lb` is `lambda / 8`, and `ell` and `ell_bytes` are the fields of
`faest_params` in `src/faest/params.h`. Bit `i` of a bit string is bit `i % 8`
of byte `i / 8` (`get_bit`, `bits.h:28`).

| Key | Length | Layout |
|---|---|---|
| `c` | `(tau - 1) * ell_bytes` | `tau - 1` strings of `ell_bytes`. String `i - 1` is `u_0 ^ u_i`, the difference of the first and the i-th VOLE vector (`soft.c:458-462`). It is the first field of the signature, at `off_c`. |
| `u` | `ell_bytes` | The first vector `u_0` as a bit string of `ell` bits (`soft.c:458`). No padding: `ell` is a multiple of 8 for both sets. The masks past bit `ell` are not part of it. |
| `v` | `ell * lb` | `ell` rows of `lb` bytes, row-major and without padding between rows. Row `r` starts at `r * lb` (`soft.c:424-431`). Bit `k` of row `r` is bit `k % 8` of byte `k / 8`. Only bits `k < delta_bits = lambda - w_grind` can be set; the others are zero (`soft.c:427-430`). The rows past `ell` (the masks) are not included. The libfaest buffer is 1024 bytes longer for slack (`FAEST_ROWS_BYTES`, `implementations.h:11`), which is not recorded. |
| `witness` | `ell_bytes` | The OWF witness as a bit string, written by `extend_witness` (`soft.c:84-125`): the `lb` key bytes; then, for FAEST only, the key-schedule words `w[word]` for which `rijndael_ks_sub_word` holds, each as 4 little-endian bytes, up to `lke / 8` bytes in total (`soft.c:94-102`); then for each of `beta` blocks and each even round `r` in `2 .. rounds - 2`, the `4 * nst` bytes of the state after `SubBytes` and `ShiftRows` of round `r`, copied as they lie in memory (`soft.c:104-125`). For FAEST-128f that is 16 + 40 + 4 * 16 = 120 bytes; for FAEST-EM-128f, 16 + 4 * 16 = 80, because EM has no key-schedule part and `beta = 1`. |
| `d` | `ell_bytes` | `witness ^ u`, byte for byte (`sign.c:239-241`). It is the field of the signature at `off_d`. |
| `decom` | `opening_length` | The opening, as `faest_generic_open` writes it (`sign.c:57-122`, copied in `trace.c`). First `tau` commitments of `com_length` bytes each, commitment `i` at `i * com_length`, for the hidden leaf of vector `i` (`sign.c:111-119`): the leaf hash for FAEST (`3 * lb` bytes), the raw PRG output for EM (`2 * lb`). Then `t_open` keys of `lb` bytes each, in reverse order of discovery: the first revealed key is the last one (`sign.c:97`). It is the field of the signature at `off_decom`. |
| `signature` | `sig_length` | The signature, laid out as the `off_*` fields of `faest_params` give it: `c`, `c_mult`, `u_tilde`, `d`, `a_tilde`, `decom`, `chall_3`, `iv_pre`, `ctr` (see Signature layout below). `ctr` is 4 bytes, little-endian. |
| `verify.q` | `ell * lb` | The verifier's `rec->q` after `reconstruct` and before `verify`. It has the layout of `v` (`soft.c:521`). |
| `verify.q_after_d` | `ell * lb` | `rec->q` after `verify` has added `delta` to every row `i` whose bit `get_bit(d, i)` is set: `row_i ^= delta * d_i` as a field element of `lb` bytes (`soft.c:1222-1226`). The layout is that of `q`. |

The buffers satisfy these relations, which `internal/faesttest` checks and
which pin the row order and the bit order. Row `r` of `v`, `q` and `q_after_d`
is `lb` bytes, and `delta` is `verify.delta` of `libfaest-vectors.json`:

- `d = witness ^ u`, byte for byte.
- `q[r] = v[r] ^ delta` if bit `r` of `u` is set, else `v[r]`.
- `q_after_d[r] = q[r] ^ delta` if bit `r` of `d` is set, else `q[r]`. It follows
  that `q_after_d[r] = v[r] ^ delta` if bit `r` of `witness` is set, else `v[r]`.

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
functions explicitly.

To write `libfaest-full.json` as well, add `--full`. Stdout, and so
`libfaest-vectors.json`, is unchanged:

```sh
./trace --full libfaest-full.json > libfaest-vectors.json
FAEST_IMPLEMENTATION=soft ./trace --full full-soft.json > soft.json
cmp libfaest-vectors.json soft.json && cmp libfaest-full.json full-soft.json
```

The upstream tests build with:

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
