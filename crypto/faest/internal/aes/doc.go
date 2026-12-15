// Package aes implements the Rijndael and AES-CTR code that FAEST needs: a
// constant-time cipher for any (nk, nb) in {4, 6, 8}, a variable-time T-table
// twin for public data, and the batched AES-CTR kernels of the commit and
// verify steps.
//
// Everything except the functions named *Vartime is constant-time: no secret
// value decides a branch, a loop count or a memory index. The *Vartime
// functions index tables with their data and so may only see public data.
//
// The package ports libfaest's soft tier (src/faest/soft_aes.h,
// src/common/softaes.c and src/faest/soft.c) at commit
// 2bb864ca7e60be832a1958c8c52a2c227cd4cd22. It imports only the standard
// library and internal/span.
package aes
