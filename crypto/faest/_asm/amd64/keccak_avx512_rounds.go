//nolint:depguard,ireturn,mnd,revive // avo registers and operands are interfaces; the numbers are the ISA's
package main

import (
	"strconv"
	"strings"

	. "github.com/mmcloughlin/avo/build"
	. "github.com/mmcloughlin/avo/operand"
	. "github.com/mmcloughlin/avo/reg"
)

// kc8LoopRounds is the body of the round loop of the 8-way AVX-512 Keccak
// permutation of libfaest at 2bb864c, in AT&T syntax with the operand order
// that avo uses: 4 rounds, scheduled by libfaest's tools/keccak_x8_asm.zig and
// tools/keccak_x8_order.json (src/faest/fast/keccak_x8_avx512_asm.h, lines
// 60-543). It permutes in place: Z0-Z24 hold the lanes at the start and the
// end of every 4 rounds, Z25-Z29 the parities and Z30 and Z31 the temporaries.
// The round constant of round r of the 4 is the broadcast of the quadword at
// 8*r from the loop's pointer. The text is libfaest's, under the license that
// NOTICE reproduces.
const kc8LoopRounds = `
vmovdqa64 %zmm0,%zmm25
vmovdqa64 %zmm1,%zmm26
vmovdqa64 %zmm3,%zmm28
vmovdqa64 %zmm4,%zmm29
vmovdqa64 %zmm2,%zmm27
vpternlogq $0x96,%zmm14,%zmm9,%zmm29
vpternlogq $0x96,%zmm13,%zmm8,%zmm28
vpternlogq $0x96,%zmm24,%zmm19,%zmm29
vpternlogq $0x96,%zmm12,%zmm7,%zmm27
vpternlogq $0x96,%zmm23,%zmm18,%zmm28
vprolq $1,%zmm28,%zmm31
vpternlogq $0x96,%zmm11,%zmm6,%zmm26
vpternlogq $0x96,%zmm10,%zmm5,%zmm25
vpternlogq $0x96,%zmm21,%zmm16,%zmm26
vpxorq %zmm26,%zmm31,%zmm31
vprolq $1,%zmm26,%zmm30
vpternlogq $0x96,%zmm20,%zmm15,%zmm25
vpxorq %zmm31,%zmm7,%zmm7
vprolq $6,%zmm7,%zmm7
vprolq $1,%zmm25,%zmm26
vpxorq %zmm28,%zmm26,%zmm26
vpternlogq $0x96,%zmm22,%zmm17,%zmm27
vprolq $1,%zmm27,%zmm28
vpxorq %zmm25,%zmm28,%zmm28
vprolq $1,%zmm29,%zmm25
vpxorq %zmm31,%zmm22,%zmm22
vprolq $61,%zmm22,%zmm22
vpxorq %zmm28,%zmm1,%zmm1
vpxorq %zmm29,%zmm30,%zmm30
vpxorq %zmm28,%zmm11,%zmm11
vpxorq %zmm28,%zmm6,%zmm6
vpxorq %zmm30,%zmm10,%zmm10
vpxorq %zmm27,%zmm25,%zmm25
vprolq $3,%zmm10,%zmm10
vpxorq %zmm26,%zmm24,%zmm24
vprolq $14,%zmm24,%zmm24
vprolq $1,%zmm1,%zmm1
vpxorq %zmm30,%zmm0,%zmm0
vpxorq %zmm28,%zmm21,%zmm21
vpxorq %zmm26,%zmm4,%zmm4
vpxorq %zmm30,%zmm20,%zmm20
vpxorq %zmm25,%zmm18,%zmm18
vprolq $21,%zmm18,%zmm18
vpxorq %zmm31,%zmm12,%zmm12
vprolq $18,%zmm20,%zmm20
vprolq $44,%zmm6,%zmm6
vprolq $43,%zmm12,%zmm12
vpxorq %zmm26,%zmm9,%zmm9
vpxorq %zmm28,%zmm16,%zmm16
vpxorq %zmm31,%zmm17,%zmm17
vmovdqa64 %zmm6,%zmm29
vmovdqa64 %zmm0,%zmm27
vpternlogq $0xd2,%zmm12,%zmm6,%zmm0
vpxorq %zmm26,%zmm19,%zmm19
vprolq $8,%zmm19,%zmm19
vprolq $45,%zmm16,%zmm16
vpxorq %zmm25,%zmm3,%zmm3
vpternlogq $0xd2,%zmm18,%zmm12,%zmm6
vprolq $20,%zmm9,%zmm9
vpxorq %zmm25,%zmm13,%zmm13
vprolq $28,%zmm3,%zmm3
vpternlogq $0xd2,%zmm24,%zmm18,%zmm12
vpternlogq $0xd2,%zmm27,%zmm24,%zmm18
vpternlogq $0xd2,%zmm29,%zmm27,%zmm24
vpxorq %zmm31,%zmm2,%zmm2
vmovdqa64 %zmm3,%zmm27
vmovdqa64 %zmm9,%zmm29
vpternlogq $0x9c,%zmm22,%zmm16,%zmm3
vpternlogq $0x9c,%zmm27,%zmm22,%zmm9
vprolq $25,%zmm13,%zmm13
vpternlogq $0x9c,%zmm16,%zmm10,%zmm22
vpternlogq $0x9c,%zmm10,%zmm29,%zmm16
vprolq $2,%zmm21,%zmm21
vpternlogq $0x9c,%zmm29,%zmm27,%zmm10
vmovdqa64 %zmm1,%zmm27
vpternlogq $0xd2,%zmm13,%zmm7,%zmm27
vmovdqa64 %zmm1,%zmm29
vprolq $15,%zmm17,%zmm17
vmovdqa64 %zmm7,%zmm1
vmovdqa64 %zmm13,%zmm7
vprolq $27,%zmm4,%zmm4
vmovdqa64 %zmm19,%zmm13
vpternlogq $0xd2,%zmm29,%zmm20,%zmm13
vpxorq %zmm30,%zmm5,%zmm5
vprolq $36,%zmm5,%zmm5
vprolq $10,%zmm11,%zmm11
vpxorq %zmm25,%zmm23,%zmm23
vprolq $56,%zmm23,%zmm23
vpxorq %zmm26,%zmm14,%zmm14
vpternlogq $0xc6,%zmm1,%zmm20,%zmm29
vprolq $62,%zmm2,%zmm2
vpternlogq $0xd2,%zmm19,%zmm7,%zmm1
vpternlogq $0xd2,%zmm20,%zmm19,%zmm7
vmovdqa64 %zmm27,%zmm20
vmovdqa64 %zmm4,%zmm27
vpxorq %zmm25,%zmm8,%zmm8
vmovdqa64 %zmm29,%zmm19
vpxorq %zmm30,%zmm15,%zmm15
vpternlogq $0xc6,%zmm5,%zmm23,%zmm4
vmovdqa64 %zmm11,%zmm29
vpternlogq $0xc6,%zmm17,%zmm5,%zmm11
vpternlogq $0xc6,%zmm29,%zmm27,%zmm5
vprolq $41,%zmm15,%zmm15
vpternlogq $0xd2,%zmm23,%zmm17,%zmm29
vpternlogq $0xc6,%zmm27,%zmm17,%zmm23
vmovdqa64 %zmm29,%zmm17
vmovdqa64 %zmm2,%zmm29
vprolq $55,%zmm8,%zmm8
vpxorq 0(%[rc])%{1to8%},%zmm0,%zmm0
vmovdqa64 %zmm2,%zmm27
vprolq $39,%zmm14,%zmm14
vpternlogq $0xd2,%zmm14,%zmm8,%zmm27
vmovdqa64 %zmm14,%zmm2
vmovdqa64 %zmm8,%zmm14
vmovdqa64 %zmm21,%zmm8
vmovdqa64 %zmm2,%zmm21
vpternlogq $0xc6,%zmm15,%zmm14,%zmm21
vpternlogq $0xd2,%zmm8,%zmm15,%zmm2
vpternlogq $0x9c,%zmm29,%zmm8,%zmm14
vpternlogq $0xc6,%zmm29,%zmm15,%zmm8
vmovdqa64 %zmm27,%zmm15
vmovdqa64 %zmm0,%zmm25
vmovdqa64 %zmm6,%zmm26
vmovdqa64 %zmm18,%zmm28
vmovdqa64 %zmm24,%zmm29
vmovdqa64 %zmm12,%zmm27
vpternlogq $0x96,%zmm19,%zmm9,%zmm29
vpternlogq $0x96,%zmm13,%zmm3,%zmm28
vpternlogq $0x96,%zmm14,%zmm4,%zmm29
vpternlogq $0x96,%zmm7,%zmm22,%zmm27
vpternlogq $0x96,%zmm8,%zmm23,%zmm28
vprolq $1,%zmm28,%zmm31
vpternlogq $0x96,%zmm1,%zmm16,%zmm26
vpternlogq $0x96,%zmm20,%zmm10,%zmm25
vpternlogq $0x96,%zmm21,%zmm11,%zmm26
vpxorq %zmm26,%zmm31,%zmm31
vprolq $1,%zmm26,%zmm30
vpternlogq $0x96,%zmm15,%zmm5,%zmm25
vpxorq %zmm31,%zmm22,%zmm22
vprolq $6,%zmm22,%zmm22
vprolq $1,%zmm25,%zmm26
vpxorq %zmm28,%zmm26,%zmm26
vpternlogq $0x96,%zmm2,%zmm17,%zmm27
vprolq $1,%zmm27,%zmm28
vpxorq %zmm25,%zmm28,%zmm28
vprolq $1,%zmm29,%zmm25
vpxorq %zmm31,%zmm2,%zmm2
vprolq $61,%zmm2,%zmm2
vpxorq %zmm28,%zmm6,%zmm6
vpxorq %zmm29,%zmm30,%zmm30
vpxorq %zmm28,%zmm1,%zmm1
vpxorq %zmm28,%zmm16,%zmm16
vpxorq %zmm30,%zmm20,%zmm20
vpxorq %zmm27,%zmm25,%zmm25
vprolq $3,%zmm20,%zmm20
vpxorq %zmm26,%zmm14,%zmm14
vprolq $14,%zmm14,%zmm14
vprolq $1,%zmm6,%zmm6
vpxorq %zmm30,%zmm0,%zmm0
vpxorq %zmm28,%zmm21,%zmm21
vpxorq %zmm26,%zmm24,%zmm24
vpxorq %zmm30,%zmm15,%zmm15
vpxorq %zmm25,%zmm23,%zmm23
vprolq $21,%zmm23,%zmm23
vpxorq %zmm31,%zmm7,%zmm7
vprolq $18,%zmm15,%zmm15
vprolq $44,%zmm16,%zmm16
vprolq $43,%zmm7,%zmm7
vpxorq %zmm26,%zmm9,%zmm9
vpxorq %zmm28,%zmm11,%zmm11
vpxorq %zmm31,%zmm17,%zmm17
vmovdqa64 %zmm16,%zmm29
vmovdqa64 %zmm0,%zmm27
vpternlogq $0xd2,%zmm7,%zmm16,%zmm0
vpxorq %zmm26,%zmm4,%zmm4
vprolq $8,%zmm4,%zmm4
vprolq $45,%zmm11,%zmm11
vpxorq %zmm25,%zmm18,%zmm18
vpternlogq $0xd2,%zmm23,%zmm7,%zmm16
vprolq $20,%zmm9,%zmm9
vpxorq %zmm25,%zmm13,%zmm13
vprolq $28,%zmm18,%zmm18
vpternlogq $0xd2,%zmm14,%zmm23,%zmm7
vpternlogq $0xd2,%zmm27,%zmm14,%zmm23
vpternlogq $0xd2,%zmm29,%zmm27,%zmm14
vpxorq %zmm31,%zmm12,%zmm12
vmovdqa64 %zmm18,%zmm27
vmovdqa64 %zmm9,%zmm29
vpternlogq $0x9c,%zmm2,%zmm11,%zmm18
vpternlogq $0x9c,%zmm27,%zmm2,%zmm9
vprolq $25,%zmm13,%zmm13
vpternlogq $0x9c,%zmm11,%zmm20,%zmm2
vpternlogq $0x9c,%zmm20,%zmm29,%zmm11
vprolq $2,%zmm21,%zmm21
vpternlogq $0x9c,%zmm29,%zmm27,%zmm20
vmovdqa64 %zmm6,%zmm27
vpternlogq $0xd2,%zmm13,%zmm22,%zmm27
vmovdqa64 %zmm6,%zmm29
vprolq $15,%zmm17,%zmm17
vmovdqa64 %zmm22,%zmm6
vmovdqa64 %zmm13,%zmm22
vprolq $27,%zmm24,%zmm24
vmovdqa64 %zmm4,%zmm13
vpternlogq $0xd2,%zmm29,%zmm15,%zmm13
vpxorq %zmm30,%zmm10,%zmm10
vprolq $36,%zmm10,%zmm10
vprolq $10,%zmm1,%zmm1
vpxorq %zmm25,%zmm8,%zmm8
vprolq $56,%zmm8,%zmm8
vpxorq %zmm26,%zmm19,%zmm19
vpternlogq $0xc6,%zmm6,%zmm15,%zmm29
vprolq $62,%zmm12,%zmm12
vpternlogq $0xd2,%zmm4,%zmm22,%zmm6
vpternlogq $0xd2,%zmm15,%zmm4,%zmm22
vmovdqa64 %zmm27,%zmm15
vmovdqa64 %zmm24,%zmm27
vpxorq %zmm25,%zmm3,%zmm3
vmovdqa64 %zmm29,%zmm4
vpxorq %zmm30,%zmm5,%zmm5
vpternlogq $0xc6,%zmm10,%zmm8,%zmm24
vmovdqa64 %zmm1,%zmm29
vpternlogq $0xc6,%zmm17,%zmm10,%zmm1
vpternlogq $0xc6,%zmm29,%zmm27,%zmm10
vprolq $41,%zmm5,%zmm5
vpternlogq $0xd2,%zmm8,%zmm17,%zmm29
vpternlogq $0xc6,%zmm27,%zmm17,%zmm8
vmovdqa64 %zmm29,%zmm17
vmovdqa64 %zmm12,%zmm29
vprolq $55,%zmm3,%zmm3
vpxorq 8(%[rc])%{1to8%},%zmm0,%zmm0
vmovdqa64 %zmm12,%zmm27
vprolq $39,%zmm19,%zmm19
vpternlogq $0xd2,%zmm19,%zmm3,%zmm27
vmovdqa64 %zmm19,%zmm12
vmovdqa64 %zmm3,%zmm19
vmovdqa64 %zmm21,%zmm3
vmovdqa64 %zmm12,%zmm21
vpternlogq $0xc6,%zmm5,%zmm19,%zmm21
vpternlogq $0xd2,%zmm3,%zmm5,%zmm12
vpternlogq $0x9c,%zmm29,%zmm3,%zmm19
vpternlogq $0xc6,%zmm29,%zmm5,%zmm3
vmovdqa64 %zmm27,%zmm5
vmovdqa64 %zmm0,%zmm25
vmovdqa64 %zmm16,%zmm26
vmovdqa64 %zmm23,%zmm28
vmovdqa64 %zmm14,%zmm29
vmovdqa64 %zmm7,%zmm27
vpternlogq $0x96,%zmm4,%zmm9,%zmm29
vpternlogq $0x96,%zmm13,%zmm18,%zmm28
vpternlogq $0x96,%zmm19,%zmm24,%zmm29
vpternlogq $0x96,%zmm22,%zmm2,%zmm27
vpternlogq $0x96,%zmm3,%zmm8,%zmm28
vprolq $1,%zmm28,%zmm31
vpternlogq $0x96,%zmm6,%zmm11,%zmm26
vpternlogq $0x96,%zmm15,%zmm20,%zmm25
vpternlogq $0x96,%zmm21,%zmm1,%zmm26
vpxorq %zmm26,%zmm31,%zmm31
vprolq $1,%zmm26,%zmm30
vpternlogq $0x96,%zmm5,%zmm10,%zmm25
vpxorq %zmm31,%zmm2,%zmm2
vprolq $6,%zmm2,%zmm2
vprolq $1,%zmm25,%zmm26
vpxorq %zmm28,%zmm26,%zmm26
vpternlogq $0x96,%zmm12,%zmm17,%zmm27
vprolq $1,%zmm27,%zmm28
vpxorq %zmm25,%zmm28,%zmm28
vprolq $1,%zmm29,%zmm25
vpxorq %zmm31,%zmm12,%zmm12
vprolq $61,%zmm12,%zmm12
vpxorq %zmm28,%zmm16,%zmm16
vpxorq %zmm29,%zmm30,%zmm30
vpxorq %zmm28,%zmm6,%zmm6
vpxorq %zmm28,%zmm11,%zmm11
vpxorq %zmm30,%zmm15,%zmm15
vpxorq %zmm27,%zmm25,%zmm25
vprolq $3,%zmm15,%zmm15
vpxorq %zmm26,%zmm19,%zmm19
vprolq $14,%zmm19,%zmm19
vprolq $1,%zmm16,%zmm16
vpxorq %zmm30,%zmm0,%zmm0
vpxorq %zmm28,%zmm21,%zmm21
vpxorq %zmm26,%zmm14,%zmm14
vpxorq %zmm30,%zmm5,%zmm5
vpxorq %zmm25,%zmm8,%zmm8
vprolq $21,%zmm8,%zmm8
vpxorq %zmm31,%zmm22,%zmm22
vprolq $18,%zmm5,%zmm5
vprolq $44,%zmm11,%zmm11
vprolq $43,%zmm22,%zmm22
vpxorq %zmm26,%zmm9,%zmm9
vpxorq %zmm28,%zmm1,%zmm1
vpxorq %zmm31,%zmm17,%zmm17
vmovdqa64 %zmm11,%zmm29
vmovdqa64 %zmm0,%zmm27
vpternlogq $0xd2,%zmm22,%zmm11,%zmm0
vpxorq %zmm26,%zmm24,%zmm24
vprolq $8,%zmm24,%zmm24
vprolq $45,%zmm1,%zmm1
vpxorq %zmm25,%zmm23,%zmm23
vpternlogq $0xd2,%zmm8,%zmm22,%zmm11
vprolq $20,%zmm9,%zmm9
vpxorq %zmm25,%zmm13,%zmm13
vprolq $28,%zmm23,%zmm23
vpternlogq $0xd2,%zmm19,%zmm8,%zmm22
vpternlogq $0xd2,%zmm27,%zmm19,%zmm8
vpternlogq $0xd2,%zmm29,%zmm27,%zmm19
vpxorq %zmm31,%zmm7,%zmm7
vmovdqa64 %zmm23,%zmm27
vmovdqa64 %zmm9,%zmm29
vpternlogq $0x9c,%zmm12,%zmm1,%zmm23
vpternlogq $0x9c,%zmm27,%zmm12,%zmm9
vprolq $25,%zmm13,%zmm13
vpternlogq $0x9c,%zmm1,%zmm15,%zmm12
vpternlogq $0x9c,%zmm15,%zmm29,%zmm1
vprolq $2,%zmm21,%zmm21
vpternlogq $0x9c,%zmm29,%zmm27,%zmm15
vmovdqa64 %zmm16,%zmm27
vpternlogq $0xd2,%zmm13,%zmm2,%zmm27
vmovdqa64 %zmm16,%zmm29
vprolq $15,%zmm17,%zmm17
vmovdqa64 %zmm2,%zmm16
vmovdqa64 %zmm13,%zmm2
vprolq $27,%zmm14,%zmm14
vmovdqa64 %zmm24,%zmm13
vpternlogq $0xd2,%zmm29,%zmm5,%zmm13
vpxorq %zmm30,%zmm20,%zmm20
vprolq $36,%zmm20,%zmm20
vprolq $10,%zmm6,%zmm6
vpxorq %zmm25,%zmm3,%zmm3
vprolq $56,%zmm3,%zmm3
vpxorq %zmm26,%zmm4,%zmm4
vpternlogq $0xc6,%zmm16,%zmm5,%zmm29
vprolq $62,%zmm7,%zmm7
vpternlogq $0xd2,%zmm24,%zmm2,%zmm16
vpternlogq $0xd2,%zmm5,%zmm24,%zmm2
vmovdqa64 %zmm27,%zmm5
vmovdqa64 %zmm14,%zmm27
vpxorq %zmm25,%zmm18,%zmm18
vmovdqa64 %zmm29,%zmm24
vpxorq %zmm30,%zmm10,%zmm10
vpternlogq $0xc6,%zmm20,%zmm3,%zmm14
vmovdqa64 %zmm6,%zmm29
vpternlogq $0xc6,%zmm17,%zmm20,%zmm6
vpternlogq $0xc6,%zmm29,%zmm27,%zmm20
vprolq $41,%zmm10,%zmm10
vpternlogq $0xd2,%zmm3,%zmm17,%zmm29
vpternlogq $0xc6,%zmm27,%zmm17,%zmm3
vmovdqa64 %zmm29,%zmm17
vmovdqa64 %zmm7,%zmm29
vprolq $55,%zmm18,%zmm18
vpxorq 16(%[rc])%{1to8%},%zmm0,%zmm0
vmovdqa64 %zmm7,%zmm27
vprolq $39,%zmm4,%zmm4
vpternlogq $0xd2,%zmm4,%zmm18,%zmm27
vmovdqa64 %zmm4,%zmm7
vmovdqa64 %zmm18,%zmm4
vmovdqa64 %zmm21,%zmm18
vmovdqa64 %zmm7,%zmm21
vpternlogq $0xc6,%zmm10,%zmm4,%zmm21
vpternlogq $0xd2,%zmm18,%zmm10,%zmm7
vpternlogq $0x9c,%zmm29,%zmm18,%zmm4
vpternlogq $0xc6,%zmm29,%zmm10,%zmm18
vmovdqa64 %zmm27,%zmm10
vmovdqa64 %zmm0,%zmm25
vmovdqa64 %zmm11,%zmm26
vmovdqa64 %zmm8,%zmm28
vmovdqa64 %zmm19,%zmm29
vmovdqa64 %zmm22,%zmm27
vpternlogq $0x96,%zmm24,%zmm9,%zmm29
vpternlogq $0x96,%zmm13,%zmm23,%zmm28
vpternlogq $0x96,%zmm4,%zmm14,%zmm29
vpternlogq $0x96,%zmm2,%zmm12,%zmm27
vpternlogq $0x96,%zmm18,%zmm3,%zmm28
vprolq $1,%zmm28,%zmm31
vpternlogq $0x96,%zmm16,%zmm1,%zmm26
vpternlogq $0x96,%zmm5,%zmm15,%zmm25
vpternlogq $0x96,%zmm21,%zmm6,%zmm26
vpxorq %zmm26,%zmm31,%zmm31
vprolq $1,%zmm26,%zmm30
vpternlogq $0x96,%zmm10,%zmm20,%zmm25
vpxorq %zmm31,%zmm12,%zmm12
vprolq $6,%zmm12,%zmm12
vprolq $1,%zmm25,%zmm26
vpxorq %zmm28,%zmm26,%zmm26
vpternlogq $0x96,%zmm7,%zmm17,%zmm27
vprolq $1,%zmm27,%zmm28
vpxorq %zmm25,%zmm28,%zmm28
vprolq $1,%zmm29,%zmm25
vpxorq %zmm31,%zmm7,%zmm7
vprolq $61,%zmm7,%zmm7
vpxorq %zmm28,%zmm11,%zmm11
vpxorq %zmm29,%zmm30,%zmm30
vpxorq %zmm28,%zmm16,%zmm16
vpxorq %zmm28,%zmm1,%zmm1
vpxorq %zmm30,%zmm5,%zmm5
vpxorq %zmm27,%zmm25,%zmm25
vprolq $3,%zmm5,%zmm5
vpxorq %zmm26,%zmm4,%zmm4
vprolq $14,%zmm4,%zmm4
vprolq $1,%zmm11,%zmm11
vpxorq %zmm30,%zmm0,%zmm0
vpxorq %zmm28,%zmm21,%zmm21
vpxorq %zmm26,%zmm19,%zmm19
vpxorq %zmm30,%zmm10,%zmm10
vpxorq %zmm25,%zmm3,%zmm3
vprolq $21,%zmm3,%zmm3
vpxorq %zmm31,%zmm2,%zmm2
vprolq $18,%zmm10,%zmm10
vprolq $44,%zmm1,%zmm1
vprolq $43,%zmm2,%zmm2
vpxorq %zmm26,%zmm9,%zmm9
vpxorq %zmm28,%zmm6,%zmm6
vpxorq %zmm31,%zmm17,%zmm17
vmovdqa64 %zmm1,%zmm29
vmovdqa64 %zmm0,%zmm27
vpternlogq $0xd2,%zmm2,%zmm1,%zmm0
vpxorq %zmm26,%zmm14,%zmm14
vprolq $8,%zmm14,%zmm14
vprolq $45,%zmm6,%zmm6
vpxorq %zmm25,%zmm8,%zmm8
vpternlogq $0xd2,%zmm3,%zmm2,%zmm1
vprolq $20,%zmm9,%zmm9
vpxorq %zmm25,%zmm13,%zmm13
vprolq $28,%zmm8,%zmm8
vpternlogq $0xd2,%zmm4,%zmm3,%zmm2
vpternlogq $0xd2,%zmm27,%zmm4,%zmm3
vpternlogq $0xd2,%zmm29,%zmm27,%zmm4
vpxorq %zmm31,%zmm22,%zmm22
vmovdqa64 %zmm8,%zmm27
vmovdqa64 %zmm9,%zmm29
vpternlogq $0x9c,%zmm7,%zmm6,%zmm8
vpternlogq $0x9c,%zmm27,%zmm7,%zmm9
vprolq $25,%zmm13,%zmm13
vpternlogq $0x9c,%zmm6,%zmm5,%zmm7
vpternlogq $0x9c,%zmm5,%zmm29,%zmm6
vprolq $2,%zmm21,%zmm21
vpternlogq $0x9c,%zmm29,%zmm27,%zmm5
vmovdqa64 %zmm11,%zmm27
vpternlogq $0xd2,%zmm13,%zmm12,%zmm27
vmovdqa64 %zmm11,%zmm29
vprolq $15,%zmm17,%zmm17
vmovdqa64 %zmm12,%zmm11
vmovdqa64 %zmm13,%zmm12
vprolq $27,%zmm19,%zmm19
vmovdqa64 %zmm14,%zmm13
vpternlogq $0xd2,%zmm29,%zmm10,%zmm13
vpxorq %zmm30,%zmm15,%zmm15
vprolq $36,%zmm15,%zmm15
vprolq $10,%zmm16,%zmm16
vpxorq %zmm25,%zmm18,%zmm18
vprolq $56,%zmm18,%zmm18
vpxorq %zmm26,%zmm24,%zmm24
vpternlogq $0xc6,%zmm11,%zmm10,%zmm29
vprolq $62,%zmm22,%zmm22
vpternlogq $0xd2,%zmm14,%zmm12,%zmm11
vpternlogq $0xd2,%zmm10,%zmm14,%zmm12
vmovdqa64 %zmm27,%zmm10
vmovdqa64 %zmm19,%zmm27
vpxorq %zmm25,%zmm23,%zmm23
vmovdqa64 %zmm29,%zmm14
vpxorq %zmm30,%zmm20,%zmm20
vpternlogq $0xc6,%zmm15,%zmm18,%zmm19
vmovdqa64 %zmm16,%zmm29
vpternlogq $0xc6,%zmm17,%zmm15,%zmm16
vpternlogq $0xc6,%zmm29,%zmm27,%zmm15
vprolq $41,%zmm20,%zmm20
vpternlogq $0xd2,%zmm18,%zmm17,%zmm29
vpternlogq $0xc6,%zmm27,%zmm17,%zmm18
vmovdqa64 %zmm29,%zmm17
vmovdqa64 %zmm22,%zmm29
vprolq $55,%zmm23,%zmm23
vpxorq 24(%[rc])%{1to8%},%zmm0,%zmm0
vmovdqa64 %zmm22,%zmm27
vprolq $39,%zmm24,%zmm24
vpternlogq $0xd2,%zmm24,%zmm23,%zmm27
vmovdqa64 %zmm24,%zmm22
vmovdqa64 %zmm23,%zmm24
vmovdqa64 %zmm21,%zmm23
vmovdqa64 %zmm22,%zmm21
vpternlogq $0xc6,%zmm20,%zmm24,%zmm21
vpternlogq $0xd2,%zmm23,%zmm20,%zmm22
vpternlogq $0x9c,%zmm29,%zmm23,%zmm24
vpternlogq $0xc6,%zmm29,%zmm20,%zmm23
vmovdqa64 %zmm27,%zmm20
`

// kc8Rounds emits the 24 rounds on Z0-Z24, which hold lane w of the 8
// states in Z(w) at the start and at the end: 6 times the 4 rounds of
// kc8LoopRounds, with the pointer to the round constants advancing by 4.
func kc8Rounds(rc Mem) {
	const loopRounds = 4

	rcp, count := GP64(), GP32()
	LEAQ(rc, rcp)
	MOVL(imm32(len(keccakRC)/loopRounds), count)

	loop := "keccak_rounds"
	Label(loop)

	for line := range strings.SplitSeq(strings.TrimSpace(kc8LoopRounds), "\n") {
		name, args, _ := strings.Cut(line, " ")

		var ops []Op

		for arg := range strings.SplitSeq(args, ",") {
			ops = append(ops, kc8Operand(arg, rcp))
		}

		kc8Emit(name, ops)
	}

	ADDQ(imm32(loopRounds*8), rcp)
	DECL(count)
	jcc(JNZ, loop, kc8Public)
}

// kc8Operand returns the operand arg of a line of kc8LoopRounds: an
// immediate, a register Z0-Z31 or the broadcast of the quadword at an offset
// from rcp.
func kc8Operand(arg string, rcp Register) Op {
	if n, ok := strings.CutPrefix(arg, "$"); ok {
		return imm(kc8Number(n))
	}

	if n, ok := strings.CutPrefix(arg, "%zmm"); ok {
		return kc8Zmm[kc8Number(n)]
	}

	if n, ok := strings.CutSuffix(arg, "(%[rc])%{1to8%}"); ok {
		return at(rcp, kc8Number(n))
	}

	panic("keccak: unknown operand " + arg)
}

// kc8Emit emits the instruction name, one of those of kc8LoopRounds. A vpxorq
// with a memory operand is the broadcast form, the one that adds the round
// constant.
func kc8Emit(name string, ops []Op) {
	_, bcst := ops[0].(Mem)

	switch {
	case name == "vmovdqa64":
		VMOVDQA64(ops...)
	case name == "vprolq":
		VPROLQ(ops...)
	case name == "vpternlogq":
		VPTERNLOGQ(ops...)
	case name == "vpxorq" && bcst:
		VPXORQ_BCST(ops...)
	case name == "vpxorq":
		VPXORQ(ops...)
	default:
		panic("keccak: unknown instruction " + name)
	}
}

// kc8Number parses the number s, which is in base 10 or has a 0x prefix.
func kc8Number(s string) int {
	n, err := strconv.ParseInt(s, 0, 32)
	if err != nil {
		panic(err)
	}

	return int(n)
}
