/*
 * layout.c prints the sizes and signature offsets that libfaest computes for
 * each of its 12 parameter sets, as the rows of cLayout in
 * internal/params/params_internal_test.go. It links upstream's own params.c and
 * tables.c, so the values are those of the real faest_params structs.
 *
 * Build and run as the README describes. Exit status 0 means that every set
 * satisfies sig_length == off_ctr + 4, which the Go test relies on.
 */
#include <stdio.h>

#include "params.h"

static const faest_params *const sets[12] = {
    &faest_params_128s,    &faest_params_128f,    &faest_params_192s,    &faest_params_192f,
    &faest_params_256s,    &faest_params_256f,    &faest_params_em_128s, &faest_params_em_128f,
    &faest_params_em_192s, &faest_params_em_192f, &faest_params_em_256s, &faest_params_em_256f,
};

int
main(void)
{
    int status = 0;

    for (int i = 0; i < 12; i++) {
        const faest_params *p = sets[i];

        printf("\t{\"%s\", %u, %u, %u, %u, %u, [9]int{%u, %u, %u, %u, %u, %u, %u, %u, %u}},\n",
               p->name, p->com_length, p->n_mult_bytes, p->owf_input_length,
               p->owf_output_length, p->opening_length, p->off_c, p->off_c_mult, p->off_u_tilde,
               p->off_d, p->off_a_tilde, p->off_decom, p->off_chall_3, p->off_iv_pre, p->off_ctr);

        if (p->sig_length != p->off_ctr + 4) {
            fprintf(stderr, "%s: sig_length %u != off_ctr %u + 4\n", p->name, p->sig_length,
                    p->off_ctr);
            status = 1;
        }
    }
    return status;
}
