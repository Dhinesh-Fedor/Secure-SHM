#ifndef SSHM_CLI_H
#define SSHM_CLI_H

/* Exit codes, documented in sshm(1). */
enum { EXIT_OK = 0, EXIT_FAILED = 1, EXIT_USAGE = 2 };

int run_check(void);
int run_bench(void);

#endif
