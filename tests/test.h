/*
 * Minimal test support. Every test runs in its own process with a time limit,
 * so a crash or a hang fails only that test.
 */
#ifndef SSHM_TEST_H
#define SSHM_TEST_H

#include "sshm.h"

#include <stdbool.h>
#include <stddef.h>

struct test {
    const char *name;
    void (*run)(void);
};

#define TEST(function) {#function, function}
#define RUN_TESTS(tests) run_tests(tests, sizeof(tests) / sizeof((tests)[0]))

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition))                                                                          \
            test_fail(__FILE__, __LINE__, #condition);                                             \
    } while (0)

#define CHECK_EQ(actual, expected)                                                                 \
    test_check_equal(__FILE__, __LINE__, #actual, (long long)(actual), (long long)(expected))

#endif
