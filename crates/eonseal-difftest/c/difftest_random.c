/*
 * Test-controlled randombytes() for the FrodoKEM C reference code (eonseal-difftest; INTENT.md K9, T10).
 *
 * Each thread has its own queue of bytes, set by the Rust wrapper before each call. randombytes() fails
 * (returns 1, so the KEM function fails) if the queue holds fewer bytes than requested. The wrapper checks
 * afterwards that every queued byte was consumed, so the C code and frodo-kem must take exactly the same
 * random input.
 */
#include <stddef.h>
#include <string.h>
#include "reference/common/random/random.h"

#if defined(_MSC_VER)
#define DIFFTEST_THREAD_LOCAL __declspec(thread)
#else
#define DIFFTEST_THREAD_LOCAL _Thread_local
#endif

static DIFFTEST_THREAD_LOCAL const unsigned char *queue = NULL;
static DIFFTEST_THREAD_LOCAL size_t queue_len = 0;

void difftest_set_random(const unsigned char *bytes, size_t len)
{
    queue = bytes;
    queue_len = (bytes == NULL) ? 0 : len;
}

size_t difftest_random_left(void)
{
    return queue_len;
}

int randombytes(unsigned char *random_array, unsigned long long nbytes)
{
    if (queue == NULL || nbytes > (unsigned long long)queue_len) {
        return 1;
    }
    memcpy(random_array, queue, (size_t)nbytes);
    queue += nbytes;
    queue_len -= (size_t)nbytes;
    return 0;
}
