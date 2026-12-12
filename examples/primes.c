/* A freestanding program (no libc) for x64emu: sieve of Eratosthenes, decimal formatting and
 * raw system calls. Built with -nostdlib -static. */
typedef unsigned long u64;

static long sys3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}

static void put(const char* s, long n) { sys3(1, 1, (long)s, n); }

static int fmt(u64 v, char* out) {
    char tmp[24];
    int n = 0, k = 0;
    do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n) out[k++] = tmp[--n];
    return k;
}

#define LIMIT 2000
static unsigned char composite[LIMIT + 1];

void _start(void) {
    u64 count = 0, sum = 0, last = 0;
    for (u64 i = 2; i <= LIMIT; ++i) {
        if (composite[i]) continue;
        ++count; sum += i; last = i;
        for (u64 j = i * i; j <= LIMIT; j += i) composite[j] = 1;
    }
    char line[96];
    int n = 0;
    const char a[] = "primes below 2000: ", b[] = ", sum ", c[] = ", largest ";
    for (const char* p = a; *p; ++p) line[n++] = *p;
    n += fmt(count, line + n);
    for (const char* p = b; *p; ++p) line[n++] = *p;
    n += fmt(sum, line + n);
    for (const char* p = c; *p; ++p) line[n++] = *p;
    n += fmt(last, line + n);
    line[n++] = '\n';
    put(line, n);
    sys3(60, (long)(count & 0xff), 0, 0);
    for (;;) {}
}
