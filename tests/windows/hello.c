// Test fixture: CRT start-up (TLS callbacks, _initterm, __getmainargs), stdio and the exit code.
#include <stdio.h>
int main(int argc, char** argv) {
    printf("hello from %s, %d args, pi=%.3f\n", "windows", argc, 3.14159);
    fprintf(stderr, "to stderr %x\n", 0xbeef);
    return 7;
}
