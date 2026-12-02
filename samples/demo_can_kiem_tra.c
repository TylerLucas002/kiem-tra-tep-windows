#include <stdio.h>
#include <windows.h>

/* Unused text in the section that is flagged by the demo build. */
const char demo_marker[] __attribute__((section(".lab"))) = "Benign static analysis fixture";

int main(void) {
    printf("Demo: screen width is %d pixels.\n", GetSystemMetrics(SM_CXSCREEN));
    return 0;
}
