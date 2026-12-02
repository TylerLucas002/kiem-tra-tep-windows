#include <stdio.h>

#ifndef DEMO_FAMILY
#error "Set DEMO_FAMILY to the label for this benign fixture"
#endif

#define STRINGIFY_LABEL(label) #label
#define LABEL_TEXT(label) STRINGIFY_LABEL(label)

int main(void) {
    puts("Benign signature demo for " LABEL_TEXT(DEMO_FAMILY) ".");
    return 0;
}
