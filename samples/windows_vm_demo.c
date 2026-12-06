#include <stdio.h>

int main(void)
{
    FILE *note = fopen("windows-demo-note.txt", "w");
    if (note == NULL)
        return 1;

    int written = fputs("WINDOWS_DEMO_NOTE\n", note);
    int closed = fclose(note);
    if (written == EOF || closed == EOF)
        return 2;

    puts("WINDOWS_VM_DEMO");
    return 0;
}
