__declspec(dllexport) volatile char sandbox_message[32];

int demo_entry(void)
{
    static const char message[] = "HELLO_SANDBOX";

    for (unsigned int index = 0; index < sizeof(message); index++)
        sandbox_message[index] = message[index];

    return 0;
}
