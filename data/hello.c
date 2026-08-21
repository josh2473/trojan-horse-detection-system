#include <stdio.h>
#include <windows.h>

int main() {
    printf("Hello, this is a benign test program.\n");
    // Call a couple of normal, everyday Windows API functions
    // (not on our suspicious list) just to have a realistic import table.
    Sleep(0);
    GetTickCount();
    return 0;
}
