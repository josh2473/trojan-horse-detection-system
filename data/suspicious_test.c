#include <stdio.h>
#include <windows.h>

int main() {
    printf("Test program using suspicious-pattern APIs.\n");
    // These are legitimate Windows APIs, but ones commonly abused by malware
    // for code injection. Using them here is 100% safe - this program does
    // nothing malicious with them - but it lets us verify our detector
    // actually flags the PATTERN, which is the point of the exercise.
    LPVOID mem = VirtualAlloc(NULL, 1024, MEM_COMMIT, PAGE_READWRITE);
    if (mem) {
        VirtualFree(mem, 0, MEM_RELEASE);
    }
    return 0;
}
