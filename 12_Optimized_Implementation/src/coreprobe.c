/* coreprobe: report the hybrid core type of every logical CPU (Intel CPUID leaf 0x1A), for campaign E10.
 * Prepared 2026-12-06. Touches no keys and measures no timing; it pins itself to each logical CPU in turn and executes CPUID.
 * Output (stdout), one line per logical CPU:  cpu=<i> hybrid=<0|1> core_type=<hex> kind=<P|E|unknown>
 *   core_type 0x40 = Intel Core (performance core), 0x20 = Intel Atom (efficiency core). */
#include <cpuid.h>
#include <stdio.h>
#include <windows.h>

int main(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    unsigned a, b, c, d;
    __cpuid_count(7, 0, a, b, c, d);
    int hybrid = (d >> 15) & 1;                         /* CPUID.07H:EDX[15] = hybrid part */
    for (DWORD i = 0; i < si.dwNumberOfProcessors && i < 64; i++) {
        if (!SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << i)) {
            printf("cpu=%lu hybrid=%d core_type=-1 kind=unknown\n", (unsigned long)i, hybrid);
            continue;
        }
        Sleep(5);                                       /* let the scheduler migrate the thread */
        unsigned type = 0;
        if (hybrid) {
            __cpuid_count(0x1A, 0, a, b, c, d);
            type = (a >> 24) & 0xFF;
        }
        printf("cpu=%lu hybrid=%d core_type=0x%02x kind=%s\n", (unsigned long)i, hybrid, type,
               type == 0x40 ? "P" : type == 0x20 ? "E" : "unknown");
    }
    return 0;
}
