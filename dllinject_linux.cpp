// Linux .so injection: ptrace-attach to the target, make it call dlopen(), restore.
#include "dllinject.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

const char *lastErrMsg = nullptr;

static bool writeRemote(pid_t pid, uint64_t address, const void *data, size_t size) {
    struct iovec local{const_cast<void *>(data), size};
    struct iovec remote{reinterpret_cast<void *>(address), size};
    return process_vm_writev(pid, &local, 1, &remote, 1, 0) == static_cast<ssize_t>(size);
}

bool injectDLL(std::uint32_t pidValue, const char *libPath) {
    lastErrMsg = nullptr;
    const pid_t pid = static_cast<pid_t>(pidValue);
    user_regs_struct saved{}, call{}, registers{};
    size_t pathLength = 0;
    uint64_t libcBase = 0, stackStart = 0, dlopenAddress = 0, top = 0, frame = 0, argument = 0;
    uint64_t handle = 0, zero = 0;
    int status = 0;

    if (pid <= 0 || !libPath || libPath[0] != '/') {
        lastErrMsg = "Invalid process id or shared object path";
        goto ret;
    }
    pathLength = std::strlen(libPath) + 1;

    // maps 里找 libc 的加载基址和主线程的栈起点
    {
        char mapsPath[32], line[512];
        std::snprintf(mapsPath, sizeof(mapsPath), "/proc/%d/maps", pid);
        FILE *maps = std::fopen(mapsPath, "r");
        if (!maps) {
            lastErrMsg = "Failed to read the memory map of the target process";
            goto ret;
        }
        unsigned long long start = 0, end = 0;
        while (std::fgets(line, sizeof(line), maps)) {
            int pathStart = 0;
            if (std::sscanf(line, "%llx-%llx %*s %*s %*s %*s %n", &start, &end, &pathStart) < 2 || pathStart <= 0) continue;
            const char *name = std::strrchr(line + pathStart, '/');
            name = name ? name + 1 : line + pathStart;
            if (std::strncmp(name, "[stack]", 7) == 0) stackStart = start;
            else if (!libcBase && std::strncmp(name, "libc.so", 7) == 0) libcBase = start;
        }
        std::fclose(maps);
    }

    // 本进程已加载同一份 libc：用 dlsym 取 dlopen 的偏移，再加目标里的基址
    {
        void *local = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
        void *symbol = local ? dlsym(local, "dlopen") : nullptr;
        if (!symbol && local) symbol = dlsym(local, "__libc_dlopen_mode");
        Dl_info info{};
        if (!libcBase || !symbol || !dladdr(symbol, &info)) {
            lastErrMsg = "dlopen() was not found in the target process";
            goto ret;
        }
        dlopenAddress = libcBase + (reinterpret_cast<uintptr_t>(symbol) - reinterpret_cast<uintptr_t>(info.dli_fbase));
    }

    if (ptrace(PTRACE_ATTACH, pid, nullptr, nullptr) != 0) {
        lastErrMsg = errno == EPERM ? "Permission denied: run as root or set kernel.yama.ptrace_scope=0"
                                    : "Failed to attach to the target process";
        goto ret;
    }
    if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status) ||
        ptrace(PTRACE_GETREGS, pid, nullptr, &saved) != 0) {
        lastErrMsg = "Failed to stop the target process";
        goto detach;
    }

    // 栈上放调用帧：路径在帧上方，返回地址写 0，dlopen 返回后跳到 0 触发 SIGSEGV
    top = (saved.rsp - 128) & ~uint64_t(7);
    frame = ((top - pathLength - 32) & ~uint64_t(15)) + 8;
    argument = frame + 16;
    if (!stackStart || frame < stackStart || argument + pathLength > top ||
        !writeRemote(pid, argument, libPath, pathLength) || !writeRemote(pid, frame, &zero, 8)) {
        lastErrMsg = "Failed to prepare the call frame on the target stack";
        goto restore;
    }

    call = saved;
    call.rsp = frame;
    call.rip = dlopenAddress;
    call.rdi = argument;
    call.rsi = RTLD_LAZY;
    call.rdx = call.rax = 0;
    call.orig_rax = ~0ULL;
    call.eflags &= ~uint64_t(0x400);
    ptrace(PTRACE_SETREGS, pid, nullptr, &call);
    ptrace(PTRACE_CONT, pid, nullptr, nullptr);

    while (waitpid(pid, &status, 0) == pid && WIFSTOPPED(status)) {
        ptrace(PTRACE_GETREGS, pid, nullptr, &registers);
        if (WSTOPSIG(status) == SIGSEGV && registers.rip == 0) {
            handle = registers.rax;
            break;
        }
        ptrace(PTRACE_CONT, pid, nullptr, reinterpret_cast<void *>(static_cast<intptr_t>(WSTOPSIG(status))));
    }
    if (handle == 0) lastErrMsg = "dlopen() failed in the target process";

restore:
    ptrace(PTRACE_SETREGS, pid, nullptr, &saved);
detach:
    ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
ret:
    return lastErrMsg == nullptr;
}
