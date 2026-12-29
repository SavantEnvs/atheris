/* launcher.c — the ELF Mayhem launches for each Python harness (Mayhem rejects script/shebang cmds).
 *
 * Puts the in-tree install of the checked-out atheris (PYLIB) and the harness dir first on PYTHONPATH,

 * lsan_off.so (leak detection off, SPEC 6.2 item 15), then execs python3 <PY_SCRIPT> <args...>; the
 * Python process IS the libFuzzer target. Built with $DEBUG_FLAGS and dynamically linked so the
 * verify-repo sabotage check can neuter it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifndef PY_SCRIPT
#error "build with -DPY_SCRIPT=\"/path/to/script.py\""
#endif
#ifndef PYLIB
#error "build with -DPYLIB=\"/path/to/site\""
#endif
#ifndef HARNESS_DIR
#define HARNESS_DIR "/mayhem/mayhem/harnesses"
#endif

int main(int argc, char **argv) {
    const char *old = getenv("PYTHONPATH");
    char buf[4096];
    snprintf(buf, sizeof buf, "%s:%s%s%s", PYLIB, HARNESS_DIR, (old && *old) ? ":" : "", (old && *old) ? old : "");
    setenv("PYTHONPATH", buf, 1);
#ifdef PRELOAD
    setenv("LD_PRELOAD", PRELOAD, 1);
#endif
    char **nv = (char **)malloc((size_t)(argc + 2) * sizeof(char *));
    if (!nv) return 1;
    nv[0] = (char *)"python3";
    nv[1] = (char *)PY_SCRIPT;
    for (int i = 1; i < argc; i++) nv[i + 1] = argv[i];
    nv[argc + 1] = NULL;
    execvp("python3", nv);
    perror("execvp python3");
    return 127;
}
