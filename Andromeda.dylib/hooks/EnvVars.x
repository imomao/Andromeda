#import "hooks.h"

static char* (*orig_getenv)(const char* name) = NULL;

static char* hooked_getenv(const char* name) {
    if(isCallerTweak()) return orig_getenv(name);
    if(name) {
        if(strncmp(name, "DYLD_", 5) == 0
        || strstr(name, "_MSSafeMode") != NULL
        || strcmp(name, "LD_PRELOAD") == 0
        || strcmp(name, "CYDIA") == 0
        || strcmp(name, "Substrate") == 0
        || strcmp(name, "SileoClient") == 0
        || strcmp(name, "ZebraClient") == 0
        || strcmp(name, "_MSSafeMode") == 0
        || strcmp(name, "_SafeMode") == 0
        || strcmp(name, "_SubstituteSafeMode") == 0
        || strcmp(name, "Jailbreak") == 0
        || strcmp(name, "JB_ROOT") == 0
        || strcmp(name, "__XINA") == 0
        || strcmp(name, "CHOICY") == 0
        || strcmp(name, "PALERA1N") == 0) {
            return NULL;
        }
    }
    return orig_getenv(name);
}

void andromeda_hook_EnvVars(void) {
    // Remove suspicious variables from the real environment, but never touch
    // HOME/USER/SHELL/DYLD_* values that the app or runtime may rely on.
    for(NSString* envvar in [DetectionSignatures suspiciousEnvVars]) {
        unsetenv([envvar UTF8String]);
    }

    MSHookFunction((void*)getenv, (void*)hooked_getenv, (void**)&orig_getenv);

    DLog(@"Installed getenv filtering");
}
