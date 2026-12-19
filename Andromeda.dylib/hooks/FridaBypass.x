#import "hooks.h"

// ============================================================================
// ANDROMEDA FRIDA BYPASS
// Owns setenv/unsetenv and objc_getClass filtering. getenv is owned by
// EnvVars.x and dlopen/dlsym/dladdr are owned by Dyld.x; duplicating those
// hooks caused chained MSHookFunction calls with mismatched prototypes.
// ============================================================================

static int (*orig_setenv)(const char*, const char*, int) = NULL;

static int hooked_setenv(const char* name, const char* value, int overwrite) {
    if(!isCallerTweak() && name) {
        if(strstr(name, "DYLD_INSERT_LIBRARIES")
        || strstr(name, "_MSSafeMode")) {
            return 0;
        }
    }
    return orig_setenv(name, value, overwrite);
}

static int (*orig_unsetenv)(const char*) = NULL;

static int hooked_unsetenv(const char* name) {
    if(!isCallerTweak() && name) {
        if(strstr(name, "DYLD_INSERT_LIBRARIES")) {
            return 0;
        }
    }
    return orig_unsetenv(name);
}

static Class (*orig_objc_getClass)(const char*) = NULL;

static Class hooked_objc_getClass(const char* name) {
    if(!isCallerTweak() && name) {
        if(strstr(name, "ShadowRuleset")
        || strstr(name, "Shadow")
        || strstr(name, "ABypass")
        || strstr(name, "Liberty")
        || strstr(name, "LibertyLite")
        || strstr(name, "FlyJB")
        || strstr(name, "Choicy")
        || strstr(name, "HideJB")
        || strstr(name, "vnodebypass")
        || strstr(name, "kernbypass")
        || strstr(name, "A-Bypass")
        || strstr(name, "NotABypass")
        || strstr(name, "Hestia")
        || strstr(name, "RootlessHide")) {
            return nil;
        }
    }
    return orig_objc_getClass(name);
}

void andromeda_hook_FridaBypass(void) {
    NSLog(@"[Andromeda] FridaBypass: Installing Frida/Substrate detection bypass...");

    MSHookFunction((void*)setenv, (void*)hooked_setenv, (void**)&orig_setenv);
    MSHookFunction((void*)unsetenv, (void*)hooked_unsetenv, (void**)&orig_unsetenv);
    NSLog(@"[Andromeda] FridaBypass: setenv/unsetenv hooked");

    // dlsym is filtered centrally in Dyld.x. Resolve before hooking anything
    // else that could interpose symbol lookup.
    Class (*lookup)(const char*) = (Class(*)(const char*))dlsym(RTLD_DEFAULT, "objc_getClass");
    if(lookup) {
        orig_objc_getClass = lookup;
        MSHookFunction((void*)lookup, (void*)hooked_objc_getClass, (void**)&orig_objc_getClass);
        NSLog(@"[Andromeda] FridaBypass: objc_getClass hooked");
    }

    NSLog(@"[Andromeda] FridaBypass: Installation complete");
}
