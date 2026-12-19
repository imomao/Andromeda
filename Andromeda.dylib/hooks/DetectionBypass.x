#import "hooks.h"

// ============================================================================
// ANDROMEDA DETECTION BYPASS — Système central de bypass
// Couvre les vecteurs de détection standards 2025-2026:
//   1. NSFileManager (ObjC)
//   2. C-level stat/lstat/access/fstatat
//   3. URL scheme probing (canOpenURL)
//   4. fork()/vfork() detection
//   5. sysctl KERN_PROC_ALL
//   6. dlopen/dlsym probing
//   7. Frida/Substrate detection
// NOTE: Le walk des dyld images est géré par Dyld.x (masking index-safe).
//       Un double hook ici causait un remapping d'index incohérent
//       (count filtré vs headers réels) => crash (Tinder).
// ============================================================================

// ============================================================================
// VECTOR 1: NSFileManager hooks (ObjC runtime)
// ============================================================================

static BOOL (*orig_FM_fileExists)(id, SEL, NSString*) = NULL;
static BOOL (*orig_FM_fileExists_isDir)(id, SEL, NSString*, BOOL*) = NULL;
static NSData* (*orig_FM_contentsAtPath)(id, SEL, NSString*) = NULL;
static NSArray* (*orig_FM_contentsOfDir_error)(id, SEL, NSString*, NSError**) = NULL;
static NSDictionary* (*orig_FM_attrs_error)(id, SEL, NSString*, NSError**) = NULL;
static BOOL (*orig_FM_isReadable)(id, SEL, NSString*) = NULL;
static BOOL (*orig_FM_isWritable)(id, SEL, NSString*) = NULL;
static BOOL (*orig_FM_isDeletable)(id, SEL, NSString*) = NULL;
static BOOL (*orig_FM_isExecutable)(id, SEL, NSString*) = NULL;
static NSArray* (*orig_FM_subpaths_error)(id, SEL, NSString*, NSError**) = NULL;

static BOOL isJBPath(NSString* path) {
    if(!path) return NO;
    NSString* lower = [path lowercaseString];

    if([lower containsString:@"cydia"]
    || [lower containsString:@"sileo"]
    || [lower containsString:@"zebra"]
    || [lower containsString:@"installer"]
    || [lower containsString:@"saily"]
    || [lower containsString:@"filza"]
    || [lower containsString:@"newterm"]
    || [lower containsString:@"mterminal"]
    || [lower containsString:@"icleaner"]
    || [lower containsString:@"activator"]
    || [lower containsString:@"flipswitch"]
    || [lower containsString:@"winterboard"]
    || [lower containsString:@"themesboard"]
    || [lower containsString:@"sbsettings"]
    || [lower containsString:@"substrate"]
    || [lower containsString:@"substitute"]
    || [lower containsString:@"ellekit"]
    || [lower containsString:@"libhooker"]
    || [lower containsString:@"tweakinject"]
    || [lower containsString:@"mobilesubstrate"]
    || [lower containsString:@"cydiasubstrate"]
    || [lower containsString:@"substrateloader"]
    || [lower containsString:@"substrateinserter"]
    || [lower containsString:@"preferenceloader"]
    || [lower containsString:@"rocketbootstrap"]
    || [lower containsString:@"applist"]
    || [lower containsString:@"cephei"]
    || [lower containsString:@"libcolorpicker"]
    || [lower containsString:@"apt"]
    || [lower containsString:@"dpkg"]
    || [lower containsString:@"dpkginfo"]
    || [lower containsString:@"ssh"]
    || [lower containsString:@"dropbear"]
    || [lower containsString:@"sftp"]
    || [lower containsString:@"/var/jb"]
    || [lower containsString:@"/bin/bash"]
    || [lower containsString:@"/bin/sh"]
    || [lower containsString:@"/usr/bin/ssh"]
    || [lower containsString:@"/usr/sbin/sshd"]
    || [lower containsString:@"/etc/apt"]
    || [lower containsString:@"/var/lib/dpkg"]
    || [lower containsString:@"/private/var/lib/apt"]
    || [lower containsString:@"/private/var/lib/cydia"]
    || [lower containsString:@"/private/var/stash"]
    || [lower containsString:@"/private/var/mobile/library/cydia"]
    || [lower containsString:@"/applications/cydia.app"]
    || [lower containsString:@"/applications/sileo.app"]
    || [lower containsString:@"/applications/zebra.app"]
    || [lower containsString:@"/applications/filza.app"]
    || [lower containsString:@"/library/mobilesubstrate"]
    || [lower containsString:@"/library/preferencebundles"]
    || [lower containsString:@"/library/preferenceloader"]
    || [lower containsString:@"/library/frameworks/cydiasubstrate.framework"]
    || [lower containsString:@"frida"]
    || [lower containsString:@"fridagadget"]
    || [lower containsString:@"frida-server"]
    || [lower containsString:@"frida-agent"]
    || [lower containsString:@"libcycript"]
    || [lower containsString:@"cycript"]
    || [lower containsString:@"ssl kill switch"]
    || [lower containsString:@"sslkillswitch"]
    || [lower containsString:@"shadow"]
    || [lower containsString:@"shadowruleset"]
    || [lower containsString:@"abypass"]
    || [lower containsString:@"liberty"]
    || [lower containsString:@"libertylite"]
    || [lower containsString:@"flyjb"]
    || [lower containsString:@"choicy"]
    || [lower containsString:@"vnodebypass"]
    || [lower containsString:@"kernbypass"]
    || [lower containsString:@"hidejb"]
    || [lower containsString:@"a-bypass"]
    || [lower containsString:@"not a bypass"]
    || [lower containsString:@"hestia"]
    || [lower containsString:@"rootlesshide"]
    || [lower containsString:@"/var/jb/basebin"]
    || [lower containsString:@"/var/jb/usr"]
    || [lower containsString:@"/var/jb/etc"]
    || [lower containsString:@"/var/jb/library"]
    || [lower containsString:@"/var/jb/.installed_palera1n"]
    || [lower containsString:@"/var/jb/.installed_dopamine"]
    || [lower containsString:@"/var/jb/preboot"]
    || [lower containsString:@"/var/jb/var"]
    || [lower containsString:@".bootstrap"]
    || [lower containsString:@"palera1n"]
    || [lower containsString:@"dopamine"]
    || [lower containsString:@"unc0ver"]
    || [lower containsString:@"checkra1n"]
    || [lower containsString:@"electra"]
    || [lower containsString:@"liber iOS"]
    || [lower containsString:@"trollstore"]
    || [lower containsString:@"trollstorehelper"]
    || [lower containsString:@"jailbreak"]
    || [lower containsString:@"jailbroken"]
    || [lower containsString:@".cydia_no_stash"]
    || [lower containsString:@".installed_unc0ver"]
    || [lower containsString:@".installed_palera1n"]
    || [lower containsString:@".bootstrapped_electra"]
    || [lower containsString:@"abpattern"]
    || [lower containsString:@"abdlyd"]
    || [lower containsString:@"absubloader"])

        return YES;

    NSArray* extraPaths = andromeda_extraList(@"FS_ExtraPaths");
    for(NSString* p in extraPaths) {
        NSString* lp = [p lowercaseString];
        if([lower isEqualToString:lp] || [lower hasPrefix:lp] || [lower containsString:lp]) {
            return YES;
        }
    }

    return NO;
}

static BOOL hooked_FM_fileExists(id self, SEL _cmd, NSString* path) {
    if(!isCallerTweak() && isJBPath(path)) {
        return NO;
    }
    return orig_FM_fileExists(self, _cmd, path);
}

static BOOL hooked_FM_fileExists_isDir(id self, SEL _cmd, NSString* path, BOOL* isDir) {
    if(!isCallerTweak() && isJBPath(path)) {
        return NO;
    }
    return orig_FM_fileExists_isDir(self, _cmd, path, isDir);
}

static NSData* hooked_FM_contentsAtPath(id self, SEL _cmd, NSString* path) {
    if(!isCallerTweak() && isJBPath(path)) {
        return nil;
    }
    return orig_FM_contentsAtPath(self, _cmd, path);
}

static NSArray* hooked_FM_contentsOfDir_error(id self, SEL _cmd, NSString* path, NSError** error) {
    if(!isCallerTweak() && isJBPath(path)) {
        if(error) *error = [NSError errorWithDomain:@"NSCocoaErrorDomain" code:260 userInfo:nil];
        return nil;
    }
    return orig_FM_contentsOfDir_error(self, _cmd, path, error);
}

static NSDictionary* hooked_FM_attrs_error(id self, SEL _cmd, NSString* path, NSError** error) {
    if(!isCallerTweak() && isJBPath(path)) {
        if(error) *error = [NSError errorWithDomain:@"NSCocoaErrorDomain" code:260 userInfo:nil];
        return nil;
    }
    return orig_FM_attrs_error(self, _cmd, path, error);
}

static BOOL hooked_FM_isReadable(id self, SEL _cmd, NSString* path) {
    if(!isCallerTweak() && isJBPath(path)) return NO;
    return orig_FM_isReadable(self, _cmd, path);
}

static BOOL hooked_FM_isWritable(id self, SEL _cmd, NSString* path) {
    if(!isCallerTweak() && isJBPath(path)) return NO;
    return orig_FM_isWritable(self, _cmd, path);
}

static BOOL hooked_FM_isDeletable(id self, SEL _cmd, NSString* path) {
    if(!isCallerTweak() && isJBPath(path)) return NO;
    return orig_FM_isDeletable(self, _cmd, path);
}

static BOOL hooked_FM_isExecutable(id self, SEL _cmd, NSString* path) {
    if(!isCallerTweak() && isJBPath(path)) return NO;
    return orig_FM_isExecutable(self, _cmd, path);
}

static NSArray* hooked_FM_subpaths_error(id self, SEL _cmd, NSString* path, NSError** error) {
    if(!isCallerTweak() && isJBPath(path)) {
        if(error) *error = [NSError errorWithDomain:@"NSCocoaErrorDomain" code:260 userInfo:nil];
        return nil;
    }
    return orig_FM_subpaths_error(self, _cmd, path, error);
}

// ============================================================================
// Install NSFileManager hooks via ObjC runtime
// ============================================================================

static void installNSFileManagerHooks(void) {
    Class fm = objc_getClass("NSFileManager");
    if(!fm) return;

    SEL sel;
    Method m;

    sel = @selector(fileExistsAtPath:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_fileExists = (BOOL(*)(id,SEL,NSString*))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_fileExists);
    }

    sel = @selector(fileExistsAtPath:isDirectory:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_fileExists_isDir = (BOOL(*)(id,SEL,NSString*,BOOL*))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_fileExists_isDir);
    }

    sel = @selector(contentsAtPath:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_contentsAtPath = (NSData*(*)(id,SEL,NSString*))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_contentsAtPath);
    }

    sel = @selector(contentsOfDirectoryAtPath:error:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_contentsOfDir_error = (NSArray*(*)(id,SEL,NSString*,NSError**))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_contentsOfDir_error);
    }

    sel = @selector(attributesOfItemAtPath:error:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_attrs_error = (NSDictionary*(*)(id,SEL,NSString*,NSError**))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_attrs_error);
    }

    sel = @selector(isReadableFileAtPath:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_isReadable = (BOOL(*)(id,SEL,NSString*))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_isReadable);
    }

    sel = @selector(isWritableFileAtPath:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_isWritable = (BOOL(*)(id,SEL,NSString*))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_isWritable);
    }

    sel = @selector(isDeletableFileAtPath:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_isDeletable = (BOOL(*)(id,SEL,NSString*))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_isDeletable);
    }

    sel = @selector(isExecutableFileAtPath:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_isExecutable = (BOOL(*)(id,SEL,NSString*))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_isExecutable);
    }

    sel = @selector(subpathsOfDirectoryAtPath:error:);
    m = class_getInstanceMethod(fm, sel);
    if(m) {
        orig_FM_subpaths_error = (NSArray*(*)(id,SEL,NSString*,NSError**))method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_FM_subpaths_error);
    }

    NSLog(@"[Andromeda] NSFileManager hooks installed (10 methods)");
}

// ============================================================================
// Main installation function
// ============================================================================

void andromeda_hook_DetectionBypass(void) {
    // C-level filesystem, sysctl, fork, linker and environment hooks each have
    // a single owner elsewhere. NSFileManager is owned by Filesystem.x when
    // Hook_Filesystem is enabled; install the runtime fallback only when the
    // Filesystem ObjC hooks are disabled, so the two never overwrite each other.
    if(andromeda_prefEnabled(@"Hook_Filesystem")) {
        NSLog(@"[Andromeda] DetectionBypass: NSFileManager hooks owned by Filesystem module");
        return;
    }
    NSLog(@"[Andromeda] DetectionBypass: Installing NSFileManager runtime fallback hooks...");
    installNSFileManagerHooks();
    NSLog(@"[Andromeda] DetectionBypass: NSFileManager hooks installed");
}
