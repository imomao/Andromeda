#import "Headers/AndromedaCore.h"
#import "Headers/DetectionSignatures.h"
#import "../common.h"
#import <dlfcn.h>
#import <sys/stat.h>
#import <mach-o/dyld.h>
#import <objc/runtime.h>
#import "../vendor/apple/dyld_priv.h"

static NSDictionary* AndromedaDefaultPreferences(void) {
    return @{
        @"Global_Enabled": @YES,
        @"AutoPatch_Enabled": @YES,
        @"Global_ApplyToAll": @NO,
        @"Global_AutoRespring": @NO,
        @"Global_NotifyOnChange": @NO,
        @"Debug_Mode": @NO,
        @"Log_Level": @"info",
        @"Log_Hide": @NO,
        @"Detection_Mode": @"spoof",
        @"Adaptive_Mode": @NO,
        @"Adaptive_Log": @YES,
        @"Hook_DatingApps": @YES,
        @"Hook_SocialApps": @YES,
        @"Hook_DetectionBypass": @YES,
        @"Hook_Filesystem": @YES,
        @"Hook_Dyld": @YES,
        @"Hook_AntiDebug": @YES,
        @"Hook_DeviceCheck": @YES,
        @"Hook_AppAttest": @YES,
        @"Hook_Sandbox": @YES,
        @"Hook_SymLookup": @YES,
        @"Hook_URLScheme": @YES,
        @"Hook_EnvVars": @YES,
        @"Hook_MachBootstrap": @YES,
        @"Hook_ObjCRuntime": @YES,
        @"Hook_Syscall": @NO,
        @"Hook_Behavioral": @YES,
        @"Hook_UIImage": @YES,
        @"Hook_ProcessHiding": @YES,
        @"Hook_FridaBypass": @YES,
        @"Hook_DynamicHooker": @NO,
        @"Hook_HardwareFingerprint": @YES,
        @"Hook_IOKit": @YES,
        @"Hook_MobileGestalt": @YES,
        @"Hook_NetworkInterface": @YES,
        @"Hook_Sensors": @YES,
        @"Hook_ProcFiles": @YES,
        @"Hook_IOHID": @YES,
        @"Strengths_DatingApps": @"maximum",
        @"Strengths_SocialApps": @"high"
    };
}

// A caller is considered a "tweak" only when its return address belongs to
// Andromeda or a known tweak-injection library. Everything else (the app and
// system frameworks acting for the app) is treated as an external caller and
// is filtered normally. We deliberately do not hook any _dyld_* symbol: dyld
// itself is used to resolve the containing image, with a re-entrancy guard as
// a second line of defence.
static BOOL AndromedaImageNameIsTweak(const char* name) {
    if(!name) return NO;
    return strstr(name, "Andromeda.dylib") != NULL
        || strstr(name, "libsubstitute") != NULL
        || strstr(name, "libsubstrate") != NULL
        || strstr(name, "CydiaSubstrate") != NULL
        || strstr(name, "SubstrateLoader") != NULL
        || strstr(name, "SubstrateInserter") != NULL
        || strstr(name, "substitute-loader") != NULL
        || strstr(name, "ellekit") != NULL
        || strstr(name, "libellekit") != NULL
        || strstr(name, "libhooker") != NULL
        || strstr(name, "TweakInject") != NULL
        || strstr(name, "TweakLoader") != NULL
        || strstr(name, "libinjector") != NULL
        || strstr(name, "libblackjack") != NULL;
}

static _Thread_local int gAndromedaAddrDepth = 0;

@implementation AndromedaCore {
    NSDictionary* _prefs;
    NSArray* _appSpecificBypasses;
    NSMutableSet* _enabledHooks;
}

+ (instancetype)sharedInstance {
    static AndromedaCore* instance = nil;
    // Do not use dispatch_once: init loads preferences through Foundation, and
    // if a hook re-enters sharedInstance on this thread dispatch_once would
    // deadlock. Publishing the object before init also lets installed hooks
    // call back into sharedInstance safely while preferences are loading.
    @synchronized(self) {
        if(!instance) {
            instance = [AndromedaCore alloc];
            instance = [instance init];
        }
        return instance;
    }
}

- (instancetype)init {
    if(self = [super init]) {
        _enabledHooks = [NSMutableSet set];
        [self loadPreferences];
    }
    return self;
}

- (NSString*)bundleIdentifier {
    return [[NSBundle mainBundle] bundleIdentifier] ?: @"com.unknown.app";
}

- (NSString*)executablePath {
    return [[NSBundle mainBundle] executablePath] ?: @"/unknown";
}

- (BOOL)isSystemApp {
    NSString* path = self.executablePath;
    return [path hasPrefix:@"/Applications"]
        || [path hasPrefix:@"/System"]
        || [path hasPrefix:@"/private/preboot"]
        || [path hasPrefix:@"/var/jb"];
}

- (BOOL)isDatingApp {
    return [self isDatingAppBundleId:self.bundleIdentifier];
}

- (BOOL)isSocialApp {
    return [self isSocialAppBundleId:self.bundleIdentifier];
}

- (BOOL)isProtectedApp {
    return self.isDatingApp || self.isSocialApp;
}

- (BOOL)isDatingAppBundleId:(NSString*)bundleId {
    NSDictionary* datingApps = [DetectionSignatures datingAppBundleIds];
    for(NSString* category in datingApps) {
        if([datingApps[category] containsObject:bundleId]) {
            return YES;
        }
    }
    return NO;
}

- (BOOL)isSocialAppBundleId:(NSString*)bundleId {
    NSDictionary* socialApps = [DetectionSignatures socialAppBundleIds];
    for(NSString* category in socialApps) {
        if([socialApps[category] containsObject:bundleId]) {
            return YES;
        }
    }
    return NO;
}

- (NSDictionary*)preferences {
    return _prefs;
}

- (NSArray*)appSpecificBypasses {
    return _appSpecificBypasses;
}

- (void)loadPreferences {
    NSMutableDictionary* prefs = [NSMutableDictionary dictionaryWithDictionary:AndromedaDefaultPreferences()];

    // One-time migration from the old (non-rootless) direct plist path.
    NSMutableDictionary* stored = AndromedaCopyPreferences();
    if(stored.count == 0) {
        NSDictionary* legacy = [NSDictionary dictionaryWithContentsOfFile:@ANDROMEDA_PREFS];
        if(legacy.count > 0) {
            [stored addEntriesFromDictionary:legacy];
            AndromedaMergePreferences(legacy);
        }
    }

    // Stored values override defaults; unknown/future keys are preserved.
    [prefs addEntriesFromDictionary:stored];
    _prefs = [prefs copy];
}

- (BOOL)isPathRestricted:(NSString*)path {
    if(!path) return NO;
    
    for(NSString* jbPath in [DetectionSignatures jailbreakPaths_fs]) {
        if([path hasPrefix:jbPath]) return YES;
        if([path isEqualToString:jbPath]) return YES;
    }
    
    for(NSString* containingPart in [DetectionSignatures jailbreakPaths_containing]) {
        if([path rangeOfString:containingPart options:NSCaseInsensitiveSearch].location != NSNotFound) {
            return YES;
        }
    }
    
    for(NSString* prefix in [DetectionSignatures jailbreakPaths_prefix]) {
        if([[path lastPathComponent] hasPrefix:prefix]) return YES;
    }
    
    for(NSString* suffix in [DetectionSignatures jailbreakPaths_suffix]) {
        if([path hasSuffix:suffix]) return YES;
    }
    
    for(NSString* symlink in [DetectionSignatures jailbreakSymlinks]) {
        char resolved[PATH_MAX];
        if(realpath([symlink UTF8String], resolved) != NULL) {
            NSString* resolvedPath = @(resolved);
            if([path hasPrefix:resolvedPath] || [path isEqualToString:resolvedPath]) {
                return YES;
            }
        }
    }
    
    return NO;
}

- (BOOL)isPathJailbreakRelated:(NSString*)path {
    return [self isPathRestricted:path];
}

- (BOOL)isAddrExternal:(const void*)addr {
    if(!addr) return NO;
    // Re-entrancy guard: never recurse if a hook itself ends up here.
    if(gAndromedaAddrDepth > 0) return NO;
    gAndromedaAddrDepth++;

    // Despite the historical method name, callers use this through the
    // isCallerTweak() macro: YES means "caller is Andromeda/a tweak engine".
    const char* name = dyld_image_path_containing_address(addr);
    BOOL isTweak = (name != NULL) && AndromedaImageNameIsTweak(name);

    gAndromedaAddrDepth--;
    return isTweak;
}

- (BOOL)shouldDisableTweakForApp:(NSString*)bundleId {
    if([self isDatingAppBundleId:bundleId]) return YES;
    if([self isSocialAppBundleId:bundleId]) return YES;
    return NO;
}

@end
