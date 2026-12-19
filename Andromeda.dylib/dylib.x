#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>

#import "../common.h"
#import "hooks/hooks.h"
#import <Andromeda.h>

static BOOL andromeda_hookEnabled(NSString* key) {
    // Missing hook keys are treated as disabled; Core.m supplies explicit
    // defaults for every known key.
    return andromeda_prefEnabled(key);
}

static void andromeda_prefsChangedCallback(CFNotificationCenterRef center,
                                           void* observer,
                                           CFStringRef name,
                                           const void* object,
                                           CFDictionaryRef userInfo) {
    @try {
        NSLog(@"[Andromeda] Preferences changed notification received; reloading...");
        [_andromeda loadPreferences];
        NSLog(@"[Andromeda] Preferences reloaded (%lu keys)", (unsigned long)[andromeda_prefs() count]);
    } @catch(NSException *e) {
        NSLog(@"[Andromeda] Preferences reload error: %@", e);
    }
}

static void andromeda_runHook(NSString* prefKey, void (^block)(void), NSString* name) {
    if(andromeda_hookEnabled(prefKey)) {
        NSLog(@"[Andromeda] hook %@: installing...", name);
        @try {
            block();
            NSLog(@"[Andromeda] hook %@: installed", name);
        } @catch(NSException *e) {
            NSLog(@"[Andromeda] hook %@ error: %@", name, e);
        }
    } else {
        NSLog(@"[Andromeda] hook %@: disabled", name);
    }
}

%ctor {
    NSLog(@"[Andromeda] Main ctor: begin");
    @try {
        // Settings posts a Darwin notification (not an NSNotification); observe
        // the same center so preference changes are actually reloaded.
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(),
                                        NULL,
                                        andromeda_prefsChangedCallback,
                                        CFSTR("com.andromeda.bypass/settingsChanged"),
                                        NULL,
                                        CFNotificationSuspensionBehaviorDeliverImmediately);

        NSString* bundleIdentifier = [[NSBundle mainBundle] bundleIdentifier];
        if(!bundleIdentifier) {
            NSLog(@"[Andromeda] Main ctor: no bundle identifier; exiting");
            return;
        }
        if([bundleIdentifier hasPrefix:@"com.andromeda"]) {
            NSLog(@"[Andromeda] Main ctor: internal bundle %@; exiting", bundleIdentifier);
            return;
        }

        NSLog(@"[Andromeda] Main ctor: bundle=%@", bundleIdentifier);

        if(!andromeda_globalEnabled()) {
            NSLog(@"[Andromeda] Skipping %@: Andromeda disabled in Settings (Global_Enabled=NO).", bundleIdentifier);
            return;
        }

        if(!andromeda_autoPatchEnabled()) {
            NSLog(@"[Andromeda] Skipping %@: Auto-Patch disabled in Settings.", bundleIdentifier);
            return;
        }

        NSDictionary* prefs = andromeda_prefs();
        BOOL applyToAll = [prefs[@"Global_ApplyToAll"] boolValue];
        BOOL debugMode = [prefs[@"Debug_Mode"] boolValue];
        NSLog(@"[Andromeda] Prefs loaded for %@: keys=%lu ApplyToAll=%d Debug=%d Hook_Dyld=%d Hook_UIImage=%d Hook_Filesystem=%d Hook_DatingApps=%d",
              bundleIdentifier,
              (unsigned long)[prefs count],
              (int)applyToAll,
              (int)debugMode,
              [prefs[@"Hook_Dyld"] boolValue],
              [prefs[@"Hook_UIImage"] boolValue],
              [prefs[@"Hook_Filesystem"] boolValue],
              [prefs[@"Hook_DatingApps"] boolValue]);

        BOOL isDating = [[AndromedaCore sharedInstance] isDatingApp];
        BOOL isSocial = [[AndromedaCore sharedInstance] isSocialApp];
        BOOL isProtected = isDating || isSocial;

        NSString* appKey = [@"App_" stringByAppendingString:bundleIdentifier];
        NSNumber* appOverride = prefs[appKey];
        if(appOverride && [appOverride isKindOfClass:[NSNumber class]]) {
            isProtected = [appOverride boolValue];
        }

        NSLog(@"[Andromeda] Decision for %@: dating=%d social=%d protected=%d override=%@",
              bundleIdentifier, (int)isDating, (int)isSocial, (int)isProtected, appOverride ?: @"none");

        if(!isProtected && !debugMode && !applyToAll) {
            NSLog(@"[Andromeda] Skipping %@: not in supported app list. Enable Debug Mode or Apply to All to force patching.", bundleIdentifier);
            return;
        }

        NSString* executablePath = [[NSBundle mainBundle] executablePath];
        BOOL isSystemProcess = NO;
        if(executablePath) {
            isSystemProcess = ([executablePath hasPrefix:@"/Applications"]
            || [executablePath hasPrefix:@"/System"]
            || [executablePath hasPrefix:@"/private/preboot"]
            || [executablePath hasPrefix:@"/usr/libexec"]
            || [executablePath hasPrefix:@"/usr/bin"]
            || [executablePath hasPrefix:@"/usr/sbin"]
            || [executablePath hasPrefix:@"/var/jb"]);
        }

        if(isSystemProcess) {
            NSLog(@"[Andromeda] Skipping %@: system process path %@", bundleIdentifier, executablePath);
            return;
        }

        if([bundleIdentifier hasPrefix:@"com.apple"]
        || [bundleIdentifier hasPrefix:@"org.coolstar"]
        || [bundleIdentifier hasPrefix:@"me.jjolano"]
        || [bundleIdentifier hasPrefix:@"com.saurik"]) {
            NSLog(@"[Andromeda] Skipping %@: excluded bundle prefix", bundleIdentifier);
            return;
        }

        if(debugMode) {
            NSLog(@"[Andromeda DEBUG] Applying bypass to app: %@", bundleIdentifier);
        }

        NSLog(@"[Andromeda] Spoofer: reloading preferences...");
        @try {
            [[DeviceFingerprintSpoofer sharedInstance] reloadFromPreferences:prefs];
            NSLog(@"[Andromeda] Spoofer: ready");
        } @catch(NSException *e) {
            NSLog(@"[Andromeda] Spoofer error: %@", e);
        }

        andromeda_runHook(@"Hook_DetectionBypass", ^{ andromeda_hook_DetectionBypass(); }, @"DetectionBypass");
        if(andromeda_prefEnabled(@"Hook_Filesystem") || andromeda_prefEnabled(@"Hook_ProcFiles")) {
            NSLog(@"[Andromeda] hook Filesystem: installing...");
            @try {
                andromeda_hook_Filesystem();
                NSLog(@"[Andromeda] hook Filesystem: installed");
            } @catch(NSException *e) {
                NSLog(@"[Andromeda] hook Filesystem error: %@", e);
            }
        } else {
            NSLog(@"[Andromeda] hook Filesystem: disabled");
        }
        andromeda_runHook(@"Hook_Dyld", ^{ andromeda_hook_Dyld(); }, @"Dyld");
        andromeda_runHook(@"Hook_AntiDebug", ^{ andromeda_hook_AntiDebug(); }, @"AntiDebug");
        andromeda_runHook(@"Hook_DeviceCheck", ^{ andromeda_hook_DeviceCheck(); }, @"DeviceCheck");
        andromeda_runHook(@"Hook_Sandbox", ^{ andromeda_hook_Sandbox(); }, @"Sandbox");
        andromeda_runHook(@"Hook_SymLookup", ^{ andromeda_hook_SymLookup(); }, @"SymLookup");
        andromeda_runHook(@"Hook_EnvVars", ^{ andromeda_hook_EnvVars(); }, @"EnvVars");
        andromeda_runHook(@"Hook_MachBootstrap", ^{ andromeda_hook_MachBootstrap(); }, @"MachBootstrap");
        andromeda_runHook(@"Hook_ObjCRuntime", ^{ andromeda_hook_ObjCRuntime(); }, @"ObjCRuntime");
        andromeda_runHook(@"Hook_Syscall", ^{ andromeda_hook_Syscall(); }, @"Syscall");
        andromeda_runHook(@"Hook_Behavioral", ^{ andromeda_hook_Behavioral(); }, @"Behavioral");
        andromeda_runHook(@"Hook_UIImage", ^{ andromeda_hook_UIImage(); }, @"UIImage");
        andromeda_runHook(@"Hook_HardwareFingerprint", ^{ andromeda_hook_HardwareFingerprint(); }, @"HardwareFingerprint");
        andromeda_runHook(@"Hook_IOKit", ^{ andromeda_hook_IOKit(); }, @"IOKit");
        andromeda_runHook(@"Hook_MobileGestalt", ^{ andromeda_hook_MobileGestalt(); }, @"MobileGestalt");
        andromeda_runHook(@"Hook_NetworkInterface", ^{ andromeda_hook_NetworkInterface(); }, @"NetworkInterface");
        andromeda_runHook(@"Hook_Sensors", ^{ andromeda_hook_Sensors(); }, @"Sensors");
        andromeda_runHook(@"Hook_IOHID", ^{ andromeda_hook_IOHID(); }, @"IOHID");

        if(andromeda_prefEnabled(@"Hook_ProcessHiding") || andromeda_prefEnabled(@"Hook_AntiDebug")) {
            NSLog(@"[Andromeda] hook ProcessHiding: installing...");
            @try {
                andromeda_hook_ProcessHiding();
                NSLog(@"[Andromeda] hook ProcessHiding: installed");
            } @catch(NSException *e) {
                NSLog(@"[Andromeda] hook ProcessHiding error: %@", e);
            }
        } else {
            NSLog(@"[Andromeda] hook ProcessHiding: disabled");
        }
        andromeda_runHook(@"Hook_FridaBypass", ^{ andromeda_hook_FridaBypass(); }, @"FridaBypass");
        andromeda_runHook(@"Hook_DynamicHooker", ^{ andromeda_hook_DynamicHooker(); }, @"DynamicHooker");
        andromeda_runHook(@"Hook_AppAttest", ^{
            andromeda_hook_AppAttest();
            andromeda_hook_AppAttestBypass_install();
        }, @"AppAttestBypass");
        andromeda_runHook(@"Hook_URLScheme", ^{ andromeda_hook_URLSchemeBypass_install(); }, @"URLSchemeBypass");

        if(isDating && andromeda_hookEnabled(@"Hook_DatingApps")) {
            NSLog(@"[Andromeda] hook DatingApps: installing...");
            @try {
                andromeda_hook_DatingApps();
                NSLog(@"[Andromeda] hook DatingApps: installed for %@", bundleIdentifier);
            } @catch(NSException *e) {
                NSLog(@"[Andromeda] hook DatingApps error: %@", e);
            }
        } else if(!isDating) {
            NSLog(@"[Andromeda] hook DatingApps: not a dating app");
        } else {
            NSLog(@"[Andromeda] hook DatingApps: disabled");
        }
        if(isSocial && andromeda_hookEnabled(@"Hook_SocialApps")) {
            NSLog(@"[Andromeda] hook SocialApps: installing...");
            @try {
                andromeda_hook_SocialApps();
                NSLog(@"[Andromeda] hook SocialApps: installed for %@", bundleIdentifier);
            } @catch(NSException *e) {
                NSLog(@"[Andromeda] hook SocialApps error: %@", e);
            }
        } else if(!isSocial) {
            NSLog(@"[Andromeda] hook SocialApps: not a social app");
        } else {
            NSLog(@"[Andromeda] hook SocialApps: disabled");
        }

        if([prefs[@"Adaptive_Mode"] boolValue]) {
            andromeda_runHook(@"Adaptive_Mode", ^{ andromeda_hook_Adaptive(); }, @"Adaptive");
        }

        NSLog(@"[Andromeda] Hooks initialized for %@ (protected=%d debug=%d)", bundleIdentifier, (int)isProtected, (int)debugMode);
    } @catch(NSException *e) {
        NSLog(@"[Andromeda] ctor error: %@", e);
        NSLog(@"[Andromeda] ctor exception reason: %@", e.reason);
    }
}
