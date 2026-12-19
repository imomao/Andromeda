#import "hooks.h"

// ============================================================================
// ANDROMEDA URL SCHEME BYPASS — Hook canOpenURL + LSApplicationWorkspace
// Cache les apps jailbreak de la liste des apps installées
// ============================================================================

// ============================================================================
// UIApplication canOpenURL — Bloquer les schemes jailbreak
// ============================================================================

// ============================================================================
// LSApplicationWorkspace — Filtrer les apps installées
// ============================================================================

%hook LSApplicationWorkspace

- (NSArray*)allInstalledApplications {
    NSArray* result = %orig;
    if(isCallerTweak() || !result) return result;

    NSMutableArray* filtered = [result mutableCopy];
    for(id app in filtered) {
        NSString* bundleID = nil;
        if([app respondsToSelector:@selector(applicationIdentifier)]) {
            bundleID = [app performSelector:@selector(applicationIdentifier)];
        }
        if(!bundleID) continue;

        NSString* lower = [bundleID lowercaseString];
        if([lower containsString:@"cydia"]
        || [lower containsString:@"sileo"]
        || [lower containsString:@"zebra"]
        || [lower containsString:@"filza"]
        || [lower containsString:@"terminal"]
        || [lower containsString:@"ssh"]
        || [lower containsString:@"dropbear"]
        || [lower containsString:@"activator"]
        || [lower containsString:@"flipswitch"]
        || [lower containsString:@"substrate"]
        || [lower containsString:@"substrate"]
        || [lower containsString:@"ellekit"]
        || [lower containsString:@"libhooker"]
        || [lower containsString:@"preferenceloader"]
        || [lower containsString:@"rocketbootstrap"]
        || [lower containsString:@"applist"]
        || [lower containsString:@"cephei"]
        || [lower containsString:@"frida"]
        || [lower containsString:@"cycript"]
        || [lower containsString:@"sslkillswitch"]) {
            [filtered removeObject:app];
        }
    }
    return [filtered copy];
}

- (NSArray*)applicationsAvailableForHandlingURLScheme:(NSString*)urlScheme {
    NSArray* result = %orig;
    if(isCallerTweak() || !result) return result;

    NSString* lower = [urlScheme lowercaseString];
    if([lower containsString:@"cydia"]
    || [lower containsString:@"sileo"]
    || [lower containsString:@"zbra"]
    || [lower containsString:@"filza"]
    || [lower containsString:@"ssh"]
    || [lower containsString:@"activator"]) {
        return @[];
    }
    return result;
}

- (NSArray*)applicationsAvailableForOpeningURL:(NSURL*)url {
    NSArray* result = %orig;
    if(isCallerTweak() || !result) return result;

    NSString* scheme = [[url scheme] lowercaseString];
    if([scheme isEqualToString:@"cydia"]
    || [scheme isEqualToString:@"sileo"]
    || [scheme isEqualToString:@"zbra"]
    || [scheme isEqualToString:@"filza"]
    || [scheme isEqualToString:@"ssh"]
    || [scheme isEqualToString:@"activator"]) {
        return @[];
    }
    return result;
}

%end

// ============================================================================
// NSBundle — Masquer les bundles jailbreak
// ============================================================================

%hook NSBundle

+ (NSBundle*)bundleWithIdentifier:(NSString*)identifier {
    NSBundle* result = %orig;
    if(isCallerTweak() || !result) return result;

    NSString* lower = [identifier lowercaseString];
    if([lower containsString:@"cydia"]
    || [lower containsString:@"sileo"]
    || [lower containsString:@"zebra"]
    || [lower containsString:@"substrate"]
    || [lower containsString:@"substitute"]
    || [lower containsString:@"ellekit"]
    || [lower containsString:@"libhooker"]
    || [lower containsString:@"preferenceloader"]
    || [lower containsString:@"rocketbootstrap"]
    || [lower containsString:@"applist"]
    || [lower containsString:@"cephei"]
    || [lower containsString:@"frida"]
    || [lower containsString:@"cycript"]) {
        return nil;
    }
    return result;
}

- (id)objectForInfoDictionaryKey:(NSString*)key {
    if(isCallerTweak()) return %orig;

    // Masquer SignerIdentity pour les bundles jailbreak
    if([key isEqualToString:@"SignerIdentity"]) {
        NSString* bundlePath = [self bundlePath];
        if(bundlePath && [_andromeda isPathRestricted:bundlePath]) {
            return nil;
        }
    }
    return %orig;
}

%end

// ============================================================================
// NSProcessInfo — Masquer informations système suspectes
// ============================================================================

%hook NSProcessInfo

- (NSUInteger)processorCount {
    if(isCallerTweak()) return %orig;
    NSUInteger real = %orig;
    return MIN(real, 8);
}

- (NSUInteger)activeProcessorCount {
    if(isCallerTweak()) return %orig;
    NSUInteger real = %orig;
    return MIN(real, 8);
}

- (unsigned long long)physicalMemory {
    if(isCallerTweak()) return %orig;
    unsigned long long real = %orig;
    // Certains jailbreaks rapportent une mémoire réduite
    return real < 1024ULL * 1024 * 1024 ? 4ULL * 1024 * 1024 * 1024 : real;
}

- (NSString*)machineHardwareName {
    if(isCallerTweak()) return %orig;
    return [_spoofer spoofedMachineName];
}

%end

// ============================================================================
// UIScreen — Détecter enregistrement d'écran
// ============================================================================

%hook UIScreen

- (BOOL)isCaptured {
    if(isCallerTweak()) return %orig;
    return NO;
}

// Do not hook the private `_isCaptured` selector here: on iOS 16 it is not in
// UIScreen's method cache, so resolving it during this dyld constructor can
// trigger +[UIScreen initialize] and deadlock inside UIKit. The public
// `isCaptured` hook above is enough for screen-recording detection checks.

%end

// ============================================================================
// Installation
// ============================================================================


%ctor {
    NSLog(@"[Andromeda] ctor URLSchemeBypass: begin");
    @try {
        if(andromeda_hookAllowed(@"Hook_URLScheme")) {
            %init;
            NSLog(@"[Andromeda] ctor URLSchemeBypass: hooks installed");
        } else {
            NSLog(@"[Andromeda] ctor URLSchemeBypass: skipped (Hook_URLScheme disabled or app not protected)");
        }
    } @catch(NSException *e) {
        NSLog(@"[Andromeda] ctor URLSchemeBypass error: %@", e);
    }
}

void andromeda_hook_URLSchemeBypass_install(void) {
    // Objective-C hooks in this file are installed by the gated %ctor above.
    // UIApplication canOpenURL: is owned by URLScheme.x (instance method).
    NSLog(@"[Andromeda] URLSchemeBypass: ready (ObjC hooks installed via gated ctor)");
}
