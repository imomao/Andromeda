#ifndef ANDROMEDA_COMMON_H
#define ANDROMEDA_COMMON_H

#define BUNDLE_ID           "com.andromeda.bypass"
#define MACH_SERVICE_NAME   BUNDLE_ID ".service"
#define ANDROMEDA_PREFS     "/var/jb/var/mobile/Library/Preferences/" BUNDLE_ID ".plist"
#define ANDROMEDA_CACHE     "/var/mobile/Library/Caches/" BUNDLE_ID

// Canonical preference domain. cfprefsd stores this at
// /var/mobile/Library/Preferences/com.andromeda.bypass.plist on rootless iOS.
// The old /var/jb/var/mobile/... path is not a valid bootstrap path and is only
// kept above for one-time legacy migration.
#define ANDROMEDA_PREFS_DOMAIN_NAME @"com.andromeda.bypass"

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>

// Sandboxed apps (and Settings) otherwise read/write preferences from their own
// container instead of /var/mobile/Library/Preferences. Cephei's HBPreferences
// avoids this by calling the private CoreFoundation *WithContainer APIs with
// kCFPreferencesNoContainer. Resolve them dynamically so we do not need private
// SDK headers and still link on every iOS version.
typedef CFPropertyListRef (*AndromedaCFPrefCopyValueWithContainerFn)(CFStringRef key, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
typedef void (*AndromedaCFPrefSetValueWithContainerFn)(CFStringRef key, CFPropertyListRef value, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
typedef CFArrayRef (*AndromedaCFPrefCopyKeyListWithContainerFn)(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
typedef CFDictionaryRef (*AndromedaCFPrefCopyMultipleWithContainerFn)(CFArrayRef keysToFetch, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
typedef Boolean (*AndromedaCFPrefSynchronizeWithContainerFn)(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);

static inline void* AndromedaCFLookup(const char* symbol) {
    static void* cfHandle = NULL;
    if(!cfHandle) {
        cfHandle = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    }
    void* sym = dlsym(cfHandle ? cfHandle : RTLD_DEFAULT, symbol);
    if(!sym) sym = dlsym(RTLD_DEFAULT, symbol);
    return sym;
}

static inline CFStringRef AndromedaPrefsUser(void) {
    // App processes and cfprefsd both run as mobile.
    return CFSTR("mobile");
}

static inline CFStringRef AndromedaPrefsNoContainer(void) {
    // Private CoreFoundation sentinel: use the user's global Preferences dir
    // instead of the calling process' sandbox container.
    return CFSTR("kCFPreferencesNoContainer");
}

static inline AndromedaCFPrefCopyValueWithContainerFn AndromedaCopyValueWC(void) {
    static AndromedaCFPrefCopyValueWithContainerFn fn = NULL;
    if(!fn) fn = (AndromedaCFPrefCopyValueWithContainerFn)AndromedaCFLookup("_CFPreferencesCopyValueWithContainer");
    return fn;
}

static inline AndromedaCFPrefSetValueWithContainerFn AndromedaSetValueWC(void) {
    static AndromedaCFPrefSetValueWithContainerFn fn = NULL;
    if(!fn) fn = (AndromedaCFPrefSetValueWithContainerFn)AndromedaCFLookup("_CFPreferencesSetValueWithContainer");
    return fn;
}

static inline AndromedaCFPrefCopyKeyListWithContainerFn AndromedaCopyKeyListWC(void) {
    static AndromedaCFPrefCopyKeyListWithContainerFn fn = NULL;
    if(!fn) fn = (AndromedaCFPrefCopyKeyListWithContainerFn)AndromedaCFLookup("_CFPreferencesCopyKeyListWithContainer");
    return fn;
}

static inline AndromedaCFPrefCopyMultipleWithContainerFn AndromedaCopyMultipleWC(void) {
    static AndromedaCFPrefCopyMultipleWithContainerFn fn = NULL;
    if(!fn) fn = (AndromedaCFPrefCopyMultipleWithContainerFn)AndromedaCFLookup("_CFPreferencesCopyMultipleWithContainer");
    return fn;
}

static inline AndromedaCFPrefSynchronizeWithContainerFn AndromedaSynchronizeWC(void) {
    static AndromedaCFPrefSynchronizeWithContainerFn fn = NULL;
    if(!fn) fn = (AndromedaCFPrefSynchronizeWithContainerFn)AndromedaCFLookup("_CFPreferencesSynchronizeWithContainer");
    return fn;
}

static inline BOOL AndromedaSynchronizeDomain(void) {
    AndromedaCFPrefSynchronizeWithContainerFn syncWC = AndromedaSynchronizeWC();
    if(syncWC) {
        return syncWC(CFSTR("com.andromeda.bypass"), AndromedaPrefsUser(), kCFPreferencesAnyHost, AndromedaPrefsNoContainer()) ? YES : NO;
    }
    return YES;
}

static inline NSMutableDictionary* AndromedaCopyPreferences(void) {
    CFStringRef domain = CFSTR("com.andromeda.bypass");
    AndromedaCFPrefCopyKeyListWithContainerFn copyKeyListWC = AndromedaCopyKeyListWC();
    AndromedaCFPrefCopyMultipleWithContainerFn copyMultipleWC = AndromedaCopyMultipleWC();

    if(copyKeyListWC && copyMultipleWC) {
        CFArrayRef keys = copyKeyListWC(domain, AndromedaPrefsUser(), kCFPreferencesAnyHost, AndromedaPrefsNoContainer());
        if(!keys) return [NSMutableDictionary dictionary];
        CFDictionaryRef prefs = copyMultipleWC(keys, domain, AndromedaPrefsUser(), kCFPreferencesAnyHost, AndromedaPrefsNoContainer());
        CFRelease(keys);
        if(!prefs) return [NSMutableDictionary dictionary];
        NSDictionary* result = (__bridge_transfer NSDictionary*)prefs;
        return result ? [result mutableCopy] : [NSMutableDictionary dictionary];
    }

    // Fallback for environments where the private APIs are unavailable.
    CFPreferencesSynchronize(domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    NSDictionary* prefs = (__bridge_transfer NSDictionary*)CFPreferencesCopyMultiple(
        NULL, domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    return prefs ? [prefs mutableCopy] : [NSMutableDictionary dictionary];
}

// Replace the stored domain with the supplied dictionary (removing keys that
// are no longer present). Use this from Settings controllers.
static inline BOOL AndromedaReplacePreferences(NSDictionary* prefs) {
    if(!prefs) return NO;
    CFStringRef domain = CFSTR("com.andromeda.bypass");
    AndromedaCFPrefSetValueWithContainerFn setValueWC = AndromedaSetValueWC();
    AndromedaCFPrefCopyKeyListWithContainerFn copyKeyListWC = AndromedaCopyKeyListWC();
    if(setValueWC) {
        if(copyKeyListWC) {
            CFArrayRef existing = copyKeyListWC(domain, AndromedaPrefsUser(), kCFPreferencesAnyHost, AndromedaPrefsNoContainer());
            if(existing) {
                NSArray* existingKeys = (__bridge NSArray*)existing;
                for(NSString* key in existingKeys) {
                    if(!prefs[key]) {
                        // NULL value removes the key from the domain.
                        setValueWC((__bridge CFStringRef)key, NULL, domain, AndromedaPrefsUser(), kCFPreferencesAnyHost, AndromedaPrefsNoContainer());
                    }
                }
                CFRelease(existing);
            }
        }
        for(NSString* key in prefs) {
            id value = prefs[key];
            if(value) {
                setValueWC((__bridge CFStringRef)key, (__bridge CFPropertyListRef)value,
                           domain, AndromedaPrefsUser(), kCFPreferencesAnyHost, AndromedaPrefsNoContainer());
            }
        }
        return AndromedaSynchronizeDomain();
    }

    NSArray* existing = (__bridge_transfer NSArray*)CFPreferencesCopyKeyList(
        domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    NSMutableArray* toRemove = [NSMutableArray array];
    for(NSString* key in existing) {
        if(!prefs[key]) [toRemove addObject:key];
    }
    CFPreferencesSetMultiple((__bridge CFDictionaryRef)prefs,
                             (__bridge CFArrayRef)toRemove,
                             domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    return CFPreferencesSynchronize(domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
}

// Merge keys into the stored domain without deleting unrelated keys.
static inline BOOL AndromedaMergePreferences(NSDictionary* prefs) {
    if(!prefs) return NO;
    CFStringRef domain = CFSTR("com.andromeda.bypass");
    AndromedaCFPrefSetValueWithContainerFn setValueWC = AndromedaSetValueWC();
    if(setValueWC) {
        for(NSString* key in prefs) {
            id value = prefs[key];
            if(value) {
                setValueWC((__bridge CFStringRef)key, (__bridge CFPropertyListRef)value,
                           domain, AndromedaPrefsUser(), kCFPreferencesAnyHost, AndromedaPrefsNoContainer());
            }
        }
        return AndromedaSynchronizeDomain();
    }
    CFPreferencesSetMultiple((__bridge CFDictionaryRef)prefs, NULL,
                             domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    return CFPreferencesSynchronize(domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
}

static inline BOOL AndromedaSetPreference(NSString* key, id value) {
    if(!key || !value) return NO;
    CFStringRef domain = CFSTR("com.andromeda.bypass");
    AndromedaCFPrefSetValueWithContainerFn setValueWC = AndromedaSetValueWC();
    if(setValueWC) {
        setValueWC((__bridge CFStringRef)key, (__bridge CFPropertyListRef)value,
                   domain, AndromedaPrefsUser(), kCFPreferencesAnyHost, AndromedaPrefsNoContainer());
        return AndromedaSynchronizeDomain();
    }
    CFPreferencesSetValue((__bridge CFStringRef)key,
                          (__bridge CFPropertyListRef)value,
                          domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    return CFPreferencesSynchronize(domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
}

static inline void AndromedaPostPreferencesChanged(void) {
    CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
        CFSTR("com.andromeda.bypass/settingsChanged"), NULL, NULL, YES);
}
#endif

#ifdef DEBUG
#define DLog(...) NSLog(@"[Andromeda] " __VA_ARGS__)
#else
#define DLog(...) (void)0
#endif

#ifndef kCFCoreFoundationVersionNumber_iOS_14_0
#define kCFCoreFoundationVersionNumber_iOS_14_0 1740.00
#endif

#ifndef kCFCoreFoundationVersionNumber_iOS_15_0
#define kCFCoreFoundationVersionNumber_iOS_15_0 1854.00
#endif

#ifndef kCFCoreFoundationVersionNumber_iOS_12_0
#define kCFCoreFoundationVersionNumber_iOS_12_0 1534.00
#endif

#define SUBSTRATE_PATH          "/var/jb/Library/MobileSubstrate/DynamicLibraries/"
#define PREFBUNDLE_PATH         "/var/jb/Library/PreferenceBundles/"
#define PREFLOADER_PATH         "/var/jb/Library/PreferenceLoader/"
#define TWEAKINJECT_PATH        "/var/jb/usr/lib/TweakInject/"

#endif
