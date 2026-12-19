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

static inline NSMutableDictionary* AndromedaCopyPreferences(void) {
    CFStringRef domain = CFSTR("com.andromeda.bypass");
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
    CFPreferencesSetMultiple((__bridge CFDictionaryRef)prefs, NULL,
                             CFSTR("com.andromeda.bypass"),
                             kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    return CFPreferencesSynchronize(CFSTR("com.andromeda.bypass"),
                                    kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
}

static inline BOOL AndromedaSetPreference(NSString* key, id value) {
    if(!key || !value) return NO;
    CFPreferencesSetValue((__bridge CFStringRef)key,
                          (__bridge CFPropertyListRef)value,
                          CFSTR("com.andromeda.bypass"),
                          kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    return CFPreferencesSynchronize(CFSTR("com.andromeda.bypass"),
                                    kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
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
