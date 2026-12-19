#import "hooks.h"

%hook UIKeyboardImpl
- (BOOL)isAutoFillMode {
    return NO;
}
%end

%hook UIPasteboard
- (BOOL)hasStrings {
    return %orig;
}
- (NSInteger)changeCount {
    return %orig;
}
%end

%ctor {
    NSLog(@"[Andromeda] ctor IOHID: begin");
    @try {
        if(andromeda_hookAllowed(@"Hook_IOHID")) {
            %init;
            NSLog(@"[Andromeda] ctor IOHID: hooks installed");
        } else {
            NSLog(@"[Andromeda] ctor IOHID: skipped (Hook_IOHID disabled or app not protected)");
        }
    } @catch(NSException *e) {
        NSLog(@"[Andromeda] ctor IOHID error: %@", e);
    }
}

void andromeda_hook_IOHID(void) {}
