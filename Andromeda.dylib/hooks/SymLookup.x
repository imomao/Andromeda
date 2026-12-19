#import "hooks.h"

// Symbol-lookup filtering was merged into Dyld.x so dlsym is hooked exactly
// once. The Hook_SymLookup preference is checked inside Dyld's hooked_dlsym();
// this function remains for source/constructor compatibility.
void andromeda_hook_SymLookup(void) {
}
