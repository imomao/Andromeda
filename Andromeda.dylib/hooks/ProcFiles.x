#import "hooks.h"

// The /proc filtering that used to live here is now handled by the single
// fopen/freopen hook in Filesystem.x (which checks Hook_ProcFiles). Keeping a
// second fopen hook caused chained MSHookFunction calls and wrong
// orig_fopen dispatch.
void andromeda_hook_ProcFiles(void) {
}
