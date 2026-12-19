#import "hooks.h"

%hook CMMotionManager

- (BOOL)isDeviceMotionAvailable {
    return YES;
}

- (BOOL)isAccelerometerAvailable {
    return YES;
}

- (BOOL)isGyroAvailable {
    return YES;
}

- (BOOL)isMagnetometerAvailable {
    return YES;
}

%end

%hook AVCaptureDevice

- (BOOL)hasFlash {
    return YES;
}

- (BOOL)hasTorch {
    return YES;
}

- (BOOL)isFlashAvailable {
    return YES;
}

%end

%hook CLLocationManager

+ (BOOL)locationServicesEnabled {
    return YES;
}

+ (CLAuthorizationStatus)authorizationStatus {
    return kCLAuthorizationStatusAuthorizedWhenInUse;
}

%end

%ctor {
    NSLog(@"[Andromeda] ctor Sensors: begin");
    @try {
        if(andromeda_hookAllowed(@"Hook_Sensors")) {
            %init;
            NSLog(@"[Andromeda] ctor Sensors: hooks installed");
        } else {
            NSLog(@"[Andromeda] ctor Sensors: skipped (Hook_Sensors disabled or app not protected)");
        }
    } @catch(NSException *e) {
        NSLog(@"[Andromeda] ctor Sensors error: %@", e);
    }
}

void andromeda_hook_Sensors(void) {}
