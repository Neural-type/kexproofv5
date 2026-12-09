#import "KPTestModule.h"

typedef NS_ENUM(NSInteger, KPRebootIsolationMode) {
    KPRebootIsolationModeDecmpfs = 0,
    KPRebootIsolationModeX420Lrg = 1,
    KPRebootIsolationModeAutoTile = 2,
    KPRebootIsolationModePosY = 3
};

@interface KPRebootIsolationModule : NSObject <KPTestModule>
- (instancetype)initWithMode:(KPRebootIsolationMode)mode;
@end
