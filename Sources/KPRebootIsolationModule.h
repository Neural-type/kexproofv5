#import "KPTestModule.h"

typedef NS_ENUM(NSInteger, KPRebootIsolationMode) {
    KPRebootIsolationModeDecmpfs = 0,
    KPRebootIsolationModeX420Lrg = 1,
    KPRebootIsolationModeAuto420 = 2,
    KPRebootIsolationModeAuto422 = 3,
    KPRebootIsolationModeAutoA420 = 4,
    KPRebootIsolationModeAutoW10 = 5,
    KPRebootIsolationModeAutoX420 = 6,
    KPRebootIsolationModePosY = 7,
    KPRebootIsolationModeAutoX420Geom = 8,
    KPRebootIsolationModeAutoX420_64 = 9,
    KPRebootIsolationModeAutoX420Pad = 10,
    KPRebootIsolationModeAutoX420_256Pad = 11,
    KPRebootIsolationModeAutoX420UserPtr = 12,
    KPRebootIsolationModeAutoX420_96Pad = 13,
    KPRebootIsolationModeAutoX420Tail = 14,
    KPRebootIsolationModeAutoX420Layout = 15,
    KPRebootIsolationModeAutoX420_384Pad = 16,
    KPRebootIsolationModeAutoX420_512Pad = 17,
    KPRebootIsolationModeAutoX420Rect = 18,
    KPRebootIsolationModeAutoX420_192Pad = 19,
    KPRebootIsolationModeAutoX420PlaneInfo = 20,
    KPRebootIsolationModeAutoX420_192Tail = 21,
    KPRebootIsolationModeAutoX420_256PlaneInfo = 22,
    KPRebootIsolationModeAutoX420_192_320PlaneInfo = 23,
    KPRebootIsolationModeAutoX420_SplitPlaneInfo = 24,
    KPRebootIsolationModeAutoX420_Split192AndBpr = 25,
    KPRebootIsolationModeAutoX420_BprWidthCross = 26,
    KPRebootIsolationModeAutoX420_PageBprSweep = 27,
    KPRebootIsolationModeAutoX420_SurfPlaneBounds = 28,
    KPRebootIsolationModeAutoX420_AllocTransform = 29,
    KPRebootIsolationModeAutoX420_NeighborStride = 30,
    KPRebootIsolationModeAutoX420_DmaWriteOrder = 31,
    KPRebootIsolationModeAutoX420_HeightSwapProt = 32,
    KPRebootIsolationModeAutoX420_PostProtBoundary = 33,
    KPRebootIsolationModeAutoX420_MinHeightAndStride = 34,
    KPRebootIsolationModeAutoX420_StrideAndAlias = 35,
    KPRebootIsolationModeAutoX420_WidthMinAndAliasLifecycle = 36,
    KPRebootIsolationModeAutoX420_WidthEdgeAndAliasRelease = 37,
    KPRebootIsolationModeAutoX420_WidthFloorAndAliasSource = 38,
    KPRebootIsolationModeAutoX420_AliasBoundary = 39,
    KPRebootIsolationModeAutoX420_PageEdgeAndAliasProt = 40
};

@interface KPRebootIsolationModule : NSObject <KPTestModule>
- (instancetype)initWithMode:(KPRebootIsolationMode)mode;
@end
