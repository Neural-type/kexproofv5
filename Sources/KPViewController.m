#import "KPViewController.h"
#import "KPDeviceInfoModule.h"
#import "KPResourceLoaderModule.h"
#import "KPEntitlementSandboxModule.h"
#import "KPContainerBoundaryModule.h"
#import "KPXPCDaemonProbeModule.h"
#import "KPAppIntentsAuditModule.h"
#import "KPIOSurfaceIOFBProbeModule.h"
#import "KPIOKitSelectorAuditModule.h"
#import "KPAudioCompressionProbeModule.h"
#import "KPANEInterfaceProbeModule.h"
#import "KPKernelMitigationProbeModule.h"
#import "KPRebootIsolationModule.h"
#import "KPLog.h"
#import "KPLogTerminalView.h"
#import "KPLogViewController.h"
#import "KPReportStore.h"
#import "KPStatusView.h"
#import "KPTestCell.h"
#import "KPTestModule.h"

@interface KPViewController () <UITableViewDataSource, UITableViewDelegate>
@property (nonatomic, strong) UITableView *tableView;
@property (nonatomic, strong) UIView *headerView;
@property (nonatomic, strong) KPStatusView *statusView;
@property (nonatomic, strong) KPLogTerminalView *terminal;
@property (nonatomic, strong) UIButton *runButton;
@property (nonatomic, copy) NSArray<id<KPTestModule>> *modules;
@property (nonatomic, copy) NSArray<NSArray<id<KPTestModule>> *> *groupedModules;
@property (nonatomic, copy) NSArray<NSString *> *sectionTitles;
@property (nonatomic, copy, nullable) NSString *runningModuleID;
@property (nonatomic, assign) BOOL jobRunning;
@property (nonatomic, strong) dispatch_queue_t workQueue;
@end

@implementation KPViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"KexProofV5";
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAlways;
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"square.and.arrow.up"]
        style:UIBarButtonItemStylePlain
        target:self
        action:@selector(shareTapped:)];

    self.workQueue = dispatch_queue_create("com.stealth.kexproofv5.audit", DISPATCH_QUEUE_SERIAL);
    self.sectionTitles = @[@"Device", @"Resources", @"iOS 27.0.1 Surface Probes"];
    [self configureModules];
    [self configureHeader];
    [self configureTable];
    [self updateRunButton];

    BOOL hadUnfinished = NO;
    NSString *prevSummary = [KPLog.shared recoverPreviousSessionSummaryWithUnfinishedOut:&hadUnfinished];
    NSString *version = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"5.0.0";
    [KPLog.shared appendFormat:@"=== KexProofV5 %@ @ %@ ===", version, [NSDate date]];
    [KPLog.shared append:@"Clean surface audit rig. Sources: blacktop/ipsw-diffs (27.0 vs 27.0.1 / 27.2),"];
    [KPLog.shared append:@"Apple advisories 149230 / 149715. Target: iPhone 15 Pro / iOS 27.0.1."];
    if (prevSummary.length) {
        [KPLog.shared append:prevSummary];
        if (hadUnfinished) {
            [self.statusView updateWithState:KPStatusStateError
                                       title:@"Prev Run Interrupted"
                                      detail:@"Recovered pre-reboot breadcrumb/tail into log. Share to inspect."];
        }
    }
    [self scheduleAutoRunFromArguments];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (!KPLog.shared.onAppend && self.terminal) {
        self.terminal.text = KPLog.shared.transcript;
        __weak typeof(self) weakSelf = self;
        KPLog.shared.onAppend = ^(NSString *text) {
            [weakSelf.terminal appendRaw:text];
        };
        [self.terminal scrollToBottom];
    }
}

- (void)scheduleAutoRunFromArguments {
    NSMutableArray<NSString *> *wanted = [NSMutableArray array];
    BOOL runAll = NO;
    for (NSString *arg in NSProcessInfo.processInfo.arguments) {
        if ([arg hasPrefix:@"--run="]) {
            [wanted addObject:[arg substringFromIndex:6]];
        } else if ([arg isEqualToString:@"--run-all"]) {
            runAll = YES;
        }
    }
    if (!wanted.count && !runAll) return;

    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self) return;
        NSMutableArray<id<KPTestModule>> *queue = [NSMutableArray array];
        if (runAll) {
            for (id<KPTestModule> module in self.modules) {
                BOOL excl = [module respondsToSelector:@selector(excludedFromRunAll)] && module.excludedFromRunAll;
                if (!excl) [queue addObject:module];
            }
        } else {
            for (NSString *identifier in wanted) {
                for (id<KPTestModule> module in self.modules) {
                    if ([module.identifier isEqualToString:identifier] && ![queue containsObject:module]) {
                        [queue addObject:module];
                    }
                }
            }
        }
        if (queue.count) {
            [self startModules:queue];
        }
    });
}

- (void)configureModules {
    self.modules = @[
        [[KPDeviceInfoModule alloc] init],
        [[KPResourceLoaderModule alloc] init],
        [[KPEntitlementSandboxModule alloc] init],
        [[KPContainerBoundaryModule alloc] init],
        [[KPXPCDaemonProbeModule alloc] init],
        [[KPAppIntentsAuditModule alloc] init],
        [[KPIOSurfaceIOFBProbeModule alloc] init],
        [[KPIOKitSelectorAuditModule alloc] init],
        [[KPAudioCompressionProbeModule alloc] init],
        [[KPANEInterfaceProbeModule alloc] init],
        [[KPKernelMitigationProbeModule alloc] init],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeDecmpfs],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeX420Lrg],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAuto420],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAuto422],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoA420],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoW10],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420Geom],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_64],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420Pad],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_256Pad],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420UserPtr],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_96Pad],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420Tail],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420Layout],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_384Pad],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_512Pad],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420Rect],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_192Pad],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420PlaneInfo],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_192Tail],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_256PlaneInfo],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_192_320PlaneInfo],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_SplitPlaneInfo],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_Split192AndBpr],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_BprWidthCross],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_PageBprSweep],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_SurfPlaneBounds],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_AllocTransform],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_NeighborStride],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_DmaWriteOrder],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_HeightSwapProt],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_PostProtBoundary],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_MinHeightAndStride],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_StrideAndAlias],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_WidthMinAndAliasLifecycle],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_WidthEdgeAndAliasRelease],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_WidthFloorAndAliasSource],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_AliasBoundary],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_PageEdgeAndAliasProt],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_PageEndGuard],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_WidthStepAndDARTWindow],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_LargeWidthOOB],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_UpscaleAndMaxWidth],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_MaxDestWidthAndAlias],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_UpperDestAndMinHeight],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_MinHeightAndUpperCutoff],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_HeightFloorAndMaxWidth],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_DestWidthCapAndDARTWindow],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_MaxDestAndStrideFormula],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_WidthAbortAndSourceBounds],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_WidthCutoffAndWriteCap],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_ExactCutoffAndBprControl],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_EdgeStepAndOddBpr],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_Sub32EdgeAndAlign],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_ByteEdgeAndOffAlign],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_CapAndOffsetControl],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_BprAndAlignEdge],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_Width65762And65764Matrix],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_Width65764PlaneAndBpr],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_Width65764ScaleAndStep],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_Width65764SrcAndWindow],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_Width65764SrcAndP1Off],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModeAutoX420_Width65764SrcStepControl],
        [[KPRebootIsolationModule alloc] initWithMode:KPRebootIsolationModePosY],
    ];
    NSMutableArray<NSMutableArray<id<KPTestModule>> *> *groups = [NSMutableArray array];
    for (NSUInteger index = 0; index < self.sectionTitles.count; index++) {
        [groups addObject:[NSMutableArray array]];
    }
    for (id<KPTestModule> module in self.modules) {
        [groups[(NSUInteger)module.section] addObject:module];
    }
    self.groupedModules = [[NSArray alloc] initWithArray:groups copyItems:YES];
}

- (void)configureHeader {
    self.headerView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 390, 480)];

    UILabel *versionLabel = [[UILabel alloc] init];
    NSString *version = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"5.0.0";
    versionLabel.text = [NSString stringWithFormat:@"KexProofV5 · %@", version];
    versionLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    versionLabel.textColor = UIColor.labelColor;

    UILabel *targetLabel = [[UILabel alloc] init];
    targetLabel.text = @"Clean ipsw-diffs 27.0.1/27.2 surface audit · iPhone 15 Pro";
    targetLabel.numberOfLines = 0;
    targetLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightRegular];
    targetLabel.textColor = UIColor.secondaryLabelColor;

    self.statusView = [[KPStatusView alloc] init];
    [self.statusView updateWithState:KPStatusStateIdle
                               title:@"Ready"
                               detail:@"All V5 probes are non-destructive boundary & surface checks."];

    self.runButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.runButton.translatesAutoresizingMaskIntoConstraints = NO;
    UIButtonConfiguration *configuration = [UIButtonConfiguration filledButtonConfiguration];
    configuration.title = @"Run All Probes";
    configuration.image = [UIImage systemImageNamed:@"play.fill"];
    configuration.imagePadding = 8;
    configuration.baseBackgroundColor = UIColor.systemIndigoColor;
    configuration.baseForegroundColor = UIColor.whiteColor;
    configuration.cornerStyle = UIButtonConfigurationCornerStyleLarge;
    configuration.contentInsets = NSDirectionalEdgeInsetsMake(12, 20, 12, 20);
    self.runButton.configuration = configuration;
    [self.runButton addTarget:self action:@selector(runAllTapped) forControlEvents:UIControlEventTouchUpInside];

    self.terminal = [[KPLogTerminalView alloc] initWithFrame:CGRectZero];
    [self.terminal.heightAnchor constraintGreaterThanOrEqualToConstant:220].active = YES;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[
        versionLabel, targetLabel, self.statusView, self.runButton, self.terminal]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    [stack setCustomSpacing:16 afterView:targetLabel];
    [stack setCustomSpacing:14 afterView:self.statusView];
    [stack setCustomSpacing:14 afterView:self.runButton];
    [self.headerView addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:self.headerView.topAnchor constant:8],
        [stack.leadingAnchor constraintEqualToAnchor:self.headerView.leadingAnchor constant:20],
        [stack.trailingAnchor constraintEqualToAnchor:self.headerView.trailingAnchor constant:-20],
        [stack.bottomAnchor constraintEqualToAnchor:self.headerView.bottomAnchor constant:-18],
        [self.runButton.heightAnchor constraintEqualToConstant:50]
    ]];
}

- (void)configureTable {
    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    self.tableView.translatesAutoresizingMaskIntoConstraints = NO;
    self.tableView.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 72;
    self.tableView.tableHeaderView = self.headerView;
    [self.tableView registerClass:KPTestCell.class forCellReuseIdentifier:@"KPTestCell"];
    [self.view addSubview:self.tableView];
    [NSLayoutConstraint activateConstraints:@[
        [self.tableView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [self.tableView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [self.tableView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [self.tableView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor]
    ]];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat width = self.tableView.bounds.size.width;
    if (width <= 0) return;
    CGSize fitting = [self.headerView systemLayoutSizeFittingSize:CGSizeMake(width, UILayoutFittingCompressedSize.height)
                                    withHorizontalFittingPriority:UILayoutPriorityRequired
                                          verticalFittingPriority:UILayoutPriorityFittingSizeLevel];
    CGFloat height = ceil(fitting.height);
    if (ABS(CGRectGetWidth(self.headerView.frame) - width) > 0.5 ||
        ABS(CGRectGetHeight(self.headerView.frame) - height) > 0.5) {
        self.headerView.frame = CGRectMake(0, 0, width, height);
        self.tableView.tableHeaderView = self.headerView;
    }
}

- (void)updateRunButton {
    UIButtonConfiguration *configuration = self.runButton.configuration ?: [UIButtonConfiguration filledButtonConfiguration];
    configuration.title = self.jobRunning ? @"Running Probes…" : @"Run All Probes";
    configuration.image = self.jobRunning ? nil : [UIImage systemImageNamed:@"play.fill"];
    configuration.showsActivityIndicator = self.jobRunning;
    self.runButton.configuration = configuration;
    self.runButton.enabled = !self.jobRunning;
}

- (void)runAllTapped {
    if (self.jobRunning) return;
    NSMutableArray<id<KPTestModule>> *safeModules = [NSMutableArray array];
    for (id<KPTestModule> module in self.modules) {
        BOOL excl = [module respondsToSelector:@selector(excludedFromRunAll)] && module.excludedFromRunAll;
        if (!excl) [safeModules addObject:module];
    }
    [self startModules:safeModules];
}

- (void)startModules:(NSArray<id<KPTestModule>> *)modules {
    if (self.jobRunning || !modules.count) return;
    self.jobRunning = YES;
    self.runningModuleID = nil;
    [self.statusView updateWithState:KPStatusStateRunning
                               title:@"Running"
                              detail:modules.count == 1 ? modules.firstObject.title : @"Surface probe sweep"];
    [self updateRunButton];
    [self.tableView reloadData];

    NSArray<id<KPTestModule>> *queue = [modules copy];
    NSMutableArray<NSString *> *failures = [NSMutableArray array];
    dispatch_async(self.workQueue, ^{
        for (id<KPTestModule> module in queue) {
            [KPLog.shared clearBreadcrumb];
        dispatch_async(dispatch_get_main_queue(), ^{
                self.runningModuleID = module.identifier;
                [self.statusView updateWithState:KPStatusStateRunning
                                           title:@"Running"
                                          detail:module.title];
                [self.tableView reloadData];
            });
            @try {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"module:%@:start", module.identifier]];
                NSString *report = nil;
                @try {
                    report = [module runReport];
                } @catch (NSException *exception) {
                    [KPLog.shared appendFormat:@"EXCEPTION in module %@: %@", module.identifier, exception.reason];
                    report = [NSString stringWithFormat:@"VERDICT: EXCEPTION (%@)", exception.reason];
                }
                if (!report.length) {
                    [NSException raise:@"KPEmptyReport" format:@"%@ returned empty", module.identifier];
                }
                [KPLog.shared appendFormat:@"\n=== %@ [%@] ===\n%@", module.title, module.identifier, report];
                NSError *saveError = nil;
                NSURL *savedURL = [KPReportStore saveReport:report identifier:module.identifier error:&saveError];
                if (savedURL) {
                    [KPLog.shared appendFormat:@"Report saved: %@", savedURL.lastPathComponent];
                } else {
                    [failures addObject:[NSString stringWithFormat:@"%@: %@", module.title, saveError.localizedDescription]];
                }
            } @catch (NSException *exception) {
                NSString *reason = exception.reason ?: exception.name;
                [failures addObject:[NSString stringWithFormat:@"%@: %@", module.title, reason]];
                [KPLog.shared appendFormat:@"Module %@ failed: %@", module.identifier, reason];
            }
        }
        [KPLog.shared clearBreadcrumb];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.jobRunning = NO;
            self.runningModuleID = nil;
            if (failures.count) {
                [self.statusView updateWithState:KPStatusStateError
                                           title:@"Completed with errors"
                                          detail:failures.firstObject];
            } else {
                [self.statusView updateWithState:KPStatusStateSuccess
                                           title:@"Audit Complete"
                                          detail:[NSString stringWithFormat:@"%lu reports saved", (unsigned long)queue.count]];
            }
            [self updateRunButton];
            [self.tableView reloadData];
        });
    });
}

#pragma mark - Table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    (void)tableView;
    return self.groupedModules.count + 1;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    return section < (NSInteger)self.groupedModules.count ? self.groupedModules[(NSUInteger)section].count : 2;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    (void)tableView;
    return section < (NSInteger)self.sectionTitles.count ? self.sectionTitles[(NSUInteger)section] : @"Logs";
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    (void)tableView;
    if (section == (NSInteger)self.groupedModules.count - 1) {
        return @"Probes verify runtime entitlements, sandbox_check, XPC services, IOKit UserClients, "
               @"and kernel mitigations derived from blacktop/ipsw-diffs (27.0 -> 27.0.1 -> 27.2).";
    }
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    KPTestCell *cell = [tableView dequeueReusableCellWithIdentifier:@"KPTestCell" forIndexPath:indexPath];
    if (indexPath.section == (NSInteger)self.groupedModules.count) {
        if (indexPath.row == 0) {
            [cell configureWithTitle:@"Full Session Log"
                            subtitle:@"Live terminal transcript (push)"
                                icon:@"doc.plaintext"
                           showsPlay:NO];
        } else {
            [cell configureWithTitle:@"Export Report"
                            subtitle:@"Share transcript and saved reports"
                                icon:@"square.and.arrow.up"
                           showsPlay:NO];
        }
        [cell setRunning:NO];
        [cell setModuleEnabled:YES];
        return cell;
    }

    id<KPTestModule> module = self.groupedModules[(NSUInteger)indexPath.section][(NSUInteger)indexPath.row];
    [cell configureWithTitle:module.title subtitle:module.subtitle icon:module.icon showsPlay:YES];
    BOOL running = self.jobRunning && [self.runningModuleID isEqualToString:module.identifier];
    [cell setRunning:running];
    [cell setModuleEnabled:!self.jobRunning];
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == (NSInteger)self.groupedModules.count) {
        if (indexPath.row == 0) {
            KPLogViewController *logs = [[KPLogViewController alloc] init];
            [self.navigationController pushViewController:logs animated:YES];
        } else {
            [self shareTapped:tableView];
        }
        return;
    }
    if (self.jobRunning) return;
    id<KPTestModule> module = self.groupedModules[(NSUInteger)indexPath.section][(NSUInteger)indexPath.row];
    [self startModules:@[module]];
}

- (void)shareTapped:(id)sender {
    NSError *error = nil;
    NSURL *URL = [KPReportStore createShareURLWithError:&error];
    if (!URL) {
        [self.statusView updateWithState:KPStatusStateError title:@"Export Failed" detail:error.localizedDescription];
        return;
    }
    UIActivityViewController *activity = [[UIActivityViewController alloc] initWithActivityItems:@[URL]
                                                                           applicationActivities:nil];
    if ([sender isKindOfClass:UIBarButtonItem.class]) {
        activity.popoverPresentationController.barButtonItem = sender;
    } else {
        activity.popoverPresentationController.sourceView = self.tableView;
        activity.popoverPresentationController.sourceRect = self.tableView.bounds;
    }
    [self presentViewController:activity animated:YES completion:nil];
}

@end
