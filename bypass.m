#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>

static IMP orig_loginButtonPressed = NULL;

static void showDebugAlert(UIViewController *vc, NSString *msg) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"m1nt.exe"
                                                                    message:msg
                                                             preferredStyle:UIAlertControllerStyleAlert];
        [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [vc presentViewController:ac animated:YES completion:nil];
    });
}

static void hook_loginButtonPressed(id self, SEL _cmd, id sender) {
    SEL unlockSel = NSSelectorFromString(@"unlockHandler");
    if ([self respondsToSelector:unlockSel]) {
        id handler = ((id (*)(id, SEL))objc_msgSend)(self, unlockSel);
        if (handler) {
            void (^block)(void) = (void (^)(void))handler;
            dispatch_async(dispatch_get_main_queue(), ^{
                block();
            });
            return;
        }
        showDebugAlert((UIViewController *)self, @"Hook da chay, nhung unlockHandler = nil");
        return;
    }
    showDebugAlert((UIViewController *)self, @"Khong tim thay unlockHandler");
}

static void installHooks(void) {
    Class cls = NSClassFromString(@"AuthGateViewController");
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(@"loginButtonPressed:"));
    if (m) {
        orig_loginButtonPressed = method_setImplementation(m, (IMP)hook_loginButtonPressed);
    }
}

__attribute__((constructor))
static void entry(void) {
    [[NSNotificationCenter defaultCenter]
        addObserverForName:UIApplicationDidFinishLaunchingNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
                    installHooks();
                }];
}
