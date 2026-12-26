// Generate an iPad Companion video offer in this process. The Python caller
// consumes the binary plist on a private pipe. No Sidecar session is opened.
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <unistd.h>

@protocol LocalMediaNegotiator <NSObject>
- (instancetype)initWithMode:(NSInteger)mode error:(NSError **)error;
- (id)negotiatorSettings;
- (id)offer;
@end

int main(void) {
    @autoreleasepool {
        if (isatty(STDOUT_FILENO)) return 1;
        @try {
            // This is a private macOS API. Refuse other modes and object types.
            if (!dlopen("/System/Library/PrivateFrameworks/AVConference.framework/AVConference",
                        RTLD_LAZY | RTLD_LOCAL)) return 2;
            Class cls = NSClassFromString(@"AVCMediaStreamNegotiator");
            Class settings = NSClassFromString(@"AVCMediaStreamNegotiatorSettingsiPadCompanion");
            if (!cls || !settings || ![cls instancesRespondToSelector:@selector(initWithMode:error:)] ||
                ![cls instancesRespondToSelector:@selector(negotiatorSettings)] ||
                ![cls instancesRespondToSelector:@selector(offer)]) return 3;
            NSError *error = nil;
            id<LocalMediaNegotiator> negotiator =
                [(id<LocalMediaNegotiator>)[cls alloc] initWithMode:1 error:&error];
            if (!negotiator || ![[negotiator negotiatorSettings] isKindOfClass:settings]) return 4;
            NSData *offer = [negotiator offer];
            if (![offer isKindOfClass:NSData.class] || offer.length == 0 || offer.length > 1024 * 1024)
                return 5;
            return fwrite(offer.bytes, 1, offer.length, stdout) == offer.length ? 0 : 6;
        } @catch (NSException *exception) {
            return 7;
        }
    }
}
