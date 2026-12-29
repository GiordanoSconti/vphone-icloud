/*
 * AnisetteRemote — AuthKit / akd hooks for vphone guest.
 *
 * Replaces local ADI/Anisette + AKDevice identity with a coherent mint from
 * the host Anisette bridge (real jailbroken iPhone via AnisetteMiddleware).
 *
 * Heavy work (HTTP) only runs when getprogname() looks like akd / accountsd /
 * Preferences; other AuthKit clients get cached identity only.
 */

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <setjmp.h>
#include <signal.h>
extern kern_return_t mach_vm_protect(vm_map_t, mach_vm_address_t, mach_vm_size_t, boolean_t, vm_prot_t);
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include "fishhook.h"
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#include <errno.h>
#include <sys/mman.h>
#include <libkern/OSCacheControl.h>
#endif

// Block invoke pointers are signed on arm64e. The reply blocks of akd's
// anisette XPC service carry a signature that neither the block-call
// convention (IA key, address of the invoke field) nor the plain
// function-pointer convention authenticates: invoking them as blocks killed
// akd with EXC_ARM_PAC_FAIL in __hooked_svcAttestReqData_block_invoke
// (2026-12-11, first run of the tweak inside akd). The Frida agent strips the
// signature and signs the pointer again as a plain function pointer before
// the call (agent.js, callBlock: `.strip().sign()`); these helpers do the
// same, and every completion the hooks receive goes through them. On a block
// of the ordinary kind the round trip is harmless.
struct ARBlockLayout { void *isa; int flags; int reserved; void *invoke; };

static void *ARBlockInvoke(id block) {
    if (!block) return NULL;
    void *invoke = ((struct ARBlockLayout *)(__bridge void *)block)->invoke;
#if __has_feature(ptrauth_calls)
    invoke = ptrauth_strip(invoke, ptrauth_key_asia);
    invoke = ptrauth_sign_unauthenticated(invoke, ptrauth_key_asia, 0);
#endif
    return invoke;
}

static void ARCallBlockObjErr(id block, id obj, NSError *err) {
    void (*fn)(id, id, NSError *) = (void (*)(id, id, NSError *))ARBlockInvoke(block);
    if (fn) fn(block, obj, err);
}

static void ARCallBlockErr(id block, NSError *err) {
    void (*fn)(id, NSError *) = (void (*)(id, NSError *))ARBlockInvoke(block);
    if (fn) fn(block, err);
}

static void ARCallBlockBoolErr(id block, BOOL value, NSError *err) {
    void (*fn)(id, BOOL, NSError *) = (void (*)(id, BOOL, NSError *))ARBlockInvoke(block);
    if (fn) fn(block, value, err);
}

#define LOG_PATH "/var/mobile/Library/Caches/anisette_remote.log"
#define CONFIG_PATH "/Library/Preferences/com.vphone.anisette-remote.plist"
#define CONFIG_PATH_FALLBACK "/var/mobile/Library/Caches/com.vphone.anisette-remote.plist"
#define DEFAULT_BRIDGE_URL "http://127.0.0.1:6972"
#define SNAPSHOT_TTL_SEC 45.0

#pragma mark - Logging

static void ar_log(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    FILE *fp = fopen(LOG_PATH, "a");
    if (fp) {
        NSString *ts = [NSDate date].description;
        fprintf(fp, "[%s][pid=%d][%s] %s\n",
                ts.UTF8String ?: "?",
                getpid(),
                getprogname() ?: "?",
                line.UTF8String ?: "?");
        fclose(fp);
    }
}

#pragma mark - Snapshot cache

@interface ARSnapshot : NSObject
@property (nonatomic, copy) NSString *md;
@property (nonatomic, copy) NSString *mdM;
@property (nonatomic, copy) NSString *mdLu;
@property (nonatomic, copy) NSString *mdRinfo;
@property (nonatomic, copy) NSString *clientInfo;
@property (nonatomic, copy) NSString *deviceId;
@property (nonatomic, copy) NSString *clientTime;
@property (nonatomic, copy) NSString *serialNumber;
@property (nonatomic, copy) NSString *localUserUUID;
@property (nonatomic, strong) NSDate *fetchedAt;
@end

@implementation ARSnapshot
@end

static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static ARSnapshot *gSnapshot = nil;
static NSString *gBridgeURL = nil;
static NSString *gBearer = nil;

static NSDictionary *ARConfigDict(void) {
    NSDictionary *cfg = [NSDictionary dictionaryWithContentsOfFile:@(CONFIG_PATH)];
    if (!cfg.count) {
        cfg = [NSDictionary dictionaryWithContentsOfFile:@(CONFIG_PATH_FALLBACK)];
    }
    return cfg ?: @{};
}

static NSString *ARBridgeBaseURL(void) {
    if (gBridgeURL) return gBridgeURL;
    NSDictionary *cfg = ARConfigDict();
    NSString *url = cfg[@"bridgeURL"];
    if (url.length == 0) url = @(DEFAULT_BRIDGE_URL);
    gBridgeURL = [url copy];
    NSString *bearer = cfg[@"bearer"];
    if (bearer.length) gBearer = [bearer copy];
    return gBridgeURL;
}

#pragma mark - Absinthe / NAC over HTTP

// AAAbsintheContext's NAC operations are per-call cryptographic challenge /
// response bound to the real device's keys; the guest cannot compute them.
// The resident Frida agent proxies each one to the real phone over Frida
// (deploy/agent-src/absinthe_guest.js + deploy/absinthe_bridge.py). Here we do
// the same over plain HTTP against deploy/absinthe_http_bridge.py, so the guest
// needs no Frida. nacBridgeURL pref, else the anisette host with port 6973.
static NSString *gNacBaseURL = nil;
static NSString *ARNacBaseURL(void) {
    if (gNacBaseURL) return gNacBaseURL;
    NSString *url = ARConfigDict()[@"nacBridgeURL"];
    if (url.length == 0) {
        NSURL *b = [NSURL URLWithString:ARBridgeBaseURL()];
        NSString *host = b.host ?: @"127.0.0.1";
        url = [NSString stringWithFormat:@"%@://%@:6973", b.scheme ?: @"http", host];
    }
    gNacBaseURL = [url copy];
    return gNacBaseURL;
}

static NSString *ARDescribeObj(id obj);   // defined below; used by ARInjectPhoneBAA
static NSString *ARPhoneSerial(void);
static NSString *ARPhoneGuid(void);
static BOOL ARIdSpoofMG(void);

// attestationMode: "legacy" (default) = classic anisette/Absinthe, force
// isStrongDeviceIdentitySupported -> NO, no BAA. "strong" = present a genuine
// SEP-backed BAA, signed by the real phone through deploy/baa_sign_bridge.py.
// Whether the sign-in server accepts strong is unproven (docs/FAIRPLAY-DEVICE.md),
// so it is opt-in.
static BOOL ARStrongAttestation(void) {
    static BOOL loaded = NO;
    static BOOL on = NO;
    if (!loaded) {
        id m = ARConfigDict()[@"attestationMode"];
        on = [m isKindOfClass:[NSString class]] && [m caseInsensitiveCompare:@"strong"] == NSOrderedSame;
        loaded = YES;
    }
    return on;
}

// paymentSheetFix: "off" (default) | "legacy" | "remote". appstored presents the
// App Store authorization sheet in-process via SPKPaymentSheet / ServicesPaymentAngel,
// which never launches the Angel, so the sheet silently never appears.
//   "legacy" pins the SPK-decision getters to NO (AuthKit presentation) + scene fill.
//   "remote" redirects -[AMSPaymentSheetTask _performInProcessTask] to _performRemoteTask
//            so the daemon hands presentation to the foreground UI app (which can host
//            the sheet, like the iCloud dialogs that work in this VM).
static NSString *ARPaymentFixMode(void) {
    static NSString *mode = nil;
    if (!mode) {
        id m = ARConfigDict()[@"paymentSheetFix"];
        mode = [m isKindOfClass:[NSString class]] ? [[m lowercaseString] copy] : @"off";
    }
    return mode;
}
static BOOL ARPaymentFixLegacy(void) { return [ARPaymentFixMode() isEqualToString:@"legacy"]; }
static BOOL ARPaymentFixRemote(void) { return [ARPaymentFixMode() isEqualToString:@"remote"]; }
static BOOL ARPaymentFixEnabled(void) { return ARPaymentFixLegacy() || ARPaymentFixRemote(); }

// BAA-sign bridge (the phone SEP). nacBridgeURL-style: baaBridgeURL pref, else
// the anisette host with port 6974.
static NSString *gBaaBaseURL = nil;
static NSString *ARBaaBaseURL(void) {
    if (gBaaBaseURL) return gBaaBaseURL;
    NSString *url = ARConfigDict()[@"baaBridgeURL"];
    if (url.length == 0) {
        NSURL *b = [NSURL URLWithString:ARBridgeBaseURL()];
        url = [NSString stringWithFormat:@"%@://%@:6974", b.scheme ?: @"http", b.host ?: @"127.0.0.1"];
    }
    gBaaBaseURL = [url copy];
    return gBaaBaseURL;
}

static NSError *ARMakeNacError(NSString *msg) {
    return [NSError errorWithDomain:@"AnisetteRemoteNAC"
                               code:-1
                           userInfo:@{NSLocalizedDescriptionKey: msg ?: @"nac"}];
}

// Synchronous POST; blocks only the calling thread (the NAC ops run off the
// main thread). Returns the response body and, via outStatus, the HTTP status.
static NSData *ARHTTPPost(NSString *urlStr, NSDictionary *headers, NSData *body, NSInteger *outStatus) {
    if (outStatus) *outStatus = -1;
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) return nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 60;
    req.HTTPBody = body ?: [NSData data];
    [req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
    for (NSString *k in headers) [req setValue:headers[k] forHTTPHeaderField:k];
    if (gBearer.length)
        [req setValue:[@"Bearer " stringByAppendingString:gBearer] forHTTPHeaderField:@"Authorization"];

    __block NSData *rbody = nil;
    __block NSHTTPURLResponse *http = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task =
        [[NSURLSession sharedSession] dataTaskWithRequest:req
                                        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                                            rbody = d;
                                            if ([r isKindOfClass:[NSHTTPURLResponse class]]) http = (NSHTTPURLResponse *)r;
                                            dispatch_semaphore_signal(sem);
                                        }];
    [task resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)65 * NSEC_PER_SEC));
    if (outStatus) *outStatus = http ? http.statusCode : -1;
    return rbody;
}

// Synchronous GET; blocks only the calling thread. Returns the response body and,
// via outStatus, the HTTP status. Used by the App Store UI app to poll the bridge
// for a pending authorization dialog.
static NSData *ARHTTPGet(NSString *urlStr, NSInteger *outStatus) {
    if (outStatus) *outStatus = -1;
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) return nil;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"GET";
    req.timeoutInterval = 15;
    __block NSData *rbody = nil;
    __block NSHTTPURLResponse *http = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task =
        [[NSURLSession sharedSession] dataTaskWithRequest:req
                                        completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                                            rbody = d;
                                            if ([r isKindOfClass:[NSHTTPURLResponse class]]) http = (NSHTTPURLResponse *)r;
                                            dispatch_semaphore_signal(sem);
                                        }];
    [task resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)18 * NSEC_PER_SEC));
    if (outStatus) *outStatus = http ? http.statusCode : -1;
    return rbody;
}

// Guest AAAbsintheContext pointer -> phone-side context id (from /v1/nac/new).
static NSMutableDictionary<NSNumber *, NSNumber *> *gNacCtxMap = nil;
static pthread_mutex_t gNacLock = PTHREAD_MUTEX_INITIALIZER;

static NSInteger ARNacPhoneCtxFor(id self) {
    uintptr_t key = (uintptr_t)self;
    pthread_mutex_lock(&gNacLock);
    if (!gNacCtxMap) gNacCtxMap = [NSMutableDictionary new];
    NSNumber *have = gNacCtxMap[@(key)];
    pthread_mutex_unlock(&gNacLock);
    if (have) return have.integerValue;

    NSInteger status = -1;
    NSData *resp = ARHTTPPost([ARNacBaseURL() stringByAppendingString:@"/v1/nac/new"], nil, nil, &status);
    if (status != 200 || !resp) { ar_log(@"NAC new ctx failed status=%ld", (long)status); return -1; }
    id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
    NSNumber *ctx = [j isKindOfClass:[NSDictionary class]] ? j[@"ctx"] : nil;
    if (![ctx isKindOfClass:[NSNumber class]]) { ar_log(@"NAC new ctx: bad json"); return -1; }

    pthread_mutex_lock(&gNacLock);
    gNacCtxMap[@(key)] = ctx;
    pthread_mutex_unlock(&gNacLock);
    ar_log(@"NAC guest ctx %p -> phone ctx %@", self, ctx);
    return ctx.integerValue;
}

// data-kind: returns the phone's output NSData (nil on failure, *err set).
// bool-kind: returns nil, writes the phone's BOOL to *outBool.
static NSData *ARNacCall(id self, SEL sel, NSData *in, BOOL isBool, BOOL *outBool, NSError **err) {
    NSInteger ctx = ARNacPhoneCtxFor(self);
    if (ctx < 0) { if (err) *err = ARMakeNacError(@"no phone context"); return nil; }
    NSDictionary *h = @{ @"X-NAC-Ctx": [@(ctx) stringValue],
                         @"X-NAC-Sel": NSStringFromSelector(sel),
                         @"X-NAC-Kind": isBool ? @"bool" : @"data" };
    NSInteger status = -1;
    NSData *resp = ARHTTPPost([ARNacBaseURL() stringByAppendingString:@"/v1/nac/call"], h, in, &status);
    if (isBool) {
        if (status == 200 && resp) {
            id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
            if ([j isKindOfClass:[NSDictionary class]]) { if (outBool) *outBool = [j[@"value"] boolValue]; return nil; }
        }
        if (outBool) *outBool = NO;
        if (err) *err = ARMakeNacError(@"nac bool failed");
        return nil;
    }
    if (status == 200 && resp.length) return resp;
    if (err) *err = ARMakeNacError(@"nac data failed");
    return nil;
}

// A small runtime table: the NAC selectors are obfuscated and discovered at
// install time, so one generic IMP per return kind dispatches on _cmd.
#define AR_NAC_MAX 8
static SEL gNacSel[AR_NAC_MAX];
static IMP gNacOrig[AR_NAC_MAX];
static int gNacCount = 0;
static IMP ARNacOrigFor(SEL sel) {
    for (int i = 0; i < gNacCount; i++) if (gNacSel[i] == sel) return gNacOrig[i];
    return NULL;
}

static id hooked_nac_data(id self, SEL _cmd, id arg, NSError **err) {
    @try {
        if ([arg isKindOfClass:[NSData class]]) {
            NSData *out = ARNacCall(self, _cmd, arg, NO, NULL, err);
            if (out) {
                ar_log(@"NAC %@ in=%lu B -> out=%lu B", NSStringFromSelector(_cmd),
                       (unsigned long)[(NSData *)arg length], (unsigned long)out.length);
                return out;
            }
        }
    } @catch (__unused NSException *e) {}
    IMP o = ARNacOrigFor(_cmd);
    return o ? ((id (*)(id, SEL, id, NSError **))o)(self, _cmd, arg, err) : nil;
}

static BOOL hooked_nac_bool(id self, SEL _cmd, id arg, NSError **err) {
    @try {
        if ([arg isKindOfClass:[NSData class]]) {
            BOOL v = NO;
            NSError *e2 = nil;
            ARNacCall(self, _cmd, arg, YES, &v, &e2);
            if (!e2) {
                ar_log(@"NAC %@ (bool) -> %d", NSStringFromSelector(_cmd), (int)v);
                return v;
            }
            if (err) *err = e2;
        }
    } @catch (__unused NSException *e) {}
    IMP o = ARNacOrigFor(_cmd);
    return o ? ((BOOL (*)(id, SEL, id, NSError **))o)(self, _cmd, arg, err) : NO;
}

// Strong attestation: read the live _signingDataHash from the AKAttestationRequestData,
// have the phone SEP sign it (POST /v1/baa/sign), and set baaSignature/baaCert on the
// AKBAAAttestationData the builder returned, so the request carries a genuine Apple
// Basic Attestation. Mirrors deploy/fp_sap_bridge.py's buyProduct injection.
static BOOL ARInjectPhoneBAA(id attestation, id reqData) {
    @try {
        if (!attestation || !reqData) return NO;
        SEL setSig = sel_registerName("setBaaSignature:");
        if (![attestation respondsToSelector:setSig]) return NO;
        @try {
            if ([attestation respondsToSelector:@selector(baaSignature)] &&
                [attestation valueForKey:@"baaSignature"]) { ar_log(@"BAA inject: already set, skip"); return NO; }
        } @catch (__unused NSException *e) {}

        Ivar iv = class_getInstanceVariable(object_getClass(reqData), "_signingDataHash");
        if (!iv) {
            Class c = NSClassFromString(@"AKAttestationRequestData");
            if (c) iv = class_getInstanceVariable(c, "_signingDataHash");
        }
        if (!iv) { ar_log(@"BAA inject: no _signingDataHash ivar on %@", ARDescribeObj(reqData)); return NO; }
        id hashData = object_getIvar(reqData, iv);
        if (![hashData isKindOfClass:[NSData class]] || [(NSData *)hashData length] == 0) {
            ar_log(@"BAA inject: no signing hash"); return NO;
        }

        NSInteger status = -1;
        NSData *resp = ARHTTPPost([ARBaaBaseURL() stringByAppendingString:@"/v1/baa/sign"],
                                  nil, hashData, &status);
        if (status != 200 || !resp) { ar_log(@"BAA inject: sign failed status=%ld", (long)status); return NO; }
        id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
        if (![j isKindOfClass:[NSDictionary class]] || ![j[@"ok"] boolValue]) {
            ar_log(@"BAA inject: bridge error %@", ARDescribeObj(j)); return NO;
        }
        NSString *sig = j[@"sig"], *cert = j[@"cert"];
        if (![sig isKindOfClass:[NSString class]] || sig.length == 0) { ar_log(@"BAA inject: no signature"); return NO; }
        // Both fields are consumed as NSString (the serializer sends -characterAtIndex:).
        ((void (*)(id, SEL, id))objc_msgSend)(attestation, setSig, sig);
        SEL setCert = sel_registerName("setBaaCert:");
        if ([cert isKindOfClass:[NSString class]] && cert.length && [attestation respondsToSelector:setCert])
            ((void (*)(id, SEL, id))objc_msgSend)(attestation, setCert, cert);
        ar_log(@"BAA inject: set baaSignature(%lu)+baaCert(%lu) from phone SEP",
               (unsigned long)sig.length, (unsigned long)(cert.length));
        return YES;
    } @catch (__unused NSException *e) { ar_log(@"BAA inject: exception"); return NO; }
}

// Prefer classic Absinthe/anisette over SEP strong-DI BAA on the VM guest.
// Pref key disableStrongDeviceIdentity; default YES when absent.
static BOOL ARDisableStrongDI(void) {
    static BOOL loaded = NO;
    static BOOL disable = YES;
    if (!loaded) {
        NSDictionary *cfg = ARConfigDict();
        id v = cfg[@"disableStrongDeviceIdentity"];
        if (v) disable = [v boolValue];
        loaded = YES;
    }
    return disable;
}

#pragma mark - Mescal / FairPlay SAP over HTTP

// The App Store "Get" / buyProduct path needs a FairPlay SAP (Mescal) session
// the store accepts. The guest's fairplayd has no FairPlay SEP identity, so
// -[AMSMescalFairPlay exchangeData:/signData:/…] build buffers the store refuses
// (signSapSetup answers "Error"). The resident Frida bridge (deploy/fp_sap_bridge.py)
// forwarded each AMSMescalFairPlay operation to the real phone's accountsd, whose
// SEP does the SAP work. Here we do the same over plain HTTP against
// deploy/mescal_http_bridge.py, so the guest needs no Frida: one phone SAP session
// is opened per guest AMSMescalFairPlay instance (at init), and every
// exchange/sign/prime/verify/complete is relayed to it. Opt-in: mescalRelay pref.
static BOOL ARMescalRelay(void) {
    static BOOL loaded = NO, on = NO;
    if (!loaded) { on = [ARConfigDict()[@"mescalRelay"] boolValue]; loaded = YES; }
    return on;
}

// logBuyProduct: observe the buyProduct server reply (HTTP status + parsed body:
// dialog / failureType / customerMessage / songList / download-queue-item-count)
// so we can read the store's verdict on the Get/download. Observe-only. Opt-in.
static BOOL ARLogBuyProduct(void) {
    static BOOL loaded = NO, on = NO;
    if (!loaded) { on = [ARConfigDict()[@"logBuyProduct"] boolValue]; loaded = YES; }
    return on;
}

// Store-client processes only — the buyProduct observer wraps AMSURLSession
// completions, which is unsafe in the fragile daemons (accountsd/amsaccountsd/
// fairplayd), as fp_sap_bridge.py also restricted it.
static BOOL ARIsStoreClient(void) {
    const char *n = getprogname() ?: "";
    return strstr(n, "appstored") || strstr(n, "itunesstored") || strstr(n, "storedownloadd");
}

// The foreground App Store UI app (com.apple.AppStore, progname "AppStore").
// Note the capital S: this does NOT match the daemon "appstored" (lowercase).
// Only this process can present the authorization password sheet; the daemons
// (appstored) are UI-less and fail to present it (AMS error 10 in-process / 5
// remote). We relay the dialog here for presentation.
static BOOL ARIsAppStoreUI(void) {
    const char *n = getprogname() ?: "";
    return strstr(n, "AppStore") != NULL;
}

// The AMS accounts daemon builds the store auth body (auth/v1/native) and reads
// device identity (serial/guid) via MobileGestalt from its OWN binary stub, so
// the MG fishhook + AMSDevice swizzle DO take effect here (unlike shared-cache
// internal calls). Identity hooks only; NOT the buyProduct completion observer
// (unsafe in this fragile daemon, per the note above).
static BOOL ARIsAccountDaemon(void) {
    const char *n = getprogname() ?: "";
    return strstr(n, "amsaccountsd") != NULL || strstr(n, "itunescloudd") != NULL;
}

// authDialog: present the kind=authorization password sheet by relaying it from
// appstored (where buyProduct runs but cannot present) to the App Store UI app
// (which can). Opt-in; the tunnel script sets it true alongside MESCAL=on.
static BOOL ARAuthDialogRelay(void) {
    static BOOL loaded = NO, on = NO;
    if (!loaded) { on = [ARConfigDict()[@"authDialog"] boolValue]; loaded = YES; }
    return on;
}

// mescalBridgeURL pref, else the anisette host with port 6975.
static NSString *gMescalBaseURL = nil;
static NSString *ARMescalBaseURL(void) {
    if (gMescalBaseURL) return gMescalBaseURL;
    NSString *url = ARConfigDict()[@"mescalBridgeURL"];
    if (url.length == 0) {
        NSURL *b = [NSURL URLWithString:ARBridgeBaseURL()];
        url = [NSString stringWithFormat:@"%@://%@:6975", b.scheme ?: @"http", b.host ?: @"127.0.0.1"];
    }
    gMescalBaseURL = [url copy];
    return gMescalBaseURL;
}

static NSError *ARMakeMescalError(NSString *msg) {
    return [NSError errorWithDomain:@"AnisetteRemoteMescal" code:-1
                           userInfo:@{NSLocalizedDescriptionKey: msg ?: @"mescal"}];
}

// Guest AMSMescalFairPlay pointer -> phone-side SAP session id (from /v1/mescal/open).
static NSMutableDictionary<NSNumber *, NSNumber *> *gMescalMap = nil;
static pthread_mutex_t gMescalLock = PTHREAD_MUTEX_INITIALIZER;

static NSInteger ARMescalSidForExisting(id obj) {
    uintptr_t key = (uintptr_t)obj;
    pthread_mutex_lock(&gMescalLock);
    NSNumber *v = gMescalMap ? gMescalMap[@(key)] : nil;
    pthread_mutex_unlock(&gMescalLock);
    return v ? v.integerValue : -1;
}

// Open a phone SAP session for this guest object and remember the mapping.
static NSInteger ARMescalOpen(id obj, long mtype) {
    NSDictionary *h = @{ @"X-Mescal-Type": [@(mtype) stringValue] };
    NSInteger status = -1;
    NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/mescal/open"],
                              h, nil, &status);
    if (status != 200 || !resp) { ar_log(@"mescal open failed status=%ld", (long)status); return -1; }
    id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
    if (![j isKindOfClass:[NSDictionary class]] || ![j[@"ok"] boolValue]) {
        ar_log(@"mescal open rejected: %@", ARDescribeObj(j)); return -1;
    }
    NSNumber *sid = j[@"id"];
    if (![sid isKindOfClass:[NSNumber class]]) { ar_log(@"mescal open: bad id"); return -1; }
    uintptr_t key = (uintptr_t)obj;
    pthread_mutex_lock(&gMescalLock);
    if (!gMescalMap) gMescalMap = [NSMutableDictionary new];
    gMescalMap[@(key)] = sid;
    pthread_mutex_unlock(&gMescalLock);
    ar_log(@"mescal open type=%ld -> phone session %@ (obj %p)", mtype, sid, obj);
    return sid.integerValue;
}

// init hooks. AMSMescalFairPlay init is init-family (+1 return); under ARC we
// pass the raw pointer straight through (void* IMP) so no retain/release is
// inserted around the ownership-transferring result.
static void *(*orig_mescalInit2)(id, SEL, long, NSError **) = NULL;       // initWithMescalType:error:
static void *(*orig_mescalInit3)(id, SEL, long, id, NSError **) = NULL;   // initWithMescalType:logKey:error:

static void *hooked_mescalInit2(id self, SEL _cmd, long mtype, NSError **err) {
    void *r = orig_mescalInit2 ? orig_mescalInit2(self, _cmd, mtype, err) : NULL;
    if (r) { @try { __unsafe_unretained id obj = (__bridge id)r;
                    if (ARMescalSidForExisting(obj) < 0) ARMescalOpen(obj, mtype);
             } @catch (__unused NSException *e) {} }
    return r;
}
static void *hooked_mescalInit3(id self, SEL _cmd, long mtype, id logKey, NSError **err) {
    void *r = orig_mescalInit3 ? orig_mescalInit3(self, _cmd, mtype, logKey, err) : NULL;
    if (r) { @try { __unsafe_unretained id obj = (__bridge id)r;
                    if (ARMescalSidForExisting(obj) < 0) ARMescalOpen(obj, mtype);
             } @catch (__unused NSException *e) {} }
    return r;
}

// data ops: exchangeData:error: / signData:error: / primingSignatureForData:error:
// One generic IMP; the op name + original IMP are looked up by selector.
#define AR_MESCAL_MAX 4
static SEL gMescalSel[AR_MESCAL_MAX];
static const char *gMescalOp[AR_MESCAL_MAX];
static IMP gMescalOrig[AR_MESCAL_MAX];
static int gMescalCount = 0;
static IMP ARMescalOrigAndOp(SEL sel, const char **op) {
    for (int i = 0; i < gMescalCount; i++)
        if (gMescalSel[i] == sel) { if (op) *op = gMescalOp[i]; return gMescalOrig[i]; }
    if (op) *op = NULL;
    return NULL;
}

static id hooked_mescal_data(id self, SEL _cmd, id arg, NSError **err) {
    const char *op = NULL;
    IMP orig = ARMescalOrigAndOp(_cmd, &op);
    @try {
        NSInteger sid = ARMescalSidForExisting(self);
        if (sid >= 0 && op && [arg isKindOfClass:[NSData class]]) {
            NSDictionary *h = @{ @"X-Mescal-Sid": [@(sid) stringValue] };
            NSString *url = [ARMescalBaseURL() stringByAppendingFormat:@"/v1/mescal/%s", op];
            NSInteger status = -1;
            NSData *resp = ARHTTPPost(url, h, arg, &status);
            if (status == 200) {
                ar_log(@"mescal %s in=%lu B -> out=%lu B", op,
                       (unsigned long)[(NSData *)arg length], (unsigned long)resp.length);
                return resp ?: [NSData data];     // empty is legitimate on the last leg
            }
            ar_log(@"mescal %s FAILED status=%ld", op, (long)status);
            if (err) *err = ARMakeMescalError(@"mescal data op failed");
            return nil;   // session is mapped: do not fall back to the local (refused) SEP
        }
    } @catch (__unused NSException *e) {}
    return orig ? ((id (*)(id, SEL, id, NSError **))orig)(self, _cmd, arg, err) : nil;
}

static BOOL (*orig_mescalVerify)(id, SEL, id, id, NSError **) = NULL;
static BOOL hooked_mescalVerify(id self, SEL _cmd, id sig, id data, NSError **err) {
    @try {
        NSInteger sid = ARMescalSidForExisting(self);
        if (sid >= 0 && [sig isKindOfClass:[NSData class]]) {
            NSString *sigB64 = [(NSData *)sig base64EncodedStringWithOptions:0];
            NSData *body = [data isKindOfClass:[NSData class]] ? data : [NSData data];
            NSDictionary *h = @{ @"X-Mescal-Sid": [@(sid) stringValue], @"X-Mescal-Sig": sigB64 ?: @"" };
            NSInteger status = -1;
            NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/mescal/verify"],
                                      h, body, &status);
            if (status == 200 && resp) {
                id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
                if ([j isKindOfClass:[NSDictionary class]]) {
                    BOOL ok = [j[@"ok"] boolValue];
                    ar_log(@"mescal verify sig=%lu data=%lu -> %d",
                           (unsigned long)[(NSData *)sig length], (unsigned long)body.length, (int)ok);
                    return ok;
                }
            }
            if (err) *err = ARMakeMescalError(@"mescal verify failed");
            return NO;
        }
    } @catch (__unused NSException *e) {}
    return orig_mescalVerify ? orig_mescalVerify(self, _cmd, sig, data, err) : NO;
}

static BOOL (*orig_mescalVerifyPrime)(id, SEL, id, NSError **) = NULL;
static BOOL hooked_mescalVerifyPrime(id self, SEL _cmd, id sig, NSError **err) {
    @try {
        NSInteger sid = ARMescalSidForExisting(self);
        if (sid >= 0 && [sig isKindOfClass:[NSData class]]) {
            NSDictionary *h = @{ @"X-Mescal-Sid": [@(sid) stringValue] };
            NSInteger status = -1;
            NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/mescal/verifyPrime"],
                                      h, sig, &status);
            if (status == 200 && resp) {
                id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
                if ([j isKindOfClass:[NSDictionary class]]) {
                    BOOL ok = [j[@"ok"] boolValue];
                    ar_log(@"mescal verifyPrime sig=%lu -> %d", (unsigned long)[(NSData *)sig length], (int)ok);
                    return ok;
                }
            }
            if (err) *err = ARMakeMescalError(@"mescal verifyPrime failed");
            return NO;
        }
    } @catch (__unused NSException *e) {}
    return orig_mescalVerifyPrime ? orig_mescalVerifyPrime(self, _cmd, sig, err) : NO;
}

static BOOL (*orig_mescalIsComplete)(id, SEL) = NULL;
static BOOL hooked_mescalIsComplete(id self, SEL _cmd) {
    @try {
        NSInteger sid = ARMescalSidForExisting(self);
        if (sid >= 0) {
            NSDictionary *h = @{ @"X-Mescal-Sid": [@(sid) stringValue] };
            NSInteger status = -1;
            NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/mescal/complete"],
                                      h, nil, &status);
            if (status == 200 && resp) {
                id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
                if ([j isKindOfClass:[NSDictionary class]]) {
                    BOOL c = [j[@"complete"] boolValue];
                    ar_log(@"mescal isComplete -> %d", (int)c);
                    return c;
                }
            }
        }
    } @catch (__unused NSException *e) {}
    return orig_mescalIsComplete ? orig_mescalIsComplete(self, _cmd) : NO;
}

// dealloc: drop the phone session. __unsafe_unretained self so ARC never
// retains/releases an object that is being deallocated.
static void (*orig_mescalDealloc)(id, SEL) = NULL;
static void hooked_mescalDealloc(__unsafe_unretained id self, SEL _cmd) {
    @try {
        uintptr_t key = (uintptr_t)self;
        NSNumber *v = nil;
        pthread_mutex_lock(&gMescalLock);
        if (gMescalMap) { v = gMescalMap[@(key)]; if (v) [gMescalMap removeObjectForKey:@(key)]; }
        pthread_mutex_unlock(&gMescalLock);
        if (v) {
            NSDictionary *h = @{ @"X-Mescal-Sid": [v stringValue] };
            NSInteger status = -1;
            ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/mescal/teardown"], h, nil, &status);
            ar_log(@"mescal teardown phone session %@", v);
        }
    } @catch (__unused NSException *e) {}
    if (orig_mescalDealloc) orig_mescalDealloc(self, _cmd);
}

// Hook the asynchronous AuthKit completion methods on the controller / signing
// controller (attestationDataForRequest(Data):completion:, fetchPeer…,
// fetchSignedDeviceInfoHeadersWithCompletion:, signingHeadersForRequest:…,
// absintheSignatureForData:…). Off by default: on iOS 27.2 the completion these
// deliver is an NSXPC reply block whose invoke cannot be called the way
// ARBlockInvoke does it, and akd/Preferences die with a code-signing Invalid
// Page (jump to PC=0 in __hooked_attestReqDataCompletion_block_invoke, on the
// com.apple.NSXPCConnection anisette reply queue). The synchronous
// attestationDataForRequestData:error: hook and the BAA/anisette overlay carry
// the mint without them. Pref key hookAsyncCompletions; set YES to experiment.
static BOOL ARHookAsyncCompletions(void) {
    static BOOL loaded = NO;
    static BOOL on = NO;
    if (!loaded) {
        on = [ARConfigDict()[@"hookAsyncCompletions"] boolValue];
        loaded = YES;
    }
    return on;
}

static BOOL ARIsHeavyProcess(void) {
    const char *name = getprogname() ?: "";
    if (strstr(name, "akd")) return YES;
    if (strstr(name, "accountsd")) return YES;
    if (strstr(name, "Preferences")) return YES;
    if (strstr(name, "AuthKit")) return YES;
    return NO;
}

static ARSnapshot *ARParseMintJSON(NSData *data) {
    NSError *err = nil;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
    if (![obj isKindOfClass:[NSDictionary class]]) {
        ar_log(@"mint JSON parse fail: %@", err);
        return nil;
    }
    NSDictionary *d = obj;
    if (d[@"ok"] && [d[@"ok"] isEqual:@NO]) {
        ar_log(@"mint error payload: %@", d[@"error"]);
        return nil;
    }
    NSString *md = d[@"X-Apple-I-MD"];
    NSString *mdM = d[@"X-Apple-I-MD-M"];
    if (md.length == 0 || mdM.length == 0) {
        ar_log(@"mint missing MD/MD-M keys: %@", d.allKeys);
        return nil;
    }
    ARSnapshot *s = [ARSnapshot new];
    s.md = md;
    s.mdM = mdM;
    s.mdLu = d[@"X-Apple-I-MD-LU"] ?: @"";
    s.mdRinfo = d[@"X-Apple-I-MD-RINFO"] ?: @"17106176";
    s.clientInfo = d[@"X-MMe-Client-Info"] ?: @"";
    s.deviceId = d[@"X-Mme-Device-Id"] ?: @"";
    s.clientTime = d[@"X-Apple-I-Client-Time"] ?: @"";
    s.serialNumber = d[@"serialNumber"] ?: @"0";
    s.localUserUUID = d[@"localUserUUID"];
    s.fetchedAt = [NSDate date];
    return s;
}

static ARSnapshot *ARFetchMint(BOOL forceFresh) {
    NSString *base = ARBridgeBaseURL();
    NSString *path = forceFresh ? @"/v1/get_headers?fresh=1" : @"/v1/get_headers";
    NSURL *url = [NSURL URLWithString:[base stringByAppendingString:path]];
    if (!url) {
        ar_log(@"bad bridge URL: %@", base);
        return nil;
    }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"GET";
    req.timeoutInterval = 60;
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
    if (gBearer.length) {
        [req setValue:[@"Bearer " stringByAppendingString:gBearer]
    forHTTPHeaderField:@"Authorization"];
    }

    __block NSData *body = nil;
    __block NSHTTPURLResponse *http = nil;
    __block NSError *err = nil;

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSURLSessionDataTask *task =
        [[NSURLSession sharedSession] dataTaskWithRequest:req
                                        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *e) {
                                            body = data;
                                            http = (NSHTTPURLResponse *)resp;
                                            err = e;
                                            dispatch_semaphore_signal(sem);
                                        }];
    [task resume];
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);

    if (err || http.statusCode < 200 || http.statusCode >= 300 || body.length == 0) {
        ar_log(@"mint HTTP fail status=%ld err=%@ body=%@",
               (long)http.statusCode, err,
               [[NSString alloc] initWithData:body ?: [NSData data] encoding:NSUTF8StringEncoding]);
        return nil;
    }
    ARSnapshot *s = ARParseMintJSON(body);
    if (s) {
        ar_log(@"mint OK MD-M=%@… DeviceId=%@ ClientInfo=%@",
               s.mdM.length > 12 ? [s.mdM substringToIndex:12] : s.mdM,
               s.deviceId,
               s.clientInfo.length > 48 ? [s.clientInfo substringToIndex:48] : s.clientInfo);
    }
    return s;
}

static ARSnapshot *ARCurrentSnapshot(BOOL preferFresh) {
    pthread_mutex_lock(&gLock);
    ARSnapshot *cached = gSnapshot;
    BOOL expired = YES;
    if (cached.fetchedAt) {
        expired = ([[NSDate date] timeIntervalSinceDate:cached.fetchedAt] > SNAPSHOT_TTL_SEC);
    }
    BOOL needFetch = (cached == nil) || preferFresh || expired;
    pthread_mutex_unlock(&gLock);

    if (!needFetch) return cached;

    if (!ARIsHeavyProcess() && cached != nil) {
        return cached;
    }

    ARSnapshot *fresh = ARFetchMint(preferFresh || expired || cached == nil);
    if (!fresh) return cached;

    pthread_mutex_lock(&gLock);
    gSnapshot = fresh;
    pthread_mutex_unlock(&gLock);
    return fresh;
}

#pragma mark - Apply helpers

static void ARApplyAnisetteIvars(id anisetteData, ARSnapshot *s) {
    if (!anisetteData || !s) return;
    @try {
        if (s.mdM.length) [anisetteData setValue:s.mdM forKey:@"machineID"];
    } @catch (__unused NSException *e) {}
    @try {
        if (s.md.length) [anisetteData setValue:s.md forKey:@"oneTimePassword"];
    } @catch (__unused NSException *e) {}
    @try {
        if (s.mdRinfo.length) {
            [anisetteData setValue:@([s.mdRinfo longLongValue]) forKey:@"routingInfo"];
        }
    } @catch (__unused NSException *e) {}
}

// Build AKAnisetteData purely from remote mint — VM has no usable local ADI.
static id ARMakeAnisetteData(ARSnapshot *s) {
    if (!s.mdM.length || !s.md.length) return nil;
    Class cls = NSClassFromString(@"AKAnisetteData");
    if (!cls) {
        ar_log(@"AKAnisetteData class missing");
        return nil;
    }
    id data = [[cls alloc] init];
    if (!data) {
        ar_log(@"AKAnisetteData alloc/init failed");
        return nil;
    }
    ARApplyAnisetteIvars(data, s);
    return data;
}

typedef void (^ARAnisetteCompletion)(id data, NSError *error);
typedef void (^ARErrOnlyCompletion)(NSError *error);

static NSDictionary *ARHeaderDictionary(ARSnapshot *s) {
    if (!s) return @{};
    NSMutableDictionary *h = [NSMutableDictionary dictionary];
    if (s.md.length) h[@"X-Apple-I-MD"] = s.md;
    if (s.mdM.length) h[@"X-Apple-I-MD-M"] = s.mdM;
    if (s.mdLu.length) h[@"X-Apple-I-MD-LU"] = s.mdLu;
    if (s.mdRinfo.length) h[@"X-Apple-I-MD-RINFO"] = s.mdRinfo;
    if (s.clientInfo.length) h[@"X-MMe-Client-Info"] = s.clientInfo;
    if (s.deviceId.length) h[@"X-Mme-Device-Id"] = s.deviceId;
    if (s.clientTime.length) h[@"X-Apple-I-Client-Time"] = s.clientTime;
    return h;
}

#pragma mark - IMP swizzle

#pragma mark - Push token relay (GrandSlam ptkn)

// GrandSlam GsService2/postdata rejects the VM with "Push token is invalid": the VM's apsd
// has no APNs token, so akd sets `noptkn` and -[APSConnection publicToken] returns nil.
// We relay the real phone's base APNs push token (read live from its apsd keychain by
// deploy/push_token_bridge.py) and return it from publicToken, so akd builds the cpd with
// ptkn=<phone> and GrandSlam authenticates (verified: 401 -> 200, no challenge-push).
// Gated by the `pushRelay` config flag.
static NSString *gPushBaseURL = nil;
static NSString *ARPushBaseURL(void) {
    if (gPushBaseURL) return gPushBaseURL;
    NSString *url = ARConfigDict()[@"pushBridgeURL"];
    if (url.length == 0) {
        NSURL *b = [NSURL URLWithString:ARBridgeBaseURL()];
        url = [NSString stringWithFormat:@"%@://%@:6978", b.scheme ?: @"http", b.host ?: @"127.0.0.1"];
    }
    gPushBaseURL = [url copy];
    return gPushBaseURL;
}

static BOOL ARPushRelay(void) {
    static BOOL on = NO, loaded = NO;
    if (!loaded) { on = [ARConfigDict()[@"pushRelay"] boolValue]; loaded = YES; }
    return on;
}

static NSData *gPushToken = nil;
static NSTimeInterval gPushTokenAt = 0;
static NSData *ARFetchPushToken(void) {
    @synchronized (@"ARPushTok") {
        NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
        if (gPushToken.length && (now - gPushTokenAt) < 300) return gPushToken;     // 5-min cache
        if (gPushTokenAt > 0 && (now - gPushTokenAt) < 2) return gPushToken;         // rate-limit misses
        gPushTokenAt = now;
        NSInteger status = 0;
        NSData *resp = ARHTTPGet([ARPushBaseURL() stringByAppendingString:@"/v1/push/token"], &status);
        if (status == 200 && resp.length) {
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
            NSString *hex = [j isKindOfClass:[NSDictionary class]] ? j[@"token"] : nil;
            if (hex.length >= 2) {
                NSMutableData *d = [NSMutableData dataWithCapacity:hex.length / 2];
                for (NSUInteger i = 0; i + 1 < hex.length; i += 2) {
                    unsigned v = 0; sscanf([[hex substringWithRange:NSMakeRange(i, 2)] UTF8String], "%x", &v);
                    UInt8 b = (UInt8)v; [d appendBytes:&b length:1];
                }
                if (d.length) { gPushToken = [d copy]; ar_log(@"PUSHTOKEN fetched %lu bytes", (unsigned long)d.length); }
            }
        } else {
            ar_log(@"PUSHTOKEN fetch failed status=%ld len=%lu", (long)status, (unsigned long)resp.length);
        }
        return gPushToken;
    }
}

static NSData *(*orig_publicToken)(id, SEL) = NULL;
static NSData *hooked_publicToken(id self, SEL _cmd) {
    NSData *orig = orig_publicToken ? orig_publicToken(self, _cmd) : nil;
    if ([orig isKindOfClass:[NSData class]] && [orig length]) return orig;  // device already has one
    if (!ARPushRelay()) return orig;
    NSData *tok = ARFetchPushToken();
    if (tok.length) return tok;
    return orig;
}

#pragma mark - MacAppStore dt:1 store pivot

// Present the store flow as the Mac App Store (dt:1) rather than an iPhone: MacAppStore UA,
// fairPlayDeviceType "dt:1", 12-hex store GUID. Apple then returns buyProduct HTTP 200 with a
// PLAINTEXT universal .ipa (dp=0, no FairPlay transport). See tiann/iauth. Gated by `dt1Store`,
// mutually exclusive with buySpoof16.
static BOOL ARDt1Store(void) {
    static BOOL on = NO, loaded = NO;
    if (!loaded) { on = [ARConfigDict()[@"dt1Store"] boolValue]; loaded = YES; }
    return on;
}
static NSString *gStoreGuid12 = nil;
static NSString *ARStoreGuid12(NSString *seedDeviceId) {
    if (gStoreGuid12.length) return gStoreGuid12;
    NSString *cfg = ARConfigDict()[@"storeGuid12"];
    if (cfg.length >= 12) { gStoreGuid12 = [[cfg substringToIndex:12] uppercaseString]; return gStoreGuid12; }
    NSMutableString *hex = [NSMutableString string];
    for (NSUInteger i = 0; i < seedDeviceId.length && hex.length < 12; i++) {
        unichar c = [seedDeviceId characterAtIndex:i];
        if ((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')) [hex appendFormat:@"%C", c];
    }
    while (hex.length < 12) [hex appendString:@"0"];
    gStoreGuid12 = [[hex substringToIndex:12] uppercaseString];
    return gStoreGuid12;
}
static NSString *(*orig_fp_devtype)(id, SEL) = NULL;
static NSString *hooked_fp_devtype(id self, SEL _cmd) {
    if (ARDt1Store()) return @"dt:1";
    return orig_fp_devtype ? orig_fp_devtype(self, _cmd) : nil;
}
static NSString *(*orig_ss_fp_devtype)(id, SEL) = NULL;
static NSString *hooked_ss_fp_devtype(id self, SEL _cmd) {
    if (ARDt1Store()) return @"dt:1";
    return orig_ss_fp_devtype ? orig_ss_fp_devtype(self, _cmd) : nil;
}

static NSMutableSet<NSString *> *ARSwizzledKeys(void) {
    static NSMutableSet *set;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ set = [NSMutableSet new]; });
    return set;
}

static BOOL ARReplaceInstanceMethod(Class cls, SEL sel, IMP newImp, IMP *outOrig) {
    NSString *key = [NSString stringWithFormat:@"%@|%@", NSStringFromClass(cls), NSStringFromSelector(sel)];
    if ([ARSwizzledKeys() containsObject:key]) return NO;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        ar_log(@"method missing -[%@ %@]", NSStringFromClass(cls), NSStringFromSelector(sel));
        return NO;
    }
    IMP prev = method_setImplementation(m, newImp);
    if (outOrig) *outOrig = prev;
    [ARSwizzledKeys() addObject:key];
    ar_log(@"hooked -[%@ %@]", NSStringFromClass(cls), NSStringFromSelector(sel));
    return YES;
}

// Class-method variant (for +[NSPropertyListSerialization …]).
static BOOL ARReplaceClassMethod(Class cls, SEL sel, IMP newImp, IMP *outOrig) {
    NSString *key = [NSString stringWithFormat:@"+%@|%@", NSStringFromClass(cls), NSStringFromSelector(sel)];
    if ([ARSwizzledKeys() containsObject:key]) return NO;
    Method m = class_getClassMethod(cls, sel);
    if (!m) {
        ar_log(@"class method missing +[%@ %@]", NSStringFromClass(cls), NSStringFromSelector(sel));
        return NO;
    }
    IMP prev = method_setImplementation(m, newImp);
    if (outOrig) *outOrig = prev;
    [ARSwizzledKeys() addObject:key];
    ar_log(@"hooked +[%@ %@]", NSStringFromClass(cls), NSStringFromSelector(sel));
    return YES;
}

static id (*orig_anisetteDataWithError)(id, SEL, NSError **) = NULL;
static id (*orig_anisetteDataForURLRequestError)(id, SEL, id, NSError **) = NULL;
static id (*orig_fetchAnisetteError)(id, SEL, BOOL, NSError **) = NULL;
static id (*orig_fetchAnisetteErrorInternal)(id, SEL, BOOL, NSError **) = NULL;
static void (*orig_anisetteDataWithCompletion)(id, SEL, id) = NULL;
static void (*orig_anisetteDataForURLRequestCompletion)(id, SEL, id, id) = NULL;
static void (*orig_fetchAnisetteCompletion)(id, SEL, BOOL, id) = NULL;
static void (*orig_fetchAnisetteCompletionInternal)(id, SEL, BOOL, id) = NULL;
static void (*orig_provisionWithCompletion)(id, SEL, id) = NULL;
// AKNativeAnisetteService: the engine akd actually uses on this VM. The
// AKAnisetteProvisioningController hooked above is a facade; akd routes
// AKAnisetteProvisioningService → _nativeAnisetteService → local ADI, which
// fails on the guest (AKUnderlyingADIErrors -45017). Serve the remote snapshot
// here so the local ADI is never consulted. (Mirrors deploy/agent-src/agent.js.)
static id (*orig_nasTqRoutingLastKnown)(id, SEL, NSError **) = NULL;
static id (*orig_nasTqForDSID)(id, SEL, id, NSError **) = NULL;
static void (*orig_nasFetchCompletion)(id, SEL, BOOL, id) = NULL;
static void (*orig_nasLegacyForDSID)(id, SEL, id, id) = NULL;
static BOOL (*orig_nasExemptVMBAA)(id, SEL) = NULL;
static NSString *(*orig_uniqueDeviceIdentifier)(id, SEL) = NULL;
static NSString *(*orig_serverFriendlyDescription)(id, SEL) = NULL;
static NSString *(*orig_localUserUUID)(id, SEL) = NULL;
static NSString *(*orig_serialNumber)(id, SEL) = NULL;
static void (*orig_ak_addAnisetteHeaders)(id, SEL) = NULL;
static void (*orig_ak_addClientInfoHeader)(id, SEL) = NULL;
static void (*orig_ak_addDeviceUDIDHeader)(id, SEL) = NULL;
static void (*orig_ak_addLocalUserUUIDHashHeader)(id, SEL) = NULL;
static void (*orig_ak_addDeviceModel)(id, SEL) = NULL;
static void (*orig_ak_addDeviceSerialNumberHeader)(id, SEL) = NULL;
static void (*orig_aa_addClientInfoHeaders)(id, SEL) = NULL;

// AuthKit BAA / Absinthe (separate from middleware IDS NAC validation-data).
static void (*orig_signingHeadersForRequest)(id, SEL, id, id) = NULL;
static void (*orig_absintheSignatureForData)(id, SEL, id, id) = NULL;
static void (*orig_signCtrlAttestation)(id, SEL, id, id) = NULL;
static void (*orig_attestReqCompletion)(id, SEL, id, id) = NULL;
static void (*orig_attestReqDataCompletion)(id, SEL, id, id) = NULL;
static id (*orig_attestReqDataError)(id, SEL, id, NSError **) = NULL;
static void (*orig_attestPeerCompletion)(id, SEL, id, id) = NULL;
static void (*orig_fetchSignedDeviceInfo)(id, SEL, id) = NULL;
static void (*orig_svcAttestDevice)(id, SEL, id, id, id) = NULL;
static void (*orig_svcAttestReqData)(id, SEL, id, id) = NULL;
static void (*orig_svcAbsintheSig)(id, SEL, id, id) = NULL;
static void (*orig_svcFetchSignedDI)(id, SEL, id) = NULL;
static void (*orig_baaUpdateFromAnisette)(id, SEL, id) = NULL;
static void (*orig_baaAddAnisetteHeaders)(id, SEL, id) = NULL;
static id (*orig_baaAllHeaders)(id, SEL) = NULL;
// allHeadersWithOptions: takes a scalar options bitmask, NOT an object. Typing
// it as `id` made ARC objc_retain() the argument on entry: harmless when akd
// passed 0 (objc_retain(nil) is a no-op), but during sign-in akd passes 7 and
// objc_retain(0x7) faults (SIGSEGV at 0x7 in hooked_baaAllHeadersOpts).
static id (*orig_baaAllHeadersOpts)(id, SEL, NSUInteger) = NULL;
static BOOL (*orig_isStrongDeviceIdentitySupported)(id, SEL) = NULL;
static void (*orig_shouldExcludeBAA)(id, SEL, id, id, id) = NULL;
static void (*orig_baaV1Headers)(id, SEL, id, id, id) = NULL;
static void (*orig_createBAASignature)(id, SEL, id, id) = NULL;
static void (*orig_ak_addAttestationDataHeaders)(id, SEL) = NULL;
// NSURLSession boundary: GSA sign-in (idmsa/gsa/appleid/setup.icloud) does not
// go through ak_addAnisetteHeaders, so the password-verification request would
// leave without the device/anisette headers and Apple returns "Verification
// Failed". Stamp them on the outgoing mutable request, as the Frida agent does
// (deploy/agent-src/agent.js injectSnapHdrs).
static id (*orig_dataTaskWithRequestCompletion)(id, SEL, id, id) = NULL;
static id (*orig_dataTaskWithRequest)(id, SEL, id) = NULL;
static id (*orig_uploadTaskFromDataCompletion)(id, SEL, id, id, id) = NULL;
// AKBAAAttestationData is serialized to other processes (appleaccountd) over
// XPC via encodeWithCoder:; fill its anisette fields at encode time too, or the
// client sees "incomplete Anisette info { M:(null), O:(null) }" and gets 401.
static void (*orig_baaEncodeWithCoder)(id, SEL, id) = NULL;

static NSString *ARDescribeObj(id obj) {
    if (!obj) return @"nil";
    @try {
        if ([obj isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = obj;
            NSMutableArray *keys = [NSMutableArray array];
            for (id k in d) {
                id v = d[k];
                NSUInteger len = 0;
                if ([v isKindOfClass:[NSString class]]) len = [(NSString *)v length];
                else if ([v isKindOfClass:[NSData class]]) len = [(NSData *)v length];
                [keys addObject:[NSString stringWithFormat:@"%@(%lu)", k, (unsigned long)len]];
            }
            return [keys componentsJoinedByString:@","];
        }
        if ([obj isKindOfClass:[NSError class]]) {
            NSError *e = obj;
            return [NSString stringWithFormat:@"err domain=%@ code=%ld %@",
                    e.domain, (long)e.code, e.localizedDescription ?: @""];
        }
        return NSStringFromClass([obj class]);
    } @catch (__unused NSException *ex) {
        return @"?";
    }
}

static void AROverlayBAAAttestation(id baa, ARSnapshot *s, const char *tag) {
    if (!baa || !s) return;
    id anisette = ARMakeAnisetteData(s);
    if (anisette) {
        @try {
            SEL updateSel = NSSelectorFromString(@"updateFromAnisetteData:");
            Class baaClass = NSClassFromString(@"AKBAAAttestationData");
            if (orig_baaUpdateFromAnisette && baaClass && [baa isKindOfClass:baaClass]) {
                // Call Apple's original implementation directly. -performSelector:
                // re-dispatches through the ObjC runtime into
                // hooked_baaUpdateFromAnisette (we hooked this very selector), whose
                // body calls this overlay again -> unbounded recursion -> stack
                // overflow (observed: akd SIGILL on the stack guard, depth 2740).
                orig_baaUpdateFromAnisette(baa, updateSel, anisette);
            } else if ([baa respondsToSelector:updateSel]) {
                // Only for objects whose updateFromAnisetteData: is NOT our hook.
                // Typed objc_msgSend (not -performSelector:, which warns about an
                // unknown-selector leak under ARC).
                ((void (*)(id, SEL, id))objc_msgSend)(baa, updateSel, anisette);
            }
        } @catch (__unused NSException *e) {}
    }
    @try {
        if (s.deviceId.length && [baa respondsToSelector:@selector(setSecureDeviceId:)]) {
            [baa setValue:s.deviceId forKey:@"secureDeviceId"];
        }
    } @catch (__unused NSException *e) {}
    @try {
        if (s.localUserUUID.length && [baa respondsToSelector:@selector(setLocalDeviceUserId:)]) {
            [baa setValue:s.localUserUUID forKey:@"localDeviceUserId"];
        }
    } @catch (__unused NSException *e) {}
    ar_log(@"%s: overlaid remote anisette into %@", tag, NSStringFromClass([baa class]));
}

static id ARRemoteOrOverlay(id local, ARSnapshot *s, const char *tag, NSError **error) {
    ar_log(@"%s: invoked local=%@ snapshot=%d", tag, local ? @"yes" : @"nil", s != nil);
    if (s.mdM.length) {
        if (local) {
            ARApplyAnisetteIvars(local, s);
            if (error) *error = nil;
            ar_log(@"%s: overlaid remote mint", tag);
            return local;
        }
        id made = ARMakeAnisetteData(s);
        if (made) {
            if (error) *error = nil;
            ar_log(@"%s: synthesized remote AKAnisetteData", tag);
            return made;
        }
    }
    return local;
}

static id hooked_anisetteDataWithError(id self, SEL _cmd, NSError **error) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    id data = orig_anisetteDataWithError ? orig_anisetteDataWithError(self, _cmd, error) : nil;
    return ARRemoteOrOverlay(data, s, "anisetteDataWithError", error);
}

static id hooked_anisetteDataForURLRequestError(id self, SEL _cmd, id request, NSError **error) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    id data = orig_anisetteDataForURLRequestError
                  ? orig_anisetteDataForURLRequestError(self, _cmd, request, error)
                  : nil;
    return ARRemoteOrOverlay(data, s, "anisetteDataForURLRequest:error", error);
}

static id hooked_fetchAnisetteError(id self, SEL _cmd, BOOL provision, NSError **error) {
    ARSnapshot *s = ARCurrentSnapshot(provision);
    if (s.mdM.length) {
        id made = ARMakeAnisetteData(s);
        if (made) {
            if (error) *error = nil;
            ar_log(@"fetchAnisetteDataAndProvisionIfNecessary:error: short-circuit remote");
            return made;
        }
    }
    id data = orig_fetchAnisetteError ? orig_fetchAnisetteError(self, _cmd, provision, error) : nil;
    return ARRemoteOrOverlay(data, s, "fetchAnisette...:error", error);
}

static id hooked_fetchAnisetteErrorInternal(id self, SEL _cmd, BOOL provision, NSError **error) {
    ARSnapshot *s = ARCurrentSnapshot(provision);
    if (s.mdM.length) {
        id made = ARMakeAnisetteData(s);
        if (made) {
            if (error) *error = nil;
            ar_log(@"_fetchAnisetteDataAndProvisionIfNecessary:error: short-circuit remote");
            return made;
        }
    }
    id data = orig_fetchAnisetteErrorInternal
                  ? orig_fetchAnisetteErrorInternal(self, _cmd, provision, error)
                  : nil;
    return ARRemoteOrOverlay(data, s, "_fetchAnisette...:error", error);
}

static void hooked_anisetteDataWithCompletion(id self, SEL _cmd, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"anisetteDataWithCompletion: invoked snapshot=%d", s != nil);
    if (s.mdM.length && completion) {
        id made = ARMakeAnisetteData(s);
        ar_log(@"anisetteDataWithCompletion: short-circuit remote data=%@", made ? @"yes" : @"nil");
        ARCallBlockObjErr(completion, made, nil);
        return;
    }
    if (orig_anisetteDataWithCompletion) orig_anisetteDataWithCompletion(self, _cmd, completion);
}

static void hooked_anisetteDataForURLRequestCompletion(id self, SEL _cmd, id request, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"anisetteDataForURLRequest:completion: invoked host=%@", [request URL].host);
    if (s.mdM.length && completion) {
        id made = ARMakeAnisetteData(s);
        ARCallBlockObjErr(completion, made, nil);
        return;
    }
    if (orig_anisetteDataForURLRequestCompletion)
        orig_anisetteDataForURLRequestCompletion(self, _cmd, request, completion);
}

static void hooked_fetchAnisetteCompletion(id self, SEL _cmd, BOOL provision, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(provision);
    ar_log(@"fetchAnisetteDataAndProvisionIfNecessary:withCompletion: provision=%d", (int)provision);
    if (s.mdM.length && completion) {
        id made = ARMakeAnisetteData(s);
        ARCallBlockObjErr(completion, made, nil);
        return;
    }
    if (orig_fetchAnisetteCompletion) orig_fetchAnisetteCompletion(self, _cmd, provision, completion);
}

static void hooked_fetchAnisetteCompletionInternal(id self, SEL _cmd, BOOL provision, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(provision);
    ar_log(@"_fetchAnisetteDataAndProvisionIfNecessary:withCompletion: provision=%d", (int)provision);
    if (s.mdM.length && completion) {
        id made = ARMakeAnisetteData(s);
        ARCallBlockObjErr(completion, made, nil);
        return;
    }
    if (orig_fetchAnisetteCompletionInternal)
        orig_fetchAnisetteCompletionInternal(self, _cmd, provision, completion);
}

static void hooked_provisionWithCompletion(id self, SEL _cmd, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(YES);
    if (s.mdM.length) {
        ar_log(@"provisionWithCompletion: short-circuit (remote MD-M)");
        if (completion) ARCallBlockErr(completion, nil);
        return;
    }
    if (orig_provisionWithCompletion) orig_provisionWithCompletion(self, _cmd, completion);
}

// --- AKNativeAnisetteService (the engine akd uses) ---
// All synchronous or short-circuit: a made AKAnisetteData is returned / the
// completion is fired in place, inside the hook's own frame, so there is no
// escaping NSXPC reply block to re-invoke (the crash class that disabled the
// controller attestation completions does not arise here).
static id hooked_nasTqRoutingLastKnown(id self, SEL _cmd, NSError **error) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.mdM.length) {
        id made = ARMakeAnisetteData(s);
        if (made) {
            if (error) *error = nil;
            ar_log(@"NAS _tq_…RoutingInfoForLastKnownDSID: short-circuit remote");
            return made;
        }
    }
    return orig_nasTqRoutingLastKnown ? orig_nasTqRoutingLastKnown(self, _cmd, error) : nil;
}

static id hooked_nasTqForDSID(id self, SEL _cmd, id dsid, NSError **error) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.mdM.length) {
        id made = ARMakeAnisetteData(s);
        if (made) {
            if (error) *error = nil;
            ar_log(@"NAS _tq_anisetteDataForDSID: short-circuit remote");
            return made;
        }
    }
    return orig_nasTqForDSID ? orig_nasTqForDSID(self, _cmd, dsid, error) : nil;
}

static void hooked_nasFetchCompletion(id self, SEL _cmd, BOOL provision, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(provision);
    ar_log(@"NAS fetchAnisetteDataAndProvisionIfNecessary:withCompletion: provision=%d", (int)provision);
    if (s.mdM.length && completion) {
        id made = ARMakeAnisetteData(s);
        ARCallBlockObjErr(completion, made, nil);
        return;
    }
    if (orig_nasFetchCompletion) orig_nasFetchCompletion(self, _cmd, provision, completion);
}

static void hooked_nasLegacyForDSID(id self, SEL _cmd, id dsid, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"NAS legacyAnisetteDataForDSID:withCompletion:");
    if (s.mdM.length && completion) {
        id made = ARMakeAnisetteData(s);
        ARCallBlockObjErr(completion, made, nil);
        return;
    }
    if (orig_nasLegacyForDSID) orig_nasLegacyForDSID(self, _cmd, dsid, completion);
}

static BOOL hooked_nasExemptVMBAA(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    ar_log(@"_isProcessExemptedFromVMBAA → YES");
    return YES;
}

static NSString *hooked_uniqueDeviceIdentifier(id self, SEL _cmd) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.deviceId.length) return s.deviceId;
    return orig_uniqueDeviceIdentifier ? orig_uniqueDeviceIdentifier(self, _cmd) : nil;
}

static NSString *hooked_serverFriendlyDescription(id self, SEL _cmd) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.clientInfo.length) return s.clientInfo;
    return orig_serverFriendlyDescription ? orig_serverFriendlyDescription(self, _cmd) : nil;
}

static NSString *hooked_localUserUUID(id self, SEL _cmd) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.localUserUUID.length) return s.localUserUUID;
    return orig_localUserUUID ? orig_localUserUUID(self, _cmd) : nil;
}

static NSString *hooked_serialNumber(id self, SEL _cmd) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.serialNumber.length) return s.serialNumber;
    return orig_serialNumber ? orig_serialNumber(self, _cmd) : nil;
}

static void ARForceRequestHeaders(id request, ARSnapshot *s, const char *tag) {
    if (!s || !request) return;
    NSDictionary *h = ARHeaderDictionary(s);
    for (NSString *k in h) {
        [request setValue:h[k] forHTTPHeaderField:k];
    }
    ar_log(@"%s: forced remote headers on %@", tag, [request URL].host);
}

static void hooked_ak_addAnisetteHeaders(id self, SEL _cmd) {
    if (orig_ak_addAnisetteHeaders) orig_ak_addAnisetteHeaders(self, _cmd);
    ARForceRequestHeaders(self, ARCurrentSnapshot(NO), "ak_addAnisetteHeaders");
}

static void hooked_ak_addClientInfoHeader(id self, SEL _cmd) {
    if (orig_ak_addClientInfoHeader) orig_ak_addClientInfoHeader(self, _cmd);
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.clientInfo.length) [self setValue:s.clientInfo forHTTPHeaderField:@"X-MMe-Client-Info"];
}

static void hooked_ak_addDeviceUDIDHeader(id self, SEL _cmd) {
    if (orig_ak_addDeviceUDIDHeader) orig_ak_addDeviceUDIDHeader(self, _cmd);
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.deviceId.length) [self setValue:s.deviceId forHTTPHeaderField:@"X-Mme-Device-Id"];
}

static void hooked_ak_addLocalUserUUIDHashHeader(id self, SEL _cmd) {
    if (orig_ak_addLocalUserUUIDHashHeader) orig_ak_addLocalUserUUIDHashHeader(self, _cmd);
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.mdLu.length) [self setValue:s.mdLu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
}

static void hooked_ak_addDeviceModel(id self, SEL _cmd) {
    if (orig_ak_addDeviceModel) orig_ak_addDeviceModel(self, _cmd);
    // Keep model coherent with remote Client-Info when possible (iPhone10,5 …).
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.clientInfo.length) {
        NSRange r1 = [s.clientInfo rangeOfString:@"<"];
        NSRange r2 = [s.clientInfo rangeOfString:@">"];
        if (r1.location != NSNotFound && r2.location > r1.location) {
            NSString *model = [s.clientInfo substringWithRange:NSMakeRange(r1.location + 1, r2.location - r1.location - 1)];
            if (model.length) {
                [self setValue:model forHTTPHeaderField:@"X-Apple-I-Device-Model"];
                [self setValue:model forHTTPHeaderField:@"X-Mme-Device-Model"];
            }
        }
        [self setValue:s.clientInfo forHTTPHeaderField:@"X-MMe-Client-Info"];
    }
}

static void hooked_ak_addDeviceSerialNumberHeader(id self, SEL _cmd) {
    if (orig_ak_addDeviceSerialNumberHeader) orig_ak_addDeviceSerialNumberHeader(self, _cmd);
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.serialNumber.length)
        [self setValue:s.serialNumber forHTTPHeaderField:@"X-Apple-I-SRL-NO"];
}

static void hooked_aa_addClientInfoHeaders(id self, SEL _cmd) {
    if (orig_aa_addClientInfoHeaders) orig_aa_addClientInfoHeaders(self, _cmd);
    ARForceRequestHeaders(self, ARCurrentSnapshot(NO), "aa_addClientInfoHeaders");
}

#pragma mark - BAA / Absinthe / attestation

typedef void (^ARObjErrCompletion)(id obj, NSError *error);
typedef void (^ARBoolHostCompletion)(BOOL exclude, NSError *error);

static NSDictionary *ARMergeAnisetteIntoHeaders(NSDictionary *headers, ARSnapshot *s) {
    if (!s) return headers;
    NSMutableDictionary *m =
        headers ? [headers mutableCopy] : [NSMutableDictionary dictionary];
    NSDictionary *remote = ARHeaderDictionary(s);
    for (NSString *k in remote) {
        m[k] = remote[k];
    }
    return m;
}

static id ARWrapAttestationResult(id data, ARSnapshot *s, const char *tag, NSError *err) {
    ar_log(@"%s: result=%@ err=%@", tag, ARDescribeObj(data), ARDescribeObj(err));
    if (data) {
        AROverlayBAAAttestation(data, s, tag);
        @try {
            if ([data respondsToSelector:@selector(attestationHeaders)]) {
                id hdrs = [data valueForKey:@"attestationHeaders"];
                if ([hdrs isKindOfClass:[NSDictionary class]] && s) {
                    [data setValue:ARMergeAnisetteIntoHeaders(hdrs, s)
                            forKey:@"attestationHeaders"];
                    ar_log(@"%s: merged remote anisette into attestationHeaders", tag);
                }
            }
        } @catch (__unused NSException *e) {}
    }
    return data;
}

static void hooked_signingHeadersForRequest(id self, SEL _cmd, id request, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"signingHeadersForRequest: host=%@ snapshot=%d",
           [request URL].host, s != nil);
    ARObjErrCompletion wrapped = [^(id headers, NSError *err) {
        ar_log(@"signingHeadersForRequest done: %@ err=%@",
               ARDescribeObj(headers), ARDescribeObj(err));
        if ([headers isKindOfClass:[NSDictionary class]] && s.mdM.length) {
            headers = ARMergeAnisetteIntoHeaders(headers, s);
            ar_log(@"signingHeadersForRequest: overlaid remote anisette");
        }
        if (completion) ARCallBlockObjErr(completion, headers, err);
    } copy];
    if (orig_signingHeadersForRequest)
        orig_signingHeadersForRequest(self, _cmd, request, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_absintheSignatureForData(id self, SEL _cmd, id data, id completion) {
    ar_log(@"absintheSignatureForData: bytes=%lu",
           (unsigned long)([data isKindOfClass:[NSData class]] ? [(NSData *)data length] : 0));
    ARObjErrCompletion wrapped = [^(id sig, NSError *err) {
        ar_log(@"absintheSignatureForData done: %@ err=%@",
               ARDescribeObj(sig), ARDescribeObj(err));
        if (completion) ARCallBlockObjErr(completion, sig, err);
    } copy];
    if (orig_absintheSignatureForData)
        orig_absintheSignatureForData(self, _cmd, data, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_signCtrlAttestation(id self, SEL _cmd, id request, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"AKAppleIDSigningController attestationDataForRequest: host=%@",
           [request URL].host);
    ARObjErrCompletion wrapped = [^(id data, NSError *err) {
        data = ARWrapAttestationResult(data, s, "signCtrl.attestationDataForRequest", err);
        if (completion) ARCallBlockObjErr(completion, data, err);
    } copy];
    if (orig_signCtrlAttestation)
        orig_signCtrlAttestation(self, _cmd, request, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_attestReqCompletion(id self, SEL _cmd, id request, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"attestationDataForRequest:completion: host=%@", [request URL].host);
    ARObjErrCompletion wrapped = [^(id data, NSError *err) {
        data = ARWrapAttestationResult(data, s, "attestationDataForRequest:completion", err);
        if (completion) ARCallBlockObjErr(completion, data, err);
    } copy];
    if (orig_attestReqCompletion)
        orig_attestReqCompletion(self, _cmd, request, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_attestReqDataCompletion(id self, SEL _cmd, id reqData, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"attestationDataForRequestData:completion: %@", ARDescribeObj(reqData));
    ARObjErrCompletion wrapped = [^(id data, NSError *err) {
        data = ARWrapAttestationResult(data, s, "attestationDataForRequestData:completion", err);
        if (completion) ARCallBlockObjErr(completion, data, err);
    } copy];
    if (orig_attestReqDataCompletion)
        orig_attestReqDataCompletion(self, _cmd, reqData, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static id hooked_attestReqDataError(id self, SEL _cmd, id reqData, NSError **error) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"attestationDataForRequestData:error: %@", ARDescribeObj(reqData));
    id data = orig_attestReqDataError
                  ? orig_attestReqDataError(self, _cmd, reqData, error)
                  : nil;
    if (ARStrongAttestation() && data) {
        if (ARInjectPhoneBAA(data, reqData)) return data;   // genuine phone-SEP BAA
        ar_log(@"attestationDataForRequestData:error: strong inject failed, overlaying instead");
    }
    return ARWrapAttestationResult(data, s, "attestationDataForRequestData:error",
                                   error ? *error : nil);
}

static void hooked_attestPeerCompletion(id self, SEL _cmd, id request, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"fetchPeerAttestationDataForRequest: host=%@", [request URL].host);
    ARObjErrCompletion wrapped = [^(id data, NSError *err) {
        data = ARWrapAttestationResult(data, s, "fetchPeerAttestationDataForRequest", err);
        if (completion) ARCallBlockObjErr(completion, data, err);
    } copy];
    if (orig_attestPeerCompletion)
        orig_attestPeerCompletion(self, _cmd, request, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_fetchSignedDeviceInfo(id self, SEL _cmd, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"fetchSignedDeviceInfoHeadersWithCompletion:");
    ARObjErrCompletion wrapped = [^(id headers, NSError *err) {
        ar_log(@"fetchSignedDeviceInfoHeaders done: %@ err=%@",
               ARDescribeObj(headers), ARDescribeObj(err));
        if ([headers isKindOfClass:[NSDictionary class]] && s.mdM.length) {
            headers = ARMergeAnisetteIntoHeaders(headers, s);
            ar_log(@"fetchSignedDeviceInfoHeaders: overlaid remote anisette");
        }
        if (completion) ARCallBlockObjErr(completion, headers, err);
    } copy];
    if (orig_fetchSignedDeviceInfo)
        orig_fetchSignedDeviceInfo(self, _cmd, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_svcAttestDevice(id self, SEL _cmd, id device, id request, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"svc attestationDataForDevice:withRequest: host=%@", [request URL].host);
    ARObjErrCompletion wrapped = [^(id data, NSError *err) {
        data = ARWrapAttestationResult(data, s, "svc.attestationDataForDevice", err);
        if (completion) ARCallBlockObjErr(completion, data, err);
    } copy];
    if (orig_svcAttestDevice)
        orig_svcAttestDevice(self, _cmd, device, request, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_svcAttestReqData(id self, SEL _cmd, id reqData, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"svc attestationDataForRequestData:completion:");
    ARObjErrCompletion wrapped = [^(id data, NSError *err) {
        data = ARWrapAttestationResult(data, s, "svc.attestationDataForRequestData", err);
        if (completion) ARCallBlockObjErr(completion, data, err);
    } copy];
    if (orig_svcAttestReqData)
        orig_svcAttestReqData(self, _cmd, reqData, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_svcAbsintheSig(id self, SEL _cmd, id data, id completion) {
    ar_log(@"svc absintheSignatureForData: bytes=%lu",
           (unsigned long)([data isKindOfClass:[NSData class]] ? [(NSData *)data length] : 0));
    ARObjErrCompletion wrapped = [^(id sig, NSError *err) {
        ar_log(@"svc absintheSignatureForData done: %@ err=%@",
               ARDescribeObj(sig), ARDescribeObj(err));
        if (completion) ARCallBlockObjErr(completion, sig, err);
    } copy];
    if (orig_svcAbsintheSig)
        orig_svcAbsintheSig(self, _cmd, data, wrapped);
    else if (completion)
        ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_svcFetchSignedDI(id self, SEL _cmd, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"svc fetchSignedDeviceInfoHeadersWithCompletion:");
    ARObjErrCompletion wrapped = [^(id headers, NSError *err) {
        ar_log(@"svc fetchSignedDeviceInfoHeaders done: %@ err=%@",
               ARDescribeObj(headers), ARDescribeObj(err));
        if ([headers isKindOfClass:[NSDictionary class]] && s.mdM.length) {
            headers = ARMergeAnisetteIntoHeaders(headers, s);
            ar_log(@"svc fetchSignedDeviceInfoHeaders: overlaid remote anisette");
        }
        if (completion) ARCallBlockObjErr(completion, headers, err);
    } copy];
    if (orig_svcFetchSignedDI) orig_svcFetchSignedDI(self, _cmd, wrapped);
    else if (completion) ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_baaUpdateFromAnisette(id self, SEL _cmd, id anisette) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"AKBAAAttestationData updateFromAnisetteData: local=%@ remote=%d",
           anisette ? @"yes" : @"nil", s.mdM.length > 0);
    id use = anisette;
    if (s.mdM.length) {
        id made = ARMakeAnisetteData(s);
        if (made) use = made;
    }
    if (orig_baaUpdateFromAnisette) orig_baaUpdateFromAnisette(self, _cmd, use);
    AROverlayBAAAttestation(self, s, "baaUpdateFromAnisette");
}

static void hooked_baaAddAnisetteHeaders(id self, SEL _cmd, id headers) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if ([headers isKindOfClass:[NSMutableDictionary class]] && s.mdM.length) {
        [(NSMutableDictionary *)headers addEntriesFromDictionary:ARHeaderDictionary(s)];
        ar_log(@"_addAnisetteHeaders:: injected remote anisette keys");
    }
    if (orig_baaAddAnisetteHeaders) orig_baaAddAnisetteHeaders(self, _cmd, headers);
    else if ([headers isKindOfClass:[NSMutableDictionary class]] && s.mdM.length) {
        // already injected above
    }
    AROverlayBAAAttestation(self, s, "baa_addAnisetteHeaders");
}

static id hooked_baaAllHeaders(id self, SEL _cmd) {
    id headers = orig_baaAllHeaders ? orig_baaAllHeaders(self, _cmd) : nil;
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if ([headers isKindOfClass:[NSDictionary class]] && s.mdM.length) {
        headers = ARMergeAnisetteIntoHeaders(headers, s);
        ar_log(@"AKBAAAttestationData allHeaders: overlaid remote anisette");
    } else {
        ar_log(@"AKBAAAttestationData allHeaders: %@", ARDescribeObj(headers));
    }
    return headers;
}

static id hooked_baaAllHeadersOpts(id self, SEL _cmd, NSUInteger opts) {
    id headers = orig_baaAllHeadersOpts ? orig_baaAllHeadersOpts(self, _cmd, opts) : nil;
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if ([headers isKindOfClass:[NSDictionary class]] && s.mdM.length) {
        headers = ARMergeAnisetteIntoHeaders(headers, s);
        ar_log(@"AKBAAAttestationData allHeadersWithOptions: overlaid remote anisette");
    } else {
        ar_log(@"AKBAAAttestationData allHeadersWithOptions: %@", ARDescribeObj(headers));
    }
    return headers;
}

static BOOL hooked_isStrongDeviceIdentitySupported(id self, SEL _cmd) {
    if (ARStrongAttestation()) {
        // Strong mode: the guest has no native SEP strong-DI, but we inject a real
        // phone-SEP BAA, so force YES to make the system build+send the BAA attestation.
        ar_log(@"isStrongDeviceIdentitySupported → 1 (attestationMode=strong, forced)");
        return YES;
    }
    if (ARDisableStrongDI()) {
        ar_log(@"isStrongDeviceIdentitySupported → NO (legacy)");
        return NO;
    }
    BOOL v = orig_isStrongDeviceIdentitySupported
                 ? orig_isStrongDeviceIdentitySupported(self, _cmd)
                 : NO;
    ar_log(@"isStrongDeviceIdentitySupported → %d", (int)v);
    return v;
}

static void hooked_shouldExcludeBAA(id self, SEL _cmd, id process, id host, id completion) {
    ar_log(@"_shouldExcludeBAAForProcessName:%@ requestHostName:%@", process, host);
    if (ARStrongAttestation()) {
        ar_log(@"_shouldExcludeBAA → NO (attestationMode=strong, keep phone BAA)");
        if (completion) ARCallBlockBoolErr(completion, NO, nil);
        return;
    }
    if (ARDisableStrongDI()) {
        ar_log(@"_shouldExcludeBAA → YES (disableStrongDeviceIdentity)");
        if (completion) ARCallBlockBoolErr(completion, YES, nil);
        return;
    }
    if (orig_shouldExcludeBAA) orig_shouldExcludeBAA(self, _cmd, process, host, completion);
    else if (completion) ARCallBlockBoolErr(completion, NO, nil);
}

static void hooked_baaV1Headers(id self, SEL _cmd, id reqData, id attest, id completion) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    ar_log(@"baaV1HeadersForRequestData:attestationData:completion:");
    if (attest) AROverlayBAAAttestation(attest, s, "baaV1Headers.pre");
    ARObjErrCompletion wrapped = [^(id headers, NSError *err) {
        ar_log(@"baaV1Headers done: %@ err=%@", ARDescribeObj(headers), ARDescribeObj(err));
        if ([headers isKindOfClass:[NSDictionary class]] && s.mdM.length) {
            headers = ARMergeAnisetteIntoHeaders(headers, s);
            ar_log(@"baaV1Headers: overlaid remote anisette");
        }
        if (completion) ARCallBlockObjErr(completion, headers, err);
    } copy];
    if (orig_baaV1Headers) orig_baaV1Headers(self, _cmd, reqData, attest, wrapped);
    else if (completion) ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_createBAASignature(id self, SEL _cmd, id fields, id completion) {
    ar_log(@"createBAASignatureForDataFields: count=%lu disableStrongDI=%d",
           (unsigned long)([fields respondsToSelector:@selector(count)] ? [fields count] : 0),
           (int)ARDisableStrongDI());
    ARObjErrCompletion wrapped = [^(id result, NSError *err) {
        ar_log(@"createBAASignatureForDataFields done: %@ err=%@",
               ARDescribeObj(result), ARDescribeObj(err));
        if (completion) ARCallBlockObjErr(completion, result, err);
    } copy];
    if (orig_createBAASignature) orig_createBAASignature(self, _cmd, fields, wrapped);
    else if (completion) ARCallBlockObjErr(completion, nil, nil);
}

static void hooked_ak_addAttestationDataHeaders(id self, SEL _cmd) {
    if (orig_ak_addAttestationDataHeaders) orig_ak_addAttestationDataHeaders(self, _cmd);
    ARForceRequestHeaders(self, ARCurrentSnapshot(NO), "ak_addAttestationDataHeaders");
}

// Apple auth hosts whose requests must carry the remote anisette headers.
static BOOL ARIsAppleAuthURL(NSString *u) {
    if (!u.length) return NO;
    return [u containsString:@"gsa.apple.com"] || [u containsString:@"gsas.apple.com"] ||
           [u containsString:@"idmsa.apple.com"] || [u containsString:@"appleid.apple.com"] ||
           [u containsString:@"setup.icloud.com"];
}

// Stamp the snapshot onto an outgoing request, but only if it is mutable
// (GSA uses NSMutableURLRequest; an immutable NSURLRequest would throw).
static void ARStampGSARequest(id request) {
    @try {
        if (![request isKindOfClass:[NSMutableURLRequest class]]) return;
        NSString *u = [[request URL] absoluteString] ?: @"";
        if (!ARIsAppleAuthURL(u)) return;
        ARSnapshot *s = ARCurrentSnapshot(NO);
        if (!s.mdM.length) return;
        ARForceRequestHeaders(request, s, "NSURLSession(GSA)");
        if (s.serialNumber.length)
            [request setValue:s.serialNumber forHTTPHeaderField:@"X-Apple-I-SRL-NO"];
    } @catch (__unused NSException *e) {}
}

static NSData *ARRewriteIdentityData(NSData *d) {
    @try {
        if (![d isKindOfClass:[NSData class]]) return nil;
        id dd = [NSPropertyListSerialization propertyListWithData:d options:NSPropertyListMutableContainers format:NULL error:NULL];
        if (![dd isKindOfClass:[NSDictionary class]] || ![dd respondsToSelector:@selector(setObject:forKey:)]) return nil;
        NSMutableDictionary *am = dd; BOOL ch=NO;
        if ([am[@"serialNumber"] isKindOfClass:[NSString class]] && ![am[@"serialNumber"] isEqualToString:ARPhoneSerial()]) { am[@"serialNumber"]=ARPhoneSerial(); ch=YES; }
        if ([am[@"guid"] isKindOfClass:[NSString class]] && ![am[@"guid"] isEqualToString:ARPhoneGuid()]) { am[@"guid"]=ARPhoneGuid(); ch=YES; }
        if (!ch) return nil;
        NSData *nb=[NSPropertyListSerialization dataWithPropertyList:am format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
        if (nb) ar_log(@"IDFIX task body serial+guid -> phone");
        return nb;
    } @catch (__unused NSException *e) { return nil; }
}
static id hooked_dataTaskWithRequestCompletion(id self, SEL _cmd, id request, id completion) {
    ARStampGSARequest(request);
    return orig_dataTaskWithRequestCompletion
               ? orig_dataTaskWithRequestCompletion(self, _cmd, request, completion) : nil;
}

static id hooked_dataTaskWithRequest(id self, SEL _cmd, id request) {
    ARStampGSARequest(request);
    return orig_dataTaskWithRequest ? orig_dataTaskWithRequest(self, _cmd, request) : nil;
}

static id hooked_uploadTaskFromDataCompletion(id self, SEL _cmd, id request, id bodyData, id completion) {
    ARStampGSARequest(request);
    return orig_uploadTaskFromDataCompletion
               ? orig_uploadTaskFromDataCompletion(self, _cmd, request, bodyData, completion) : nil;
}

static void hooked_baaEncodeWithCoder(id self, SEL _cmd, id coder) {
    ARSnapshot *s = ARCurrentSnapshot(NO);
    if (s.mdM.length) {
        @try {
            [self setValue:s.mdM forKey:@"machineID"];
            if (s.md.length) [self setValue:s.md forKey:@"oneTimePassword"];
            if (s.mdRinfo.length)
                [self setValue:@([s.mdRinfo longLongValue]) forKey:@"routingInfo"];
            ar_log(@"BAA encodeWithCoder: filled M/O/RINFO from snapshot");
        } @catch (__unused NSException *e) {}
    }
    if (orig_baaEncodeWithCoder) orig_baaEncodeWithCoder(self, _cmd, coder);
}

#pragma mark - App Store payment sheet (Angel) fix

// Pin -[AMSPaymentSheetTask _computeShouldUseSPKPaymentSheet] (and siblings) to NO:
// steer the task off the SPK/ServicesPaymentAngel path (which never launches the
// Angel on this guest) onto the legacy AuthKit sheet that iCloud dialogs use.
static BOOL hooked_spkDecisionNO(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return NO;
}

// Fill the nil presenting-scene getters so AMS has a UIScene to host the sheet on.
static NSString *(*orig_presentingSceneIdentifier)(id, SEL) = NULL;
static NSString *(*orig_presentingSceneBundleIdentifier)(id, SEL) = NULL;
static NSString *hooked_presentingSceneIdentifier(id self, SEL _cmd) {
    NSString *v = orig_presentingSceneIdentifier ? orig_presentingSceneIdentifier(self, _cmd) : nil;
    if (v.length) return v;
    ar_log(@"payment sheet: presentingSceneIdentifier nil → App Store default scene");
    return @"sceneID:com.apple.AppStore-default";
}
static NSString *hooked_presentingSceneBundleIdentifier(id self, SEL _cmd) {
    NSString *v = orig_presentingSceneBundleIdentifier ? orig_presentingSceneBundleIdentifier(self, _cmd) : nil;
    if (v.length) return v;
    return @"com.apple.AppStore";
}

// "remote": redirect -[AMSPaymentSheetTask _performInProcessTask] to _performRemoteTask
// so the daemon hands presentation to the foreground UI app instead of drawing the sheet
// in-process (where ServicesPaymentAngel never launches on this guest). Both are (id)(id,SEL).
static IMP orig_performInProcessTask = NULL;
static id hooked_performInProcessTask(id self, SEL _cmd) {
    (void)_cmd;
    @try {
        SEL remoteSel = NSSelectorFromString(@"_performRemoteTask");
        if ([self respondsToSelector:remoteSel]) {
            ar_log(@"payment sheet fix: remote — _performInProcessTask -> _performRemoteTask");
            return ((id (*)(id, SEL))objc_msgSend)(self, remoteSel);
        }
    } @catch (__unused NSException *e) {}
    return orig_performInProcessTask ? ((id (*)(id, SEL))orig_performInProcessTask)(self, _cmd) : nil;
}

static BOOL gPaymentSheetHooked = NO;
static void ARInstallPaymentSheetFix(void) {
    if (gPaymentSheetHooked) return;
    Class ps = NSClassFromString(@"AMSPaymentSheetTask");
    if (!ps) return;                       // AppleMediaServices not loaded yet
    gPaymentSheetHooked = YES;

    if (ARPaymentFixRemote()) {
        SEL ip = NSSelectorFromString(@"_performInProcessTask");
        if ([ps instancesRespondToSelector:ip] &&
            ARReplaceInstanceMethod(ps, ip, (IMP)hooked_performInProcessTask, &orig_performInProcessTask))
            ar_log(@"payment sheet fix: remote — redirected _performInProcessTask to _performRemoteTask");
        else {
            ar_log(@"payment sheet fix: remote — _performInProcessTask not found; no redirect");
            gPaymentSheetHooked = NO;      // allow retry when the method appears
        }
        return;
    }

    int pinned = 0;
    const char *decision[] = { "_computeShouldUseSPKPaymentSheet", "usingSPKPaymentSheet",
                               "_shouldUseSPKPaymentSheet", "shouldUseSPKPaymentSheet" };
    for (int i = 0; i < 4; i++) {
        SEL sl = sel_registerName(decision[i]);
        if ([ps instancesRespondToSelector:sl]) {
            IMP prev = NULL;
            if (ARReplaceInstanceMethod(ps, sl, (IMP)hooked_spkDecisionNO, &prev)) pinned++;
        }
    }
    if ([ps instancesRespondToSelector:@selector(presentingSceneIdentifier)])
        ARReplaceInstanceMethod(ps, @selector(presentingSceneIdentifier),
                                (IMP)hooked_presentingSceneIdentifier,
                                (IMP *)&orig_presentingSceneIdentifier);
    if ([ps instancesRespondToSelector:@selector(presentingSceneBundleIdentifier)])
        ARReplaceInstanceMethod(ps, @selector(presentingSceneBundleIdentifier),
                                (IMP)hooked_presentingSceneBundleIdentifier,
                                (IMP *)&orig_presentingSceneBundleIdentifier);
    ar_log(@"payment sheet fix: legacy — pinned %d SPK getter(s) + scene nil-fill on AMSPaymentSheetTask", pinned);
}

// Install the Mescal (FairPlay SAP) relay on AMSMescalFairPlay. Like the payment
// sheet, the class loads lazily in accountsd/appstored, so this is retried from
// the image-load callback until it succeeds. Opt-in via mescalRelay.
static BOOL gMescalHooked = NO;
static void ARInstallMescalRelay(void) {
    if (gMescalHooked) return;
    Class mc = NSClassFromString(@"AMSMescalFairPlay");
    if (!mc) return;                       // AppleMediaServices not loaded yet
    gMescalHooked = YES;

    int n = 0;
    if ([mc instancesRespondToSelector:NSSelectorFromString(@"initWithMescalType:error:")] &&
        ARReplaceInstanceMethod(mc, NSSelectorFromString(@"initWithMescalType:error:"),
                                (IMP)hooked_mescalInit2, (IMP *)&orig_mescalInit2)) n++;
    if ([mc instancesRespondToSelector:NSSelectorFromString(@"initWithMescalType:logKey:error:")] &&
        ARReplaceInstanceMethod(mc, NSSelectorFromString(@"initWithMescalType:logKey:error:"),
                                (IMP)hooked_mescalInit3, (IMP *)&orig_mescalInit3)) n++;

    const char *dsel[] = { "exchangeData:error:", "signData:error:", "primingSignatureForData:error:" };
    const char *dop[]  = { "exchange", "sign", "prime" };
    for (int i = 0; i < 3 && gMescalCount < AR_MESCAL_MAX; i++) {
        SEL s = sel_registerName(dsel[i]);
        if (![mc instancesRespondToSelector:s]) continue;
        int idx = gMescalCount;
        gMescalSel[idx] = s; gMescalOp[idx] = dop[i];
        if (ARReplaceInstanceMethod(mc, s, (IMP)hooked_mescal_data, &gMescalOrig[idx])) { gMescalCount++; n++; }
    }

    if ([mc instancesRespondToSelector:NSSelectorFromString(@"verifySignature:forData:error:")] &&
        ARReplaceInstanceMethod(mc, NSSelectorFromString(@"verifySignature:forData:error:"),
                                (IMP)hooked_mescalVerify, (IMP *)&orig_mescalVerify)) n++;
    if ([mc instancesRespondToSelector:NSSelectorFromString(@"verifyPrimeSignature:error:")] &&
        ARReplaceInstanceMethod(mc, NSSelectorFromString(@"verifyPrimeSignature:error:"),
                                (IMP)hooked_mescalVerifyPrime, (IMP *)&orig_mescalVerifyPrime)) n++;
    if ([mc instancesRespondToSelector:NSSelectorFromString(@"isComplete")] &&
        ARReplaceInstanceMethod(mc, NSSelectorFromString(@"isComplete"),
                                (IMP)hooked_mescalIsComplete, (IMP *)&orig_mescalIsComplete)) n++;

    // dealloc: only if AMSMescalFairPlay owns it directly — never swap a
    // superclass's dealloc (that would affect every instance of that class).
    {
        unsigned int mn = 0; Method *ml = class_copyMethodList(mc, &mn);
        SEL dsl = NSSelectorFromString(@"dealloc");
        BOOL owns = NO;
        for (unsigned int i = 0; i < mn; i++) if (method_getName(ml[i]) == dsl) { owns = YES; break; }
        if (ml) free(ml);
        if (owns && ARReplaceInstanceMethod(mc, dsl, (IMP)hooked_mescalDealloc, (IMP *)&orig_mescalDealloc)) n++;
    }

    if (n == 0) { gMescalHooked = NO; return; }   // nothing hooked yet; allow retry
    ar_log(@"mescal relay installed: %d method(s) on AMSMescalFairPlay via %@", n, ARMescalBaseURL());
}

#pragma mark - buyProduct response observer

// URL (absoluteString) of an NSURLRequest, an AMS request wrapper, or an NSURL.
static NSString *ARRequestURL(id req) {
    @try {
        if (!req) return nil;
        if ([req respondsToSelector:@selector(URL)]) {
            id u = ((id (*)(id, SEL))objc_msgSend)(req, @selector(URL));
            if ([u isKindOfClass:[NSURL class]]) return [(NSURL *)u absoluteString];
            if ([u respondsToSelector:@selector(absoluteString)])
                return ((id (*)(id, SEL))objc_msgSend)(u, @selector(absoluteString));
        }
        SEL reqSel = NSSelectorFromString(@"request");
        if ([req respondsToSelector:reqSel]) {
            id r = ((id (*)(id, SEL))objc_msgSend)(req, reqSel);
            if (r && r != req) { NSString *s = ARRequestURL(r); if (s) return s; }
        }
        if ([req respondsToSelector:@selector(absoluteString)])
            return ((id (*)(id, SEL))objc_msgSend)(req, @selector(absoluteString));
    } @catch (__unused NSException *e) {}
    return nil;
}

// Log the buyProduct reply off an AMSURLResponse: HTTP status + URL, parsed body
// (the telltale keys dialog/failureType/customerMessage/songList/…), and the
// error read FROM the response object (never the block's ambiguous err arg).
static void ARDumpAMSResponse(id resp, const char *where) {
    @try {
        if (!resp) { ar_log(@"BUY [%s] nil response", where ?: ""); return; }
        long status = -1; NSString *url = nil;
        SEL httpSel = NSSelectorFromString(@"HTTPResponse");
        if ([resp respondsToSelector:httpSel]) {
            id h = ((id (*)(id, SEL))objc_msgSend)(resp, httpSel);
            if (h) {
                if ([h respondsToSelector:@selector(statusCode)])
                    status = (long)((NSInteger (*)(id, SEL))objc_msgSend)(h, @selector(statusCode));
                if ([h respondsToSelector:@selector(URL)]) {
                    id u = ((id (*)(id, SEL))objc_msgSend)(h, @selector(URL));
                    if ([u isKindOfClass:[NSURL class]]) url = [(NSURL *)u absoluteString];
                }
            }
        }
        id body = nil;
        for (NSString *g in @[@"responseBodyObject", @"responseDictionary", @"responseBodyJSON",
                              @"bodyObject", @"responseObject"]) {
            SEL s = NSSelectorFromString(g);
            if ([resp respondsToSelector:s]) {
                id o = ((id (*)(id, SEL))objc_msgSend)(resp, s);
                if (o) { body = o; break; }
            }
        }
        NSString *bodyStr = nil;
        if (body) {
            NSString *d = [body description];
            bodyStr = d.length > 1800 ? [d substringToIndex:1800] : d;
        }
        NSString *errStr = nil;
        if ([resp respondsToSelector:@selector(error)]) {
            id e = ((id (*)(id, SEL))objc_msgSend)(resp, @selector(error));
            if (e) errStr = ARDescribeObj(e);
        }
        ar_log(@"BUY [%s] %@ status=%ld url=%@%@%@", where ?: "",
               NSStringFromClass([resp class]), status, url ?: @"",
               errStr ? [@" err=" stringByAppendingString:errStr] : @"",
               bodyStr ? [@" body=" stringByAppendingString:bodyStr] : @"");
    } @catch (__unused NSException *e) {}
}

// One generic IMP over the AMSURLSession perform*/send*/…:completion: methods.
#define AR_BUY_MAX 8
static SEL gBuySel[AR_BUY_MAX];
static IMP gBuyOrig[AR_BUY_MAX];
static int gBuyCount = 0;
static IMP ARBuyOrig(SEL sel) {
    for (int i = 0; i < gBuyCount; i++) if (gBuySel[i] == sel) return gBuyOrig[i];
    return NULL;
}

// Wrap a buyProduct completion so the reply is logged, else pass it through
// unchanged. 2-slot block: we only READ resp (error comes off resp) and pass the
// ambiguous 2nd slot straight through without dereferencing it.
static id ARWrapBuyCompletion(id request, id completion) {
    if (!completion) return completion;
    @try {
        NSString *u = ARRequestURL(request);
        if (u && ([u rangeOfString:@"buyProduct"].location != NSNotFound ||
                  [u rangeOfString:@"MZBuy.woa"].location != NSNotFound ||
                  [u rangeOfString:@"MZFinance.woa"].location != NSNotFound)) {
            ar_log(@"BUY request -> %@", u);
            id origCompletion = completion;
            NSString *ucap = [u copy];
            return [^(id resp, id maybeErr) {
                @try { ARDumpAMSResponse(resp, [ucap UTF8String]); } @catch (__unused NSException *ex) {}
                ARCallBlockObjErr(origCompletion, resp, maybeErr);
            } copy];
        }
    } @catch (__unused NSException *e) {}
    return completion;
}

// 2-arg form: -[AMSURLSession …Request:completion:] (completion is the last arg).
static id hooked_amsPerform(id self, SEL _cmd, id request, id completion) {
    IMP orig = ARBuyOrig(_cmd);
    id nc = ARWrapBuyCompletion(request, completion);
    return orig ? ((id (*)(id, SEL, id, id))orig)(self, _cmd, request, nc) : nil;
}

// 3-arg form: -[AMSURLSession …Request:<mid>:completion:] (e.g. performRequest:
// requestActions:completion:). The completion is the last arg; mid passes through.
static id hooked_amsPerform3(id self, SEL _cmd, id request, id mid, id completion) {
    IMP orig = ARBuyOrig(_cmd);
    id nc = ARWrapBuyCompletion(request, completion);
    return orig ? ((id (*)(id, SEL, id, id, id))orig)(self, _cmd, request, mid, nc) : nil;
}

// HTTP status + URL off an AMSURLResponse (result), via its -HTTPResponse.
static NSString *ARResponseStatusURL(id resp, long *outStatus) {
    long status = -1; NSString *url = nil;
    @try {
        SEL httpSel = NSSelectorFromString(@"HTTPResponse");
        if (resp && [resp respondsToSelector:httpSel]) {
            id h = ((id (*)(id, SEL))objc_msgSend)(resp, httpSel);
            if (h) {
                if ([h respondsToSelector:@selector(statusCode)])
                    status = (long)((NSInteger (*)(id, SEL))objc_msgSend)(h, @selector(statusCode));
                if ([h respondsToSelector:@selector(URL)]) {
                    id u = ((id (*)(id, SEL))objc_msgSend)(h, @selector(URL));
                    if ([u isKindOfClass:[NSURL class]]) url = [(NSURL *)u absoluteString];
                }
            }
        }
    } @catch (__unused NSException *e) {}
    if (outStatus) *outStatus = status;
    return url;
}

// The internal completion funnel every AMSURLSession task (promise OR completion
// path) converges on. decodedObject = parsed response body (the buyProduct plist),
// result = AMSURLResponse (status + URL), error = NSError. Plain method hook, no
// block/promise wrapping. Observe-only: log the buyProduct verdict, then call orig.
static IMP orig_amsCompleteTask = NULL;
static id hooked_amsCompleteTask(id self, SEL _cmd, id taskInfo, id result, id decodedObject, id error) {
    @try {
        long status = -1;
        NSString *url = ARResponseStatusURL(result, &status);
        if (!url) url = ARRequestURL(taskInfo);
        NSString *dd = decodedObject ? [decodedObject description] : nil;
        BOOL urlBuy = url && ([url rangeOfString:@"buyProduct"].location != NSNotFound ||
                              [url rangeOfString:@"MZBuy.woa"].location != NSNotFound ||
                              [url rangeOfString:@"MZFinance.woa"].location != NSNotFound);
        BOOL bodyBuy = dd && ([dd rangeOfString:@"failureType"].location != NSNotFound ||
                              [dd rangeOfString:@"download-queue"].location != NSNotFound ||
                              [dd rangeOfString:@"songList"].location != NSNotFound ||
                              [dd rangeOfString:@"customerMessage"].location != NSNotFound ||
                              [dd rangeOfString:@"buyProduct"].location != NSNotFound);
        if (urlBuy || bodyBuy) {
            NSString *bodyStr = dd ? (dd.length > 1800 ? [dd substringToIndex:1800] : dd) : nil;
            NSString *errStr = error ? ARDescribeObj(error) : nil;
            ar_log(@"BUY [complete] status=%ld url=%@%@%@", status, url ?: @"",
                   errStr ? [@" err=" stringByAppendingString:errStr] : @"",
                   bodyStr ? [@" body=" stringByAppendingString:bodyStr] : @"");
        }
    } @catch (__unused NSException *e) {}
    return orig_amsCompleteTask
               ? ((id (*)(id, SEL, id, id, id, id))orig_amsCompleteTask)(self, _cmd, taskInfo, result, decodedObject, error)
               : nil;
}

// Invoke a 3-arg block (NSURLSession completion: ^(NSData*,NSURLResponse*,NSError*)).
static void ARCallBlock3(id block, id a, id b, id c) {
    void (*fn)(id, id, id, id) = (void (*)(id, id, id, id))ARBlockInvoke(block);
    if (fn) fn(block, a, b, c);
}

// Decode a response body: binary/XML plist (buyProduct replies are binary plists),
// else UTF-8/JSON text. Truncated.
static NSString *ARDecodeBody(NSData *d) {
    if (![d isKindOfClass:[NSData class]] || d.length == 0) return nil;
    @try {
        id o = [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL];
        if (o) { NSString *s = [o description]; return s.length > 1800 ? [s substringToIndex:1800] : s; }
        NSString *t = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (t.length) return t.length > 1800 ? [t substringToIndex:1800] : t;
    } @catch (__unused NSException *e) {}
    return nil;
}

// Wrap a dataTask completionHandler (^(NSData*,NSURLResponse*,NSError*)) so a
// buyProduct reply is logged (raw body + HTTP status), else pass through.
static id ARWrapDataTaskCompletion(id request, id completion) {
    if (!completion) return completion;
    @try {
        NSString *u = ARRequestURL(request);
        if (u && ([u rangeOfString:@"buyProduct"].location != NSNotFound ||
                  [u rangeOfString:@"MZBuy.woa"].location != NSNotFound ||
                  [u rangeOfString:@"MZFinance.woa"].location != NSNotFound)) {
            ar_log(@"BUY request -> %@", u);
            id origCompletion = completion; NSString *ucap = [u copy];
            return [^(NSData *data, NSURLResponse *response, NSError *error) {
                @try {
                    long status = -1;
                    if ([response isKindOfClass:[NSHTTPURLResponse class]])
                        status = (long)[(NSHTTPURLResponse *)response statusCode];
                    NSString *body = ARDecodeBody(data);
                    ar_log(@"BUY [dataTask] status=%ld url=%@%@%@", status, ucap ?: @"",
                           error ? [@" err=" stringByAppendingString:ARDescribeObj(error)] : @"",
                           body ? [@" body=" stringByAppendingString:body] : @"");
                } @catch (__unused NSException *ex) {}
                ARCallBlock3(origCompletion, (id)data, (id)response, (id)error);
            } copy];
        }
    } @catch (__unused NSException *e) {}
    return completion;
}

// dataTaskWithRequest:[signpostID:][activity:]completionHandler: (completion is last).
static id hooked_amsDataTask4(id self, SEL _cmd, id request, id completion) {
    IMP o = ARBuyOrig(_cmd); id nc = ARWrapDataTaskCompletion(request, completion);
    return o ? ((id (*)(id, SEL, id, id))o)(self, _cmd, request, nc) : nil;
}
static id hooked_amsDataTask5(id self, SEL _cmd, id request, id mid, id completion) {
    IMP o = ARBuyOrig(_cmd); id nc = ARWrapDataTaskCompletion(request, completion);
    return o ? ((id (*)(id, SEL, id, id, id))o)(self, _cmd, request, mid, nc) : nil;
}
static id hooked_amsDataTask6(id self, SEL _cmd, id request, id a, id b, id completion) {
    IMP o = ARBuyOrig(_cmd); id nc = ARWrapDataTaskCompletion(request, completion);
    return o ? ((id (*)(id, SEL, id, id, id, id))o)(self, _cmd, request, a, b, nc) : nil;
}

// Transport-agnostic capture: every buyProduct reply is a (binary) plist decoded
// via +[NSPropertyListSerialization propertyListWithData:options:format:error:].
// Hook it and log any decoded dict carrying buyProduct keys — this catches the
// verdict no matter which networking stack (AMSURLSession / NSURLSession / other)
// delivered it. (The resident Frida bridge used the same point.)
// appstored side of the authorization-dialog relay. When buyProduct returns a
// dialog dict with kind=authorization (the "Enter the password…" sheet the daemon
// cannot present), POST its text + okButtonAction.buyParams to the bridge so the
// App Store UI app can present it. Deduped on buyParams so the repeated plist
// decodes for one reply relay only once.
static NSString *gLastRelayedAuthParams = nil;

// M3 (buyProduct resubmit): once the user types the password, the bridge turns it
// into purchase credentials (GrandSlam PET / passwordToken + dsid) and publishes
// them under /v1/authdialog/answer. appstored caches them here and injects them as
// X-Token / X-Dsid / iCloud-DSID onto the next (SAP-signed) buyProduct so the store
// authorizes the purchase and returns the songList. Mirrors store_auth.buy_product.
static NSString *gAuthToken = nil;   // PET or passwordToken -> X-Token
static NSString *gAuthDsid  = nil;   // dsPersonId / adsid    -> X-Dsid / iCloud-DSID
static long gAuthWaitingId  = -1;    // dialog id a waiter is already polling for
static NSString *gAfds = nil;          // SEP-attested afds (hex) minted on the phone
static NSString *gKbsync = nil;        // SEP-backed keybag-sync blob (base64) from the phone
static BOOL gKbsyncFetching = NO;
static NSString *gXToken = nil;        // phone media token (X-Token header)
static BOOL gXTokenFetching = NO;
static NSString *gCookies = nil;       // phone store-session cookies (Cookie header)
static BOOL gCookiesFetching = NO;
static NSString *gDlgBuyParams = nil;
#define DLGBP_PATH  @"/var/mobile/Library/Caches/com.vphone.dlgbuyparams.txt"  // DIAG: server-demanded buyParams
#define BUYBODY_PATH @"/var/mobile/Library/Caches/com.vphone.buybody.txt"      // DIAG: our outgoing resubmit body
#define BUYRESP_PATH @"/var/mobile/Library/Caches/com.vphone.buyresp.txt"      // DIAG: server response (last buyProduct)  // okButtonAction.buyParams from the auth dialog
#define BUYHDR_PATH  @"/var/mobile/Library/Caches/com.vphone.buyhdr.txt"       // DIAG: buyProduct request headers
#define AUTHREQ_PATH @"/var/mobile/Library/Caches/com.vphone.authreq.txt"      // DIAG: authenticate/sign-in request body+headers
#define AUTHRES_PATH @"/var/mobile/Library/Caches/com.vphone.authres.txt"      // DIAG: full AMSAuthenticateResult fields
static BOOL gBuySpoof16 = NO;        // iOS-16 store-flow spoof on buyProduct (OFF = native iOS-27 flow)
static BOOL gAfdsMinting = NO;
static BOOL gAfdsSynthetic = NO;   // opt-in: try synthetic afds (fdsTryGenerate, no-crash)
static double gFdsWinUntil = 0.0;   // FDS-SEP trace window (CFAbsoluteTime); set in runTask

// B/M3 phase-2b: drive the native AMSAuthenticateTask ourselves with the captured
// raw password. The native chain never self-starts on the guest (appstored can't
// present the dialog), so we construct the task, feed it the password, run its
// GrandSlam authentication (via akd), and log the resulting credential (editToken /
// authenticationResults / serverResponse) + any error, to learn how to attach it
// to buyProduct. One shot per process (reset on error so a retry can run).
static BOOL gDroveNativeAuth = NO;
static id gNAuthTask = nil;      // strong refs: keep the task + promise alive
static id gNAuthPromise = nil;
static id gNAuthResult = nil;    // captured AMSAuthenticateResult instance (see init hook)

// Log an object's class + method list (to discover the right result accessor).
static void ARLogMethods(id obj, NSString *tag) {
    if (!obj) { ar_log(@"NAUTH %@ = <nil>", tag); return; }
    Class c = [obj class];
    unsigned int n = 0;
    Method *ms = class_copyMethodList(c, &n);
    NSMutableArray *names = [NSMutableArray array];
    for (unsigned i = 0; i < n; i++) [names addObject:NSStringFromSelector(method_getName(ms[i]))];
    if (ms) free(ms);
    ar_log(@"NAUTH %@ class=%@ methods=[%@]", tag, NSStringFromClass(c),
           [names componentsJoinedByString:@" "]);
}

static void ARDriveNativeAuth(NSString *password) {
    @synchronized (@"ARAuthWait") { if (gDroveNativeAuth) return; gDroveNativeAuth = YES; }
    @try {
        Class taskCls = NSClassFromString(@"AMSAuthenticateTask");
        if (!taskCls) {
            ar_log(@"NAUTH AMSAuthenticateTask absent");
            @synchronized (@"ARAuthWait") { gDroveNativeAuth = NO; }
            return;
        }
        Class optCls = NSClassFromString(@"AMSAuthenticateOptions");
        id opts = optCls ? [[optCls alloc] init] : nil;
        id task = ((id (*)(id, SEL))objc_msgSend)([taskCls alloc], NSSelectorFromString(@"init"));
        if (opts) { @try { [task setValue:opts forKey:@"options"]; } @catch (__unused NSException *e) {} }
        @try { [task setValue:password forKey:@"rawPassword"]; } @catch (__unused NSException *e) {}
        @try { [task setValue:password forKey:@"password"]; } @catch (__unused NSException *e) {}
        id acct = nil; @try { acct = [task valueForKey:@"account"]; } @catch (__unused NSException *e) {}
        ar_log(@"NAUTH driving AMSAuthenticateTask pw=%@ opts=%@ account=%@",
               password.length ? @"<set>" : @"<nil>", opts ? @"yes" : @"no",
               acct ? NSStringFromClass([acct class]) : @"<nil>");
        // Keep the task + promise alive across the async native authentication.
        gNAuthTask = task;
        id promise = ((id (*)(id, SEL))objc_msgSend)(task, NSSelectorFromString(@"performAuthentication"));
        gNAuthPromise = promise;
        if (!promise) { ar_log(@"NAUTH performAuthentication -> nil promise"); return; }
        ar_log(@"NAUTH performAuthentication started; awaiting native verify");
        // Completion observer. The result/error are PAC-signed object pointers under
        // ARM64e; ARC retaining them at block entry crashed. Mark the params
        // __unsafe_unretained (no retain) and do NOT dereference them — just note
        // completion. The task internally applies the verified account.
        id (^doneBlock)(__unsafe_unretained id, __unsafe_unretained id) =
            ^id(__unsafe_unretained id result, __unsafe_unretained id error) {
                (void)result; (void)error;   // params are PAC-signed; don't touch them
                @synchronized (@"ARAuthWait") { gDroveNativeAuth = NO; }
                // Read the outcome from the promise (properly-authenticated pointers),
                // not from the crashing block params.
                @try {
                    id res = nil, err = nil;
                    SEL rSel = NSSelectorFromString(@"result");
                    SEL eSel = NSSelectorFromString(@"error");
                    if ([gNAuthPromise respondsToSelector:rSel])
                        res = ((id (*)(id, SEL))objc_msgSend)(gNAuthPromise, rSel);
                    if ([gNAuthPromise respondsToSelector:eSel])
                        err = ((id (*)(id, SEL))objc_msgSend)(gNAuthPromise, eSel);
                    ar_log(@"NAUTH completed result=%@ error=%@",
                           res ? NSStringFromClass([res class]) : @"<nil>",
                           err ? ARDescribeObj(err) : @"<nil>");
                    if (res) {
                        for (NSString *k in @[@"editToken", @"authenticationResults",
                                              @"serverResponse", @"authKitUpdateResult", @"account"]) {
                            id v = nil; @try { v = [res valueForKey:k]; } @catch (__unused NSException *e) {}
                            if (v) {
                                NSString *d = ARDescribeObj(v);
                                ar_log(@"NAUTH result.%@ (len=%lu) = %@", k,
                                       (unsigned long)[[v description] length],
                                       d.length > 400 ? [d substringToIndex:400] : d);
                            }
                        }
                    }
                    if (!res) {
                        // Didn't find the result via -result: introspect to learn the
                        // right accessor (and check the task's own resultPromise).
                        ARLogMethods(gNAuthPromise, @"promise");
                        id rp = nil;
                        @try { rp = [gNAuthTask valueForKey:@"resultPromise"]; } @catch (__unused NSException *e) {}
                        ARLogMethods(rp, @"task.resultPromise");
                    }
                    // The AMSAuthenticateResult captured at init (authenticated self):
                    // read the credential fields safely by messaging it.
                    if (gNAuthResult) {
                        for (NSString *k in @[@"editToken", @"authenticationResults",
                                              @"serverResponse", @"authKitUpdateResult"]) {
                            id v = nil; @try { v = [gNAuthResult valueForKey:k]; } @catch (__unused NSException *e) {}
                            if (v) {
                                NSString *d = ARDescribeObj(v);
                                ar_log(@"NAUTH captured.%@ (len=%lu) = %@", k,
                                       (unsigned long)[[v description] length],
                                       d.length > 500 ? [d substringToIndex:500] : d);
                            } else {
                                ar_log(@"NAUTH captured.%@ = <nil>", k);
                            }
                        }
                    } else {
                        ar_log(@"NAUTH no captured AMSAuthenticateResult (init hook didn't fire)");
                    }
                    // The real buyProduct credential: serverResponse.passwordToken
                    // (a short ~32-char token), NOT the 523-char GrandSlam PET. Cache
                    // it as the token the buyProduct injection (X-Token) will use.
                    @try {
                        id sr = gNAuthResult ? [gNAuthResult valueForKey:@"serverResponse"] : nil;
                        if ([sr isKindOfClass:[NSDictionary class]]) {
                            NSString *pt = [sr[@"passwordToken"] isKindOfClass:[NSString class]] ? sr[@"passwordToken"] : nil;
                            NSString *ds = [sr[@"dsPersonId"] isKindOfClass:[NSString class]] ? sr[@"dsPersonId"] : nil;
                            if (pt.length) {
                                @synchronized (@"ARAuthWait") { gAuthToken = [pt copy]; if (ds.length) gAuthDsid = [ds copy]; }
                                ar_log(@"AUTHZ native passwordToken cached (len=%lu dsPersonId=%@) — retap Get to resubmit",
                                       (unsigned long)pt.length, ds ?: @"(none)");
                            } else {
                                ar_log(@"AUTHZ serverResponse has no passwordToken");
                            }
                        }
                    } @catch (__unused NSException *e) {}
                } @catch (__unused NSException *e) { ar_log(@"NAUTH result read threw"); }
                return nil;
            };
        SEL thenSel = NSSelectorFromString(@"thenWithBinaryPromiseBlock:");
        if ([promise respondsToSelector:thenSel])
            ((void (*)(id, SEL, id))objc_msgSend)(promise, thenSel, doneBlock);
        else
            ar_log(@"NAUTH promise=%@ has no thenWithBinaryPromiseBlock:", NSStringFromClass([promise class]));
    } @catch (__unused NSException *e) {
        ar_log(@"NAUTH exception while driving");
        @synchronized (@"ARAuthWait") { gDroveNativeAuth = NO; }
    }
}

// Poll the bridge for the authorize result of a relayed dialog, then cache the
// token. Runs once per dialog id, off the main thread. On needs_2fa / error /
// timeout it just stops (the token stays unset, so no injection happens).
static void ARWaitAuthorize(long dialogId) {
    @synchronized (@"ARAuthWait") {
        if (dialogId == gAuthWaitingId) return;   // already polling/handled this id
        gAuthWaitingId = dialogId;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *base = ARMescalBaseURL();
        for (int i = 0; i < 90; i++) {            // ~150s at 1.7s cadence
            @try {
                NSInteger status = -1;
                NSString *u = [base stringByAppendingFormat:@"/v1/authdialog/answer?id=%ld", dialogId];
                NSData *r = ARHTTPGet(u, &status);
                if (status == 200 && r) {
                    id j = [NSJSONSerialization JSONObjectWithData:r options:0 error:NULL];
                    // B-2b: as soon as the raw password is relayed, drive the native
                    // AMSAuthenticateTask with it (one shot, guarded inside).
                    id ans = [j isKindOfClass:[NSDictionary class]] ? j[@"answer"] : nil;
                    if ([ans isKindOfClass:[NSDictionary class]] && ![ans[@"cancelled"] boolValue]) {
                        NSString *rawpw = [ans[@"password"] isKindOfClass:[NSString class]] ? ans[@"password"] : nil;
                        if (rawpw.length && ![rawpw isEqualToString:@"<set>"]) ARDriveNativeAuth(rawpw);
                    }
                    id auth = [j isKindOfClass:[NSDictionary class]] ? j[@"auth"] : nil;
                    if ([auth isKindOfClass:[NSDictionary class]]) {
                        NSDictionary *a = auth;
                        if ([a[@"authorized"] boolValue]) {
                            NSString *tok = [a[@"passwordToken"] isKindOfClass:[NSString class]] ? a[@"passwordToken"] : nil;
                            NSString *ds  = [a[@"dsid"] isKindOfClass:[NSString class]] ? a[@"dsid"] : nil;
                            @synchronized (@"ARAuthWait") { gAuthToken = [tok copy]; gAuthDsid = [ds copy]; }
                            ar_log(@"AUTHZ id=%ld token cached (len=%lu dsid=%@ how=%@) — retap Get to resubmit",
                                   dialogId, (unsigned long)tok.length, ds ?: @"", a[@"how"] ?: @"");
                            return;
                        }
                        if ([a[@"needs_2fa"] boolValue]) { ar_log(@"AUTHZ id=%ld needs 2FA", dialogId); return; }
                        id err = a[@"error"];
                        if ([err isKindOfClass:[NSString class]]) { ar_log(@"AUTHZ id=%ld error: %@", dialogId, err); return; }
                    }
                }
            } @catch (__unused NSException *e) {}
            [NSThread sleepForTimeInterval:1.7];
        }
        ar_log(@"AUTHZ id=%ld timed out waiting for authorize", dialogId);
    });
}

static void ARRelayAuthDialog(id dialogObj) {
    @try {
        if (![dialogObj isKindOfClass:[NSDictionary class]]) return;
        NSDictionary *dlg = dialogObj;
        NSString *kind = dlg[@"kind"];
        if (![kind isKindOfClass:[NSString class]] ||
            [kind caseInsensitiveCompare:@"authorization"] != NSOrderedSame) return;

        NSDictionary *ok = [dlg[@"okButtonAction"] isKindOfClass:[NSDictionary class]]
                               ? dlg[@"okButtonAction"] : nil;
        NSString *buyParams = [ok[@"buyParams"] isKindOfClass:[NSString class]] ? ok[@"buyParams"] : @"";
        NSString *buyURL    = [ok[@"url"] isKindOfClass:[NSString class]] ? ok[@"url"] : @"";

        // Always capture the server-confirmed buyParams for the native iOS-27 resubmit,
        // regardless of the authDialog bridge relay (the resubmit needs confirmedPaymentUUID
        // etc.). Only the dialog-UI relay to the App Store app below is opt-in.
        if (buyParams.length) {
            @synchronized (@"ARAuthRelay") { gDlgBuyParams = [buyParams copy]; }
            ar_log(@"AUTHDLG captured buyParams for native resubmit (%luB)", (unsigned long)buyParams.length);
            [buyParams writeToFile:DLGBP_PATH atomically:YES encoding:NSUTF8StringEncoding error:NULL];  // DIAG
        }

        if (!ARAuthDialogRelay()) return;
        @synchronized (@"ARAuthRelay") {
            if (buyParams.length && [buyParams isEqualToString:gLastRelayedAuthParams]) return;
            gLastRelayedAuthParams = [buyParams copy];
        }

        NSMutableDictionary *payload = [NSMutableDictionary dictionary];
        payload[@"kind"]        = @"authorization";
        payload[@"message"]     = dlg[@"message"]     ?: @"";
        payload[@"explanation"] = dlg[@"explanation"] ?: @"";
        payload[@"okButtonString"]     = dlg[@"okButtonString"]     ?: @"OK";
        payload[@"cancelButtonString"] = dlg[@"cancelButtonString"] ?: @"Cancel";
        payload[@"buyParams"]   = buyParams;
        payload[@"buyURL"]      = buyURL;
        payload[@"ts"]          = @((long)[[NSDate date] timeIntervalSince1970]);

        NSData *body = [NSJSONSerialization dataWithJSONObject:payload options:0 error:NULL];
        if (!body) return;
        NSInteger status = -1;
        NSString *url = [ARMescalBaseURL() stringByAppendingString:@"/v1/authdialog/pending"];
        NSData *resp = ARHTTPPost(url, @{@"Content-Type": @"application/json"}, body, &status);
        ar_log(@"AUTHDLG relay -> bridge status=%ld buyParams=%luB", (long)status,
               (unsigned long)buyParams.length);
        // M3: learn the dialog id the bridge assigned, then wait for it to authorize
        // the typed password and cache the token for the buyProduct resubmit.
        long did = -1;
        if (status == 200 && resp) {
            id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
            if ([j isKindOfClass:[NSDictionary class]] &&
                [j[@"id"] respondsToSelector:@selector(longValue)])
                did = [j[@"id"] longValue];
        }
        if (did > 0) ARWaitAuthorize(did);
    } @catch (__unused NSException *e) {}
}

static IMP orig_plistWithData = NULL;
static id hooked_plistWithData(Class self, SEL _cmd, id data, NSUInteger opts, void *fmt, NSError **err) {
    id result = orig_plistWithData
        ? ((id (*)(Class, SEL, id, NSUInteger, void *, NSError **))orig_plistWithData)(self, _cmd, data, opts, fmt, err)
        : nil;
    // Re-entrancy guard. Our inspection below calls ARConfigDict()/ARRelayAuthDialog(),
    // which read the config plist via +[NSDictionary dictionaryWithContentsOfFile:] ->
    // this very hooked +[NSPropertyListSerialization propertyListWithData:...]. Without
    // the guard that recurses until the stack overflows (observed crashing itunesstored
    // during ARInstallHooks). When re-entered, just return the parsed result.
    static __thread int inPlistHook = 0;
    if (inPlistHook) return result;
    inPlistHook = 1;
    @try {
        if ([result isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = result;
            if (d[@"failureType"] || d[@"songList"] || d[@"dialog"] || d[@"customerMessage"] ||
                d[@"download-queue-item-count"] || d[@"jingleDocType"] || d[@"cancel-purchase-batch"]) {
                NSString *s = [d description];
                [s writeToFile:BUYRESP_PATH atomically:YES encoding:NSUTF8StringEncoding error:NULL];  // DIAG full response
                if (s.length > 2200) s = [s substringToIndex:2200];
                ar_log(@"BUY [plist] %@", s);
            }
            // Relay a kind=authorization password dialog to the App Store UI app.
            // appstored (here) gets the dialog but is UI-less and cannot present it;
            // the UI app polls /v1/authdialog/current and shows the sheet. Opt-in.
            ARRelayAuthDialog(d[@"dialog"]);
        }
    } @catch (__unused NSException *e) {}
    inPlistHook = 0;
    return result;
}

// +[AMSAnisette _headersForRequest:account:type:] — for type 2 the store wants the
// iTunes AMD anisette headers (X-Apple-AMD / X-Apple-AMD-M), the "SP" machine step
// of buyProduct (customerMessage "AMD-Action:buyProduct:SP"). The SEP-less guest
// can't build them, so relay to the phone's AMSAnisette (mirrors fp_sap_bridge.py's
// anisette2) and return those headers. Other types fall through to the original.
static IMP orig_amsAnisetteHeaders = NULL;
static id hooked_amsAnisetteHeaders(Class self, SEL _cmd, id req, id account, long type) {
    id result = nil;
    @try {
        if (type == 2) {
            NSString *url = ARRequestURL(req) ?: @"";
            NSDictionary *h = @{ @"X-Anisette-URL": url };
            NSInteger status = -1;
            NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/mescal/anisette2"],
                                      h, nil, &status);
            if (status == 200 && resp) {
                id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
                if ([j isKindOfClass:[NSDictionary class]] && [j[@"ok"] boolValue]) {
                    id hdrs = j[@"headers"];
                    if ([hdrs isKindOfClass:[NSDictionary class]] && [(NSDictionary *)hdrs count] > 0) {
                        ar_log(@"anisette2 (AMD) type=2 url=%@ -> injected %lu header(s)",
                               url, (unsigned long)[(NSDictionary *)hdrs count]);
                        result = hdrs;
                    }
                }
            }
            if (!result)
                ar_log(@"anisette2 (AMD) type=2 relay failed status=%ld — falling back to local", (long)status);
        }
    } @catch (__unused NSException *e) {}
    if (!result)
        result = orig_amsAnisetteHeaders
            ? ((id (*)(Class, SEL, id, id, long))orig_amsAnisetteHeaders)(self, _cmd, req, account, type)
            : nil;
    // M3: inject the cached purchase credential onto buyProduct requests so the
    // store authorizes the (SAP-signed) resubmit and returns the songList. These
    // are added to whatever anisette headers AMS already attaches to the request.
    // Do NOT overwrite X-Token here. X-Token must stay the store SESSION token (mz_at)
    // that appstored sets; overwriting it with the passwordToken makes the server lose
    // the session -> "Sign in with Apple Account". The passwordToken goes in the
    // buyProduct BODY (hooked_setHTTPBody), and X-Apple-TID-Action is set there too.
    return result;
}

static void ARInstallAMSAnisette(void) {
    if (orig_amsAnisetteHeaders) return;
    Class amsAni = NSClassFromString(@"AMSAnisette");
    if (!amsAni) return;                    // AppleMediaServices not loaded yet
    ARReplaceClassMethod(amsAni, NSSelectorFromString(@"_headersForRequest:account:type:"),
                         (IMP)hooked_amsAnisetteHeaders, &orig_amsAnisetteHeaders);
}

#pragma mark - App Store UI: present the authorization password sheet

// App Store UI side of the authorization-dialog relay. This process (AppStore)
// polls the bridge for a pending kind=authorization dialog and presents a native
// password prompt — the thing appstored (UI-less) cannot do. All UIKit is called
// through the ObjC runtime so the dylib takes NO UIKit load dependency (it must
// still load cleanly in akd/accountsd/appstored, which have no UIKit).

static long gLastShownAuthId = -1;
static BOOL gAuthPresenting = NO;

// Find the topmost presented view controller of the app's key window.
static id ARTopViewController(void) {
    Class appCls = NSClassFromString(@"UIApplication");
    if (!appCls) return nil;
    id app = ((id (*)(id, SEL))objc_msgSend)(appCls, @selector(sharedApplication));
    if (!app) return nil;
    id keyWindow = nil;
    @try {
        id windows = ((id (*)(id, SEL))objc_msgSend)(app, @selector(windows));
        if ([windows isKindOfClass:[NSArray class]]) {
            for (id w in (NSArray *)windows) {
                if (((BOOL (*)(id, SEL))objc_msgSend)(w, @selector(isKeyWindow))) { keyWindow = w; break; }
            }
            if (!keyWindow && [(NSArray *)windows count]) keyWindow = [(NSArray *)windows firstObject];
        }
    } @catch (__unused NSException *e) {}
    if (!keyWindow && [app respondsToSelector:@selector(keyWindow)])
        keyWindow = ((id (*)(id, SEL))objc_msgSend)(app, @selector(keyWindow));
    if (!keyWindow) return nil;
    id top = ((id (*)(id, SEL))objc_msgSend)(keyWindow, @selector(rootViewController));
    while (top) {
        id presented = ((id (*)(id, SEL))objc_msgSend)(top, @selector(presentedViewController));
        if (!presented) break;
        top = presented;
    }
    return top;
}

// POST the user's answer (password, or cancelled) back to the bridge.
static void ARSubmitAuthAnswer(long dialogId, NSString *password, BOOL cancelled) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @try {
            NSMutableDictionary *p = [NSMutableDictionary dictionary];
            p[@"id"] = @(dialogId);
            p[@"cancelled"] = @(cancelled);
            if (!cancelled && password) p[@"password"] = password;
            NSData *body = [NSJSONSerialization dataWithJSONObject:p options:0 error:NULL];
            NSInteger status = -1;
            ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/authdialog/submit"],
                       @{@"Content-Type": @"application/json"}, body, &status);
            ar_log(@"AUTHDLG submit id=%ld cancelled=%d -> status=%ld",
                   dialogId, cancelled, (long)status);
        } @catch (__unused NSException *e) {}
    });
}

// Build and present the password UIAlertController on the main thread.
static void ARPresentAuthDialog(NSDictionary *dlg) {
    Class ACCls = NSClassFromString(@"UIAlertController");
    Class AACls = NSClassFromString(@"UIAlertAction");
    if (!ACCls || !AACls) { ar_log(@"AUTHDLG present: UIKit classes missing"); return; }
    id top = ARTopViewController();
    if (!top) { ar_log(@"AUTHDLG present: no top view controller yet"); gAuthPresenting = NO; return; }

    long dialogId = [dlg[@"id"] respondsToSelector:@selector(longValue)] ? [dlg[@"id"] longValue] : -1;
    NSString *title = [dlg[@"message"] isKindOfClass:[NSString class]] ? dlg[@"message"] : @"Sign In Required";
    NSString *msg   = [dlg[@"explanation"] isKindOfClass:[NSString class]] ? dlg[@"explanation"] : @"";
    msg = [msg stringByReplacingOccurrencesOfString:@"%%appleId%%" withString:@"your Apple Account"];
    NSString *okStr = [dlg[@"okButtonString"] isKindOfClass:[NSString class]] ? dlg[@"okButtonString"] : @"OK";
    NSString *cxStr = [dlg[@"cancelButtonString"] isKindOfClass:[NSString class]] ? dlg[@"cancelButtonString"] : @"Cancel";

    // alertControllerWithTitle:message:preferredStyle: (UIAlertControllerStyleAlert = 1)
    id alert = ((id (*)(id, SEL, id, id, NSInteger))objc_msgSend)(
        ACCls, @selector(alertControllerWithTitle:message:preferredStyle:), title, msg, (NSInteger)1);

    // Secure password text field.
    void (^tfConfig)(id) = ^(id tf) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(tf, @selector(setSecureTextEntry:), YES);
        ((void (*)(id, SEL, id))objc_msgSend)(tf, @selector(setPlaceholder:), @"Password");
    };
    ((void (*)(id, SEL, id))objc_msgSend)(alert, @selector(addTextFieldWithConfigurationHandler:), tfConfig);

    // OK action (UIAlertActionStyleDefault = 0) — read the typed password, submit.
    __weak id weakAlert = alert;
    void (^okHandler)(id) = ^(id action) {
        (void)action;
        NSString *pw = nil;
        id strongAlert = weakAlert;
        @try {
            id tfs = strongAlert ? ((id (*)(id, SEL))objc_msgSend)(strongAlert, @selector(textFields)) : nil;
            if ([tfs isKindOfClass:[NSArray class]] && [(NSArray *)tfs count]) {
                id tf0 = [(NSArray *)tfs firstObject];
                pw = ((id (*)(id, SEL))objc_msgSend)(tf0, @selector(text));
            }
        } @catch (__unused NSException *e) {}
        gAuthPresenting = NO;
        ARSubmitAuthAnswer(dialogId, pw, NO);
    };
    id okAction = ((id (*)(id, SEL, id, NSInteger, id))objc_msgSend)(
        AACls, @selector(actionWithTitle:style:handler:), okStr, (NSInteger)0, okHandler);

    // Cancel action (UIAlertActionStyleCancel = 2).
    void (^cxHandler)(id) = ^(id action) {
        (void)action;
        gAuthPresenting = NO;
        ARSubmitAuthAnswer(dialogId, nil, YES);
    };
    id cxAction = ((id (*)(id, SEL, id, NSInteger, id))objc_msgSend)(
        AACls, @selector(actionWithTitle:style:handler:), cxStr, (NSInteger)2, cxHandler);

    ((void (*)(id, SEL, id))objc_msgSend)(alert, @selector(addAction:), okAction);
    ((void (*)(id, SEL, id))objc_msgSend)(alert, @selector(addAction:), cxAction);
    ((void (*)(id, SEL, id, BOOL, id))objc_msgSend)(
        top, @selector(presentViewController:animated:completion:), alert, YES, (id)nil);
    ar_log(@"AUTHDLG present: showing password sheet id=%ld on %@", dialogId, NSStringFromClass([top class]));
}

// Poll the bridge once for a pending dialog (runs off the main thread).
static void ARPollAuthDialog(void) {
    @try {
        NSInteger status = -1;
        NSData *resp = ARHTTPGet([ARMescalBaseURL() stringByAppendingString:@"/v1/authdialog/current"], &status);
        if (status != 200 || !resp) return;
        id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
        if (![j isKindOfClass:[NSDictionary class]]) return;
        NSDictionary *d = j;
        if (![d[@"kind"] isKindOfClass:[NSString class]] ||
            [d[@"kind"] caseInsensitiveCompare:@"authorization"] != NSOrderedSame) return;
        long dialogId = [d[@"id"] respondsToSelector:@selector(longValue)] ? [d[@"id"] longValue] : -1;
        if (dialogId < 0 || dialogId == gLastShownAuthId) return;
        if (gAuthPresenting) return;
        gLastShownAuthId = dialogId;
        gAuthPresenting = YES;
        dispatch_async(dispatch_get_main_queue(), ^{ ARPresentAuthDialog(d); });
    } @catch (__unused NSException *e) {}
}

static dispatch_source_t gAuthPollTimer = NULL;
static void ARInstallAuthDialogPresenter(void) {
    if (gAuthPollTimer) return;
    if (!ARIsAppStoreUI() || !ARAuthDialogRelay()) return;
    dispatch_queue_t q = dispatch_queue_create("com.vphone.authdlg.poll", DISPATCH_QUEUE_SERIAL);
    gAuthPollTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
    dispatch_source_set_timer(gAuthPollTimer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                              (uint64_t)(1.2 * NSEC_PER_SEC), (uint64_t)(0.3 * NSEC_PER_SEC));
    dispatch_source_set_event_handler(gAuthPollTimer, ^{ ARPollAuthDialog(); });
    dispatch_resume(gAuthPollTimer);
    ar_log(@"AUTHDLG presenter installed — polling %@/v1/authdialog/current", ARMescalBaseURL());
}

// --- B/M3 instrumentation: learn the native authenticate chain's runtime API ---
// buyProduct's authorization is resolved by ISStoreAuthenticateOperation ->
// AMSAuthenticateTask -> AKAppleIDAuthenticationController, which turn the typed
// password into the credential the store accepts (NOT the raw GrandSlam PET). We
// can't hook what we can't see, so dump these classes' methods/properties once.
static void ARDumpClassAPI(NSString *clsName) {
    Class c = NSClassFromString(clsName);
    if (!c) { ar_log(@"AUTHAPI %@ = (absent)", clsName); return; }
    unsigned int n = 0, pn = 0;
    Method *ms = class_copyMethodList(c, &n);
    NSMutableArray *names = [NSMutableArray array];
    for (unsigned i = 0; i < n; i++) [names addObject:NSStringFromSelector(method_getName(ms[i]))];
    if (ms) free(ms);
    objc_property_t *ps = class_copyPropertyList(c, &pn);
    NSMutableArray *props = [NSMutableArray array];
    for (unsigned i = 0; i < pn; i++) [props addObject:@(property_getName(ps[i]))];
    if (ps) free(ps);
    ar_log(@"AUTHAPI %@ (%u m) methods=[%@] props=[%@]", clsName, n,
           [names componentsJoinedByString:@" "], [props componentsJoinedByString:@" "]);
}

// List loaded class names containing a substring (to find the kbsync generator).
static void ARListClassesMatching(NSString *needle) {
    unsigned int n = 0;
    Class *list = objc_copyClassList(&n);
    NSMutableArray *names = [NSMutableArray array];
    for (unsigned i = 0; i < n; i++) {
        const char *nm = class_getName(list[i]);
        if (!nm) continue;
        NSString *s = @(nm);
        if ([s rangeOfString:needle options:NSCaseInsensitiveSearch].location != NSNotFound)
            [names addObject:s];
    }
    if (list) free(list);
    ar_log(@"AUTHAPI classes~'%@' (%lu) = [%@]", needle, (unsigned long)names.count,
           [names componentsJoinedByString:@" "]);
}

static void ARDumpAuthClasses(void) {
    static BOOL done = NO;
    if (done) return;
    if (!NSClassFromString(@"AMSAuthenticateTask")) return;   // AMS not loaded yet; retry later
    done = YES;
    ARListClassesMatching(@"keybag");
    ARListClassesMatching(@"kbsync");
    ARListClassesMatching(@"KeyBagSync");
    NSArray *cls = @[@"AMSAuthenticateTask", @"AMSAuthenticateTaskCoordinator",
                     @"AMSAuthenticateRequest", @"AMSAuthenticateResult", @"AMSAuthenticateOptions",
                     @"AMSUIAuthenticateTask", @"AMSUIAuthenticateTaskCoordinator",
                     @"AMSHandleDialogResultTask", @"AMSFinanceAuthenticateResponse",
                     @"AMSDialogResult", @"AMSDialog", @"AMSDialogContext",
                     @"AKAppleIDAuthenticationController", @"ISStoreAuthenticateOperation",
                     @"ISStoreAuthenticationChallenge",
                     @"AMSKeybag", @"SSKeybagRequest", @"SSVKeybagSyncRequest", @"CNMobileKeyBag"];
    for (NSString *c in cls) ARDumpClassAPI(c);
    ar_log(@"AUTHAPI dump complete");
}

// --- B/M3 phase-2a: observe the native authenticate chain to see if/where it
// fires on the guest when buyProduct returns the authorization dialog. Observe
// only (log + call orig). Keys read via KVC (they are declared properties). ---
static IMP orig_amsAuthPerform = NULL;
static id hooked_amsAuthPerform(id self, SEL _cmd) {
    @try {
        id rp = nil, pw = nil, alt = nil, ds = nil;
        @try { rp = [self valueForKey:@"rawPassword"]; } @catch (__unused NSException *e) {}
        @try { pw = [self valueForKey:@"password"]; } @catch (__unused NSException *e) {}
        @try { alt = [self valueForKey:@"altDSID"]; } @catch (__unused NSException *e) {}
        @try { ds = [self valueForKey:@"DSID"]; } @catch (__unused NSException *e) {}
        ar_log(@"AUTHOBS AMSAuthenticateTask performAuthentication rawPassword=%@ password=%@ altDSID=%@ DSID=%@",
               [rp isKindOfClass:[NSString class]] && [rp length] ? @"<set>" : @"<nil>",
               [pw isKindOfClass:[NSString class]] && [pw length] ? @"<set>" : @"<nil>",
               alt ?: @"", ds ?: @"");
    } @catch (__unused NSException *e) {}
    return orig_amsAuthPerform ? ((id (*)(id, SEL))orig_amsAuthPerform)(self, _cmd) : nil;
}

static IMP orig_amsFinancePerform = NULL;
static id hooked_amsFinancePerform(id self, SEL _cmd, id taskInfo, id completion) {
    @try { ar_log(@"AUTHOBS AMSFinanceAuthenticateResponse performWithTaskInfo: (dialog->authenticate entry)"); }
    @catch (__unused NSException *e) {}
    return orig_amsFinancePerform
        ? ((id (*)(id, SEL, id, id))orig_amsFinancePerform)(self, _cmd, taskInfo, completion) : nil;
}

static IMP orig_amsCoordHandle = NULL;
static id hooked_amsCoordHandle(id self, SEL _cmd, id req) {
    @try { ar_log(@"AUTHOBS AMSAuthenticateTaskCoordinator handleRequest: fired"); }
    @catch (__unused NSException *e) {}
    return orig_amsCoordHandle ? ((id (*)(id, SEL, id))orig_amsCoordHandle)(self, _cmd, req) : nil;
}

static IMP orig_amsHandleDlgPerform = NULL;
static id hooked_amsHandleDlgPerform(id self, SEL _cmd) {
    @try {
        id result = nil, tfv = nil, sel = nil;
        @try { result = [self valueForKey:@"result"]; } @catch (__unused NSException *e) {}
        @try { tfv = result ? [result valueForKey:@"textfieldValues"] : nil; } @catch (__unused NSException *e) {}
        @try { sel = result ? [result valueForKey:@"selectedActionIdentifier"] : nil; } @catch (__unused NSException *e) {}
        ar_log(@"AUTHOBS AMSHandleDialogResultTask perform selected=%@ textfieldValues=%@",
               sel ?: @"<nil>",
               [tfv respondsToSelector:@selector(count)] ? [NSString stringWithFormat:@"%lu field(s)", (unsigned long)[tfv count]] : @"<nil>");
    } @catch (__unused NSException *e) {}
    return orig_amsHandleDlgPerform ? ((id (*)(id, SEL))orig_amsHandleDlgPerform)(self, _cmd) : nil;
}

// -[AMSAuthenticateTask _finishWithVerifiedAccount:andAuthKitUpdateResult:] — the
// success callback. Method args (not block params) are properly authenticated, so
// we can read them safely (no PAC crash). Logs the verified account + the AuthKit
// update result, which carries the refreshed credential/tokens.
static IMP orig_amsFinishVerified = NULL;
static id hooked_amsFinishVerified(id self, SEL _cmd, id account, id authKitUpdateResult) {
    @try {
        ar_log(@"NAUTH _finishWithVerifiedAccount account=%@",
               account ? ARDescribeObj(account) : @"<nil>");
        ar_log(@"NAUTH _finishWithVerifiedAccount authKitUpdateResult=%@",
               authKitUpdateResult ? ARDescribeObj(authKitUpdateResult) : @"<nil>");
    } @catch (__unused NSException *e) {}
    // Regular (system-driven) flow: once the account verifies, the captured
    // AMSAuthenticateResult.serverResponse carries the 32-char passwordToken the
    // buyProduct needs. Cache it (same as the authDialog path) so the next buyProduct
    // injection attaches it as the body passwordToken + X-Apple-TID-Action. No authDialog.
    @try {
        id sr = gNAuthResult ? [gNAuthResult valueForKey:@"serverResponse"] : nil;
        if ([sr isKindOfClass:[NSDictionary class]]) {
            NSString *pt = [sr[@"passwordToken"] isKindOfClass:[NSString class]] ? sr[@"passwordToken"] : nil;
            NSString *ds = [sr[@"dsPersonId"] isKindOfClass:[NSString class]] ? sr[@"dsPersonId"]
                           : ([sr[@"altDsid"] isKindOfClass:[NSString class]] ? sr[@"altDsid"] : nil);
            if (pt.length) {
                @synchronized (@"ARAuthWait") { gAuthToken = [pt copy]; if (ds.length) gAuthDsid = [ds copy]; }
                ar_log(@"AUTHZ native passwordToken cached from verified result (len=%lu) — buyProduct will carry it",
                       (unsigned long)pt.length);
            } else {
                ar_log(@"AUTHZ verified result serverResponse has no passwordToken");
            }
        }
    } @catch (__unused NSException *e) {}
    return orig_amsFinishVerified
        ? ((id (*)(id, SEL, id, id))orig_amsFinishVerified)(self, _cmd, account, authKitUpdateResult) : nil;
}

// Capture the AMSAuthenticateResult at init (an authenticated self pointer we can
// safely message afterwards) so we can read its editToken / authenticationResults —
// which the promise never exposes via a getter and whose block param is PAC-signed.
static IMP orig_authResultInit = NULL;
static id hooked_authResultInit(id self, SEL _cmd, id account) {
    id r = orig_authResultInit
        ? ((id (*)(id, SEL, id))orig_authResultInit)(self, _cmd, account) : self;
    @try { gNAuthResult = r; ar_log(@"NAUTH captured AMSAuthenticateResult instance"); }
    @catch (__unused NSException *e) {}
    return r;
}

// Cross-process relay of the 32-char passwordToken: the authenticate (and the
// serverResponse getter) runs in the App Store app, but buyProduct runs in appstored
// (a different process -> gAuthToken does not cross). Stash the token in a shared file
// under the Caches dir (same dir as the tweak log, visible to every process) so
// appstored's buyProduct injection can pick it up.
#define PWTOK_PATH @"/var/mobile/Library/Caches/com.vphone.pwtok"
static void ARWritePwTok(NSString *tok, NSString *dsid) {
    @try {
        if (!tok.length) return;
        NSString *blob = [NSString stringWithFormat:@"%@\n%@", tok, dsid ?: @""];
        [blob writeToFile:PWTOK_PATH atomically:YES encoding:NSUTF8StringEncoding error:nil];
    } @catch (__unused NSException *e) {}
}
static NSString *ARReadPwTok(NSString **outDsid) {
    @try {
        NSString *blob = [NSString stringWithContentsOfFile:PWTOK_PATH encoding:NSUTF8StringEncoding error:nil];
        if (!blob.length) return nil;
        NSArray *lines = [blob componentsSeparatedByString:@"\n"];
        NSString *tok = lines.count > 0 ? lines[0] : nil;
        if (outDsid && lines.count > 1) *outDsid = lines[1];
        return tok.length ? tok : nil;
    } @catch (__unused NSException *e) { return nil; }
}

// Capture the 32-char serverResponse.passwordToken at the moment the getter returns it
// (the dict is populated here, not yet at _finishWithVerifiedAccount). Cache it into
// gAuthToken so the next buyProduct injection attaches it (body passwordToken +
// X-Apple-TID-Action). Regular system-driven flow — no authDialog needed.
static IMP orig_authResultServerResponse = NULL;
static id hooked_authResultServerResponse(id self, SEL _cmd) {
    id sr = orig_authResultServerResponse
        ? ((id (*)(id, SEL))orig_authResultServerResponse)(self, _cmd) : nil;
    @try {
        if ([sr isKindOfClass:[NSDictionary class]]) {
            NSString *pt = [sr[@"passwordToken"] isKindOfClass:[NSString class]] ? sr[@"passwordToken"] : nil;
            NSString *ds = [sr[@"dsPersonId"] isKindOfClass:[NSString class]] ? sr[@"dsPersonId"]
                           : ([sr[@"altDsid"] isKindOfClass:[NSString class]] ? sr[@"altDsid"] : nil);
            if (pt.length) {
                @synchronized (@"ARAuthWait") { gAuthToken = [pt copy]; if (ds.length) gAuthDsid = [ds copy]; }
                ARWritePwTok(pt, ds);
                ar_log(@"AUTHZ passwordToken cached from serverResponse getter (len=%lu) — relayed to appstored via file",
                       (unsigned long)pt.length);
            }
            // DIAG: dump EVERY field the authenticate produced, ONCE, to find any authorization
            // signature / PET / token beyond passwordToken. GUARDED against re-entrancy: reading
            // editToken/authenticationResults re-enters serverResponse (they are derived from it),
            // which without the guard recurses until the stack overflows (it crashed the App Store).
            {
                static __thread int inAuthDump = 0;
                static BOOL authDumped = NO;
                if (!inAuthDump && !authDumped) {
                    inAuthDump = 1;
                    @try {
                        NSMutableString *dump = [NSMutableString string];
                        [dump appendFormat:@"serverResponse keys: %@\n", [[sr allKeys] componentsJoinedByString:@", "]];
                        [dump appendFormat:@"serverResponse: %@\n\n", [sr description]];
                        for (NSString *k in @[@"authenticationResults", @"editToken", @"authKitUpdateResult", @"account"]) {
                            @try { id v = [self valueForKey:k];
                                   [dump appendFormat:@"%@: %@\n\n", k, v ? [v description] : @"<nil>"]; }
                            @catch (__unused NSException *e) { [dump appendFormat:@"%@: <err>\n\n", k]; }
                        }
                        [dump writeToFile:AUTHRES_PATH atomically:YES encoding:NSUTF8StringEncoding error:NULL];
                        authDumped = YES;
                        ar_log(@"AUTHZ full AMSAuthenticateResult dumped to authres.txt (sr keys=%lu)", (unsigned long)[[sr allKeys] count]);
                    } @catch (__unused NSException *e) {}
                    inAuthDump = 0;
                }
            }
        }
    } @catch (__unused NSException *e) {}
    return sr;
}

// DIAG: trace every X-Apple-*/X-Token header set on a buyProduct request, to see whether
// StoreKit ever attaches a transaction-authorization signature and where X-Token comes from.
static IMP orig_setValueForHeader = NULL;
static void hooked_setValueForHeader(id self, SEL _cmd, id value, id field) {
    @try {
        NSString *f = [field isKindOfClass:[NSString class]] ? field : nil;
        if (f && ([f hasPrefix:@"X-Apple-"] || [f caseInsensitiveCompare:@"X-Token"] == NSOrderedSame)) {
            NSString *u = nil;
            @try { id url = ((id (*)(id, SEL))objc_msgSend)(self, NSSelectorFromString(@"URL"));
                   if ([url respondsToSelector:@selector(absoluteString)]) u = [url absoluteString]; } @catch (__unused NSException *e) {}
            if (u && ([u rangeOfString:@"buyProduct"].location != NSNotFound || [u rangeOfString:@"MZBuy"].location != NSNotFound)) {
                NSString *v = [value isKindOfClass:[NSString class]] ? value : [value description];
                if (v.length > 90) v = [v substringToIndex:90];
                ar_log(@"HDRSET %@ = %@", f, v ?: @"<nil>");
            }
        }
    } @catch (__unused NSException *e) {}
    if (orig_setValueForHeader) ((void (*)(id, SEL, id, id))orig_setValueForHeader)(self, _cmd, value, field);
}

static void ARInstallAuthObserve(void) {
    static BOOL done = NO;
    if (done) return;
    Class t = NSClassFromString(@"AMSAuthenticateTask");
    if (!t) return;                         // AMS not loaded yet; retry later
    done = YES;
    ARReplaceInstanceMethod(t, NSSelectorFromString(@"performAuthentication"),
                            (IMP)hooked_amsAuthPerform, (IMP *)&orig_amsAuthPerform);
    ARReplaceInstanceMethod(t, NSSelectorFromString(@"_finishWithVerifiedAccount:andAuthKitUpdateResult:"),
                            (IMP)hooked_amsFinishVerified, (IMP *)&orig_amsFinishVerified);
    Class rc = NSClassFromString(@"AMSAuthenticateResult");
    if (rc) ARReplaceInstanceMethod(rc, NSSelectorFromString(@"initWithAccount:"),
                                    (IMP)hooked_authResultInit, (IMP *)&orig_authResultInit);
    if (rc) ARReplaceInstanceMethod(rc, NSSelectorFromString(@"serverResponse"),
                                    (IMP)hooked_authResultServerResponse, (IMP *)&orig_authResultServerResponse);
    Class mr = NSClassFromString(@"NSMutableURLRequest");
    if (mr) ARReplaceInstanceMethod(mr, @selector(setValue:forHTTPHeaderField:),
                                    (IMP)hooked_setValueForHeader, (IMP *)&orig_setValueForHeader);
    Class fr = NSClassFromString(@"AMSFinanceAuthenticateResponse");
    if (fr) ARReplaceInstanceMethod(fr, NSSelectorFromString(@"performWithTaskInfo:completionHandler:"),
                                    (IMP)hooked_amsFinancePerform, (IMP *)&orig_amsFinancePerform);
    Class co = NSClassFromString(@"AMSAuthenticateTaskCoordinator");
    if (co) ARReplaceInstanceMethod(co, NSSelectorFromString(@"handleRequest:"),
                                    (IMP)hooked_amsCoordHandle, (IMP *)&orig_amsCoordHandle);
    Class hd = NSClassFromString(@"AMSHandleDialogResultTask");
    if (hd) ARReplaceInstanceMethod(hd, NSSelectorFromString(@"perform"),
                                    (IMP)hooked_amsHandleDlgPerform, (IMP *)&orig_amsHandleDlgPerform);
    ar_log(@"AUTHOBS installed native authenticate observers");
}

// Mint the SEP-attested afds on the phone for THIS purchase context. The guest has
// no SEP, so its own FDS generation fails; we capture the purchase bag/logKey/adamId
// from the guest's AMSGenerateFDSTask and ask the phone (via the bridge) to mint the
// afds with that context, then cache it for injection into the buyProduct body.
static void ARMintAfds(NSString *bagJSON, NSString *logKey, NSString *adamId) {
    @synchronized (@"ARAfds") { if (gAfds || gAfdsMinting) return; gAfdsMinting = YES; }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @try {
            NSMutableDictionary *p = [NSMutableDictionary dictionary];
            if (adamId.length)  p[@"adamId"]  = adamId;
            if (logKey.length)  p[@"logKey"]  = logKey;
            if (bagJSON.length) p[@"bag"]     = bagJSON;   // already-JSON string
            // Mint the afds for THIS guest purchase context. altDSID lets the phone
            // sign for the same Apple ID. NOTE: natural mode (fdsMintNatural) hangs/
            // crashes the phone appstored (rpc never returns) -> disabled. synthetic is
            // opt-in below.
            NSString *alt = nil; @synchronized (@"ARAuthWait") { alt = gAuthDsid; }
            if (alt.length) p[@"altDSID"] = alt;
            if (gAfdsSynthetic) p[@"synthetic"] = @YES;
            NSData *body = [NSJSONSerialization dataWithJSONObject:p options:0 error:NULL];
            NSInteger status = -1;
            NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/afds/auto"],
                                      @{@"Content-Type": @"application/json"}, body, &status);
            NSString *afds = nil;
            if (status == 200 && resp) {
                id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
                if ([j isKindOfClass:[NSDictionary class]]) {
                    if ([j[@"ok"] boolValue] && [j[@"afds"] isKindOfClass:[NSString class]])
                        afds = j[@"afds"];
                    ar_log(@"AFDS mint -> ok=%@ bytes=%@ via=%@ err=%@ detail=%@", j[@"ok"], j[@"bytes"], j[@"via"] ?: @"?", j[@"error"] ?: @"", j[@"detail"] ?: @"");
                }
            } else {
                ar_log(@"AFDS mint HTTP status=%ld", (long)status);
            }
            @synchronized (@"ARAfds") { if (afds.length) gAfds = [afds copy]; gAfdsMinting = NO; }
            if (afds.length) ar_log(@"AFDS cached (%lu hex) — retap Get to inject into buyProduct body",
                                    (unsigned long)afds.length);
        } @catch (__unused NSException *e) { @synchronized (@"ARAfds") { gAfdsMinting = NO; } }
    });
}

// Fetch the SEP-backed keybag-sync (kbsync) blob from the phone via the bridge
// (/v1/keybag/sync -> AMSKeybag keybagSyncDataWithAccountID:transactionType:1). The
// guest has no FairPlay context so it cannot produce kbsync; the phone can. Cached
// as base64 for injection into the buyProduct body. Async; retap Get once ready.
static void ARFetchKbsync(void) {
    @synchronized (@"ARKbsync") { if (gKbsync || gKbsyncFetching) return; gKbsyncFetching = YES; }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @try {
            NSData *body = [NSJSONSerialization dataWithJSONObject:@{@"transactionType": @1} options:0 error:NULL];
            NSInteger status = -1;
            NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/keybag/sync"],
                                      @{@"Content-Type": @"application/json"}, body, &status);
            NSString *kb = nil;
            if (status == 200 && resp) {
                id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
                if ([j isKindOfClass:[NSDictionary class]]) {
                    if ([j[@"ok"] boolValue] && [j[@"kbsync"] isKindOfClass:[NSString class]]) kb = j[@"kbsync"];
                    ar_log(@"KBSYNC fetch -> ok=%@ via=%@ len=%lu err=%@", j[@"ok"], j[@"via"] ?: @"?",
                           (unsigned long)[kb length], j[@"error"] ?: @"");
                }
            } else { ar_log(@"KBSYNC fetch HTTP status=%ld", (long)status); }
            @synchronized (@"ARKbsync") { if (kb.length) gKbsync = [kb copy]; gKbsyncFetching = NO; }
            if (kb.length) ar_log(@"KBSYNC cached (%lu b64) — retap Get to inject into buyProduct body", (unsigned long)kb.length);
        } @catch (__unused NSException *e) { @synchronized (@"ARKbsync") { gKbsyncFetching = NO; } }
    });
}

// Fetch the phone's media token (X-Token header value) from the bridge (/v1/xtoken).
// The guest's own X-Token is a different per-device token; the store authorizes the
// phone's. Cached for injection as the X-Token header on the buyProduct. Async.
static void ARFetchXToken(void) {
    @synchronized (@"ARXToken") { if (gXToken || gXTokenFetching) return; gXTokenFetching = YES; }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @try {
            NSInteger status = -1;
            NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/xtoken"],
                                      @{@"Content-Type": @"application/json"}, [NSData data], &status);
            NSString *xt = nil;
            if (status == 200 && resp) {
                id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
                if ([j isKindOfClass:[NSDictionary class]]) {
                    if ([j[@"ok"] boolValue] && [j[@"xtoken"] isKindOfClass:[NSString class]]) xt = j[@"xtoken"];
                    ar_log(@"XTOKEN fetch -> ok=%@ len=%lu err=%@", j[@"ok"], (unsigned long)[xt length], j[@"error"] ?: @"");
                }
            } else { ar_log(@"XTOKEN fetch HTTP status=%ld", (long)status); }
            @synchronized (@"ARXToken") { if (xt.length) gXToken = [xt copy]; gXTokenFetching = NO; }
            if (xt.length) ar_log(@"XTOKEN cached (%lu) — retap Get to inject as X-Token header", (unsigned long)xt.length);
        } @catch (__unused NSException *e) { @synchronized (@"ARXToken") { gXTokenFetching = NO; } }
    });
}

// Fetch the phone's store-session cookies (mz_at*, X-Dsid, …) from the bridge
// (/v1/cookies). Full session transplant into the guest's buyProduct Cookie header.
static void ARFetchCookies(void) {
    @synchronized (@"ARCookies") { if (gCookies || gCookiesFetching) return; gCookiesFetching = YES; }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @try {
            NSInteger status = -1;
            NSData *resp = ARHTTPPost([ARMescalBaseURL() stringByAppendingString:@"/v1/cookies"],
                                      @{@"Content-Type": @"application/json"}, [NSData data], &status);
            NSString *ck = nil;
            if (status == 200 && resp) {
                id j = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
                if ([j isKindOfClass:[NSDictionary class]]) {
                    if ([j[@"ok"] boolValue] && [j[@"cookie"] isKindOfClass:[NSString class]]) ck = j[@"cookie"];
                    ar_log(@"COOKIES fetch -> ok=%@ len=%lu count=%@", j[@"ok"], (unsigned long)[ck length], j[@"count"]);
                }
            } else { ar_log(@"COOKIES fetch HTTP status=%ld", (long)status); }
            @synchronized (@"ARCookies") { if (ck.length) gCookies = [ck copy]; gCookiesFetching = NO; }
            if (ck.length) ar_log(@"COOKIES cached (%lu) — retap Get to inject Cookie header", (unsigned long)ck.length);
        } @catch (__unused NSException *e) { @synchronized (@"ARCookies") { gCookiesFetching = NO; } }
    });
}

// -[AMSGenerateFDSTask runTask]: capture the purchase bag/logKey/adamId the guest
// uses, then mint the afds on the phone for that exact context (once).
// DIAG: one-shot dump of the FDS bag's ObjC-visible methods + ivars, to find how to
// read a Swift ASDAMSBag's contents (which keys enable AFDS-V2).
// DIAG: swizzle ASDAMSBag's ObjC typed getters to reveal which bag keys the FDS/buy
// flow actually reads (and their values), scoped to the FDS window. ASDAMSBag has no
// enumeration, so this is how we learn the keys to rebuild a minimal bag.
static IMP o_bagBool = NULL, o_bagStr = NULL, o_bagDict = NULL, o_bagArr = NULL, o_bagInt = NULL;
static BOOL h_bagBool(id self, SEL _cmd, id key) {
    BOOL r = o_bagBool ? ((BOOL (*)(id, SEL, id))o_bagBool)(self, _cmd, key) : NO;
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"BAGKEY bool %@ = %d", key, r);
    return r;
}
static id h_bagStr(id self, SEL _cmd, id key) {
    id r = o_bagStr ? ((id (*)(id, SEL, id))o_bagStr)(self, _cmd, key) : nil;
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"BAGKEY str %@ = %@", key, r);
    return r;
}
static id h_bagDict(id self, SEL _cmd, id key) {
    id r = o_bagDict ? ((id (*)(id, SEL, id))o_bagDict)(self, _cmd, key) : nil;
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"BAGKEY dict %@ = %@", key, r ? [r description] : @"nil");
    return r;
}
static id h_bagArr(id self, SEL _cmd, id key) {
    id r = o_bagArr ? ((id (*)(id, SEL, id))o_bagArr)(self, _cmd, key) : nil;
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"BAGKEY arr %@ = %@", key, r ? [r description] : @"nil");
    return r;
}
static NSInteger h_bagInt(id self, SEL _cmd, id key) {
    NSInteger r = o_bagInt ? ((NSInteger (*)(id, SEL, id))o_bagInt)(self, _cmd, key) : 0;
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"BAGKEY int %@ = %ld", key, (long)r);
    return r;
}
static void ARSwizzleBagGetters(id bag) {
    static BOOL done = NO;
    if (done || !bag) return; done = YES;
    @try {
        Class bc = object_getClass(bag);
        ARReplaceInstanceMethod(bc, @selector(boolForKey:),       (IMP)h_bagBool, (IMP *)&o_bagBool);
        ARReplaceInstanceMethod(bc, @selector(stringForKey:),     (IMP)h_bagStr,  (IMP *)&o_bagStr);
        ARReplaceInstanceMethod(bc, @selector(dictionaryForKey:), (IMP)h_bagDict, (IMP *)&o_bagDict);
        ARReplaceInstanceMethod(bc, @selector(arrayForKey:),      (IMP)h_bagArr,  (IMP *)&o_bagArr);
        ARReplaceInstanceMethod(bc, @selector(integerForKey:),    (IMP)h_bagInt,  (IMP *)&o_bagInt);
        ar_log(@"BAGKEY swizzled ASDAMSBag getters on %@", NSStringFromClass(bc));
    } @catch (__unused NSException *e) {}
}

static NSDictionary *ARBagToDict(id bag, int depth) {
    if (!bag || depth > 3) return nil;
    if ([bag isKindOfClass:[NSDictionary class]]) return bag;
    if ([bag respondsToSelector:@selector(allKeys)] && [bag respondsToSelector:@selector(objectForKey:)]) {
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        @try {
            NSArray *keys = ((id (*)(id, SEL))objc_msgSend)(bag, @selector(allKeys));
            for (id k in keys) {
                if (![k isKindOfClass:[NSString class]]) continue;
                id v = ((id (*)(id, SEL, id))objc_msgSend)(bag, @selector(objectForKey:), k);
                if ([v isKindOfClass:[NSString class]]) d[k] = v;
                else if ([v isKindOfClass:[NSNumber class]]) d[k] = [v stringValue];
                else if ([v isKindOfClass:[NSData class]]) d[k] = [v base64EncodedStringWithOptions:0];
                else if ([v isKindOfClass:[NSDictionary class]] || [v isKindOfClass:[NSArray class]]) d[k] = v;
                else if (v) d[k] = [v description];
            }
        } @catch (__unused NSException *e) {}
        if (d.count) return d;
    }
    for (NSString *acc in @[@"profile", @"processInfo"]) {
        if ([bag respondsToSelector:NSSelectorFromString(acc)]) {
            @try { id inner = ((id (*)(id, SEL))objc_msgSend)(bag, NSSelectorFromString(acc));
                   if (inner && inner != bag) { NSDictionary *d = ARBagToDict(inner, depth + 1); if (d.count) return d; } }
            @catch (__unused NSException *e) {}
        }
    }
    @try { id iv = [bag valueForKey:@"bag"]; if (iv && iv != bag) { NSDictionary *d = ARBagToDict(iv, depth + 1); if (d.count) return d; } }
    @catch (__unused NSException *e) {}
    return nil;
}

static void ARDumpBagClass(id bag) {
    static int dumps = 0;
    if (!bag || dumps >= 3) return; dumps++;
    @try {
        Class c = [bag class];
        ar_log(@"AFDS bag class=%@ super=%@", NSStringFromClass(c), NSStringFromClass([c superclass]));
        unsigned int n = 0; Method *ms = class_copyMethodList(c, &n);
        NSMutableArray *mn = [NSMutableArray array];
        for (unsigned i = 0; i < n && i < 80; i++) [mn addObject:NSStringFromSelector(method_getName(ms[i]))];
        if (ms) free(ms);
        ar_log(@"AFDS bag methods: %@", [mn componentsJoinedByString:@","]);
        unsigned int iv = 0; Ivar *ivs = class_copyIvarList(c, &iv);
        NSMutableArray *ivn = [NSMutableArray array];
        for (unsigned i = 0; i < iv && i < 60; i++) { const char *nm = ivar_getName(ivs[i]); if (nm) [ivn addObject:@(nm)]; }
        if (ivs) free(ivs);
        ar_log(@"AFDS bag ivars: %@", [ivn componentsJoinedByString:@","]);
        for (NSString *sel in @[@"dictionaryRepresentation", @"dictionary", @"allKeys", @"bag", @"underlyingBag", @"storage"]) {
            SEL se = NSSelectorFromString(sel);
            if ([bag respondsToSelector:se]) {
                @try { id v = ((id (*)(id, SEL))objc_msgSend)(bag, se);
                       ar_log(@"AFDS bag.%@ -> %@ (%@)", sel, NSStringFromClass([v class]),
                              [v respondsToSelector:@selector(count)] ? [NSString stringWithFormat:@"%lu", (unsigned long)((NSUInteger(*)(id,SEL))objc_msgSend)(v,@selector(count))] : @"?"); }
                @catch (__unused NSException *e) {}
            }
        }
    } @catch (__unused NSException *e) {}
}

static void ARProbeFPDI(void);   // fwd decl (defined after the FPDI trace hooks)
static IMP orig_fdsRunTask = NULL;
static id hooked_fdsRunTask(id self, SEL _cmd) {
    gFdsWinUntil = CFAbsoluteTimeGetCurrent() + 12.0;   // open FDS-SEP trace window
    @try {
        BOOL need = NO;
        @synchronized (@"ARAfds") { need = (!gAfds && !gAfdsMinting); }
        if (need) {
            NSString *logKey = nil, *bagJSON = nil, *adamId = nil;
            id bagObj = nil;
            @try { id lk = [self valueForKey:@"logKey"]; if ([lk isKindOfClass:[NSString class]]) logKey = lk; }
            @catch (__unused NSException *e) {}
            id bagInner = nil;
            @try {
                id bag = [self valueForKey:@"bag"];
                bagObj = bag; bagInner = bag;
                NSDictionary *bagd = ARBagToDict(bag, 0);
                if (bagd.count && [NSJSONSerialization isValidJSONObject:bagd]) {
                    NSData *bd = [NSJSONSerialization dataWithJSONObject:bagd options:0 error:NULL];
                    if (bd) bagJSON = [[NSString alloc] initWithData:bd encoding:NSUTF8StringEncoding];
                }
            } @catch (__unused NSException *e) {}
            if (logKey.length) {   // logKey like "BUY…/com.x:6473753684" -> trailing digits = adamId
                NSRange c = [logKey rangeOfString:@":" options:NSBackwardsSearch];
                if (c.location != NSNotFound) {
                    NSString *tail = [logKey substringFromIndex:c.location + 1];
                    if (tail.length) adamId = tail;
                }
            }
            ar_log(@"AFDS ctx: logKey=%@ adamId=%@ bagClass=%@ inner=%@ bagJSON=%luB", logKey ?: @"", adamId ?: @"",
                   bagObj ? NSStringFromClass([bagObj class]) : @"nil",
                   bagInner ? NSStringFromClass([bagInner class]) : @"nil", (unsigned long)bagJSON.length);
            if (!bagJSON.length && bagInner) { ARDumpBagClass(bagInner); ARSwizzleBagGetters(bagObj); }
            ARMintAfds(bagJSON, logKey, adamId);
            static BOOL gEnableFPDIProbe = NO;  // synthetic probe disabled: not faithful + log spam
            if (gEnableFPDIProbe) ARProbeFPDI();
        }
    } @catch (__unused NSException *e) {}
    return orig_fdsRunTask ? ((id (*)(id, SEL))orig_fdsRunTask)(self, _cmd) : nil;
}

// Hook the buyProduct REQUEST body. Observe-only until we have a minted afds; then
// inject afds + the dialog's confirmed scalar buyParams + hasConfirmedPaymentSheet/
// hasBeenAuthedForBuy/ageCheck into the plist body and set X-Apple-TID-Action:2 —
// the recipe the real phone's authorized resubmit used (SEP afds, no password token).
// IDFIX: present the real phone identity (matches the SEP/SAP + BAA cert) in
// request bodies, so Apple verifies the SAP-encrypted password against a device
// whose serial/guid actually match the SAP identity. Defaults decoded from the
// phone BAA cert; overridable via config phoneSerial / phoneStoreGuid.
static NSDictionary *ARFetchPhoneIdentity(void) {
    static NSDictionary *gId=nil; static dispatch_once_t once;
    dispatch_once(&once, ^{
        @try {
            NSInteger st=-1;
            NSData *r=ARHTTPGet([ARBaaBaseURL() stringByAppendingString:@"/v1/baa/identity"], &st);
            if (st==200 && r) {
                id j=[NSJSONSerialization JSONObjectWithData:r options:0 error:nil];
                if ([j isKindOfClass:[NSDictionary class]]) { gId=[j copy]; ar_log(@"IDFIX fetched phone identity from BAA: serial=%@ guid=%@", j[@"serial"], j[@"guid"]); }
            } else { ar_log(@"IDFIX identity fetch failed status=%ld", (long)st); }
        } @catch (__unused NSException *e) {}
    });
    return gId;
}
static NSString *ARPhoneSerial(void) {
    static NSString *v=nil; if (!v) {
        id c=ARConfigDict()[@"phoneSerial"];
        if ([c isKindOfClass:[NSString class]]&&[c length]) { v=[c copy]; return v; }
        id sn=ARFetchPhoneIdentity()[@"serial"];
        v=([sn isKindOfClass:[NSString class]]&&[sn length])?[sn copy]:@"F2MX5BCNJWLM";
    } return v;
}
static NSString *ARPhoneGuid(void) {
    static NSString *v=nil; if (!v) {
        id c=ARConfigDict()[@"phoneStoreGuid"];
        if ([c isKindOfClass:[NSString class]]&&[c length]) { v=[c copy]; return v; }
        id g=ARFetchPhoneIdentity()[@"guid"];
        v=([g isKindOfClass:[NSString class]]&&[g length])?[g copy]:@"00008015-0015699930F9A02E";
    } return v;
}

// ProductType spoof: OFF by default (changing the model can affect app capability
// checks). Enable with config spoofProductType=true; value from phoneProductType
// (default iPhone10,5). ModelNumber only spoofed if phoneModelNumber is set.
static BOOL ARSpoofProductType(void) {
    static BOOL loaded=NO, on=NO;
    if (!loaded) { id v=ARConfigDict()[@"spoofProductType"]; if (v) on=[v boolValue]; loaded=YES; }
    return on;
}
static NSString *ARPhoneProductType(void) {
    static NSString *v=nil; if (!v) {
        id c=ARConfigDict()[@"phoneProductType"];
        v=([c isKindOfClass:[NSString class]]&&[c length])?[c copy]:@"iPhone10,5";
    } return v;
}
static IMP orig_setHTTPBody = NULL;
static void hooked_setHTTPBody(id self, SEL _cmd, id body) {
    id newBody = body;
    @try {
        NSString *u = nil;
        @try {
            id url = ((id (*)(id, SEL))objc_msgSend)(self, NSSelectorFromString(@"URL"));
            if ([url respondsToSelector:@selector(absoluteString)]) u = [url absoluteString];
        } @catch (__unused NSException *e) {}
        BOOL isBuy = u && ([u rangeOfString:@"buyProduct"].location != NSNotFound ||
                           [u rangeOfString:@"MZBuy"].location != NSNotFound);
        if ([body isKindOfClass:[NSData class]]) {
            @try {
                id dd = [NSPropertyListSerialization propertyListWithData:body options:NSPropertyListMutableContainers format:NULL error:NULL];
                if ([dd isKindOfClass:[NSDictionary class]] && [dd respondsToSelector:@selector(setObject:forKey:)]) {
                    NSMutableDictionary *am = dd; BOOL ch=NO;
                    if (ARIdSpoofMG()) {
                    if ([am[@"serialNumber"] isKindOfClass:[NSString class]] && ![am[@"serialNumber"] isEqualToString:ARPhoneSerial()]) { am[@"serialNumber"]=ARPhoneSerial(); ch=YES; }
                    if ([am[@"guid"] isKindOfClass:[NSString class]] && ![am[@"guid"] isEqualToString:ARPhoneGuid()]) { am[@"guid"]=ARPhoneGuid(); ch=YES; }
                    }
                    if (ch) { NSData *anb=[NSPropertyListSerialization dataWithPropertyList:am format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
                              if (anb) { newBody=anb; body=anb; ar_log(@"IDFIX body serial+guid -> phone (url=%@)", u ?: @"(nil)"); } }
                }
            } @catch (__unused NSException *e) {}
        }
        // DIAG: trace the request sequence across every injected process, and capture the
        // body+headers of any authenticate/sign-in/authorize call (where the real Store
        // credential is minted) so we can see what the native flow does around buyProduct.
        if (u.length) {
            BOOL authish = ([u rangeOfString:@"authenticate" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [u rangeOfString:@"signIn" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [u rangeOfString:@"sign-in" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [u rangeOfString:@"authorize" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [u rangeOfString:@"MZFinance" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                            [u rangeOfString:@"parentalControls" options:NSCaseInsensitiveSearch].location != NSNotFound);
            if (isBuy || authish) ar_log(@"REQ url=%@%@", u, authish ? @" [AUTH]" : @"");
            if (authish) { @try {
                NSMutableString *dump = [NSMutableString string];
                [dump appendFormat:@"URL: %@\n", u];
                id hdrs = ((id (*)(id, SEL))objc_msgSend)(self, @selector(allHTTPHeaderFields));
                [dump appendFormat:@"HEADERS: %@\n", hdrs ? [hdrs description] : @"<none>"];
                NSData *bd = [body isKindOfClass:[NSData class]] ? body : nil;
                NSString *bs = nil;
                if (bd) { @try { id o = [NSPropertyListSerialization propertyListWithData:bd options:0 format:NULL error:NULL]; if (o) bs = [o description]; } @catch (__unused NSException *e) {}
                          if (!bs) { @try { bs = [[NSString alloc] initWithData:bd encoding:NSUTF8StringEncoding]; } @catch (__unused NSException *e) {} } }
                [dump appendFormat:@"BODY: %@\n", bs ?: @"<binary>"];
                [dump writeToFile:AUTHREQ_PATH atomically:YES encoding:NSUTF8StringEncoding error:NULL];
            } @catch (__unused NSException *e) {} }
        }
        if (isBuy) {
            NSData *d = [body isKindOfClass:[NSData class]] ? body : nil;
            NSString *afds = nil, *dlg = nil, *kbsync = nil;
            @synchronized (@"ARAfds") { afds = gAfds; }
            @synchronized (@"ARKbsync") { kbsync = gKbsync; }
            if (!kbsync) ARFetchKbsync();
            if (!gXToken) ARFetchXToken();
            if (!gCookies) ARFetchCookies();
            @synchronized (@"ARAuthRelay") { dlg = gDlgBuyParams; }
            id dict = d ? [NSPropertyListSerialization propertyListWithData:d
                              options:NSPropertyListMutableContainers format:NULL error:NULL] : nil;
            if ([dict isKindOfClass:[NSDictionary class]] &&
                [dict respondsToSelector:@selector(setObject:forKey:)]) {
                NSMutableDictionary *m = dict;
                if (!afds) {
                    NSString *aid = [m[@"appAdamId"] isKindOfClass:[NSString class]] ? m[@"appAdamId"]
                                  : ([m[@"salableAdamId"] isKindOfClass:[NSString class]] ? m[@"salableAdamId"] : nil);
                    ARMintAfds(nil, nil, aid);   // real-time /v1/afds/auto; guarded, async
                }
                // iOS-16 store-flow spoof: present as the phone (iPhone10,5 / iOS 16.7.16) so the
                // server serves the afds+kbsync flow, NOT the iOS-27 buyTokens/privacy-pass flow
                // that the iOS-16 phone cannot produce. Applied to EVERY buyProduct so even the
                // first dialog is iOS-16. Drops the iOS-27-only privacy-pass keys.
                if (gBuySpoof16) {
                    m[@"hardwareModel"] = @"iPhone10,5";
                    m[@"hardwareFamily"] = @"iPhone";
                    m[@"osVersion"] = @"16.7.16";
                    m[@"osBuildNumber"] = @"20H392";
                    m[@"os"] = @"iOS";
                    m[@"mtHardwareModel"] = @"iPhone10,5";
                    m[@"mtHardwareFamily"] = @"iPhone";
                    m[@"mtOsVersion"] = @"16.7.16";
                    m[@"mtOsBuildNumber"] = @"20H392";
                    m[@"mtOs"] = @"iOS";
                    m[@"mtPlatformDisplayStyle"] = @"ios";
                    [m removeObjectForKey:@"buyTokens"];
                    [m removeObjectForKey:@"buySignatureTypes"];
                    [m removeObjectForKey:@"publicInputComponents"];
                    [m removeObjectForKey:@"ad-network"];
                    m[@"ad-networks"] = @"(  )";
                    @try {
                        NSString *devId = ((NSString *(*)(id, SEL, id))objc_msgSend)(self, @selector(valueForHTTPHeaderField:), @"X-Mme-Device-Id");
                        if (devId.length) m[@"guid"] = devId;   // match the afds-attested device
                    } @catch (__unused NSException *e) {}
                }
                int overlaid = 0;
                if (dlg.length) {
                    for (NSString *pair in [dlg componentsSeparatedByString:@"&"]) {
                        NSRange eq = [pair rangeOfString:@"="];
                        if (eq.location == NSNotFound) continue;
                        NSString *k = [pair substringToIndex:eq.location];
                        NSString *v = [pair substringFromIndex:eq.location + 1];
                        k = [k stringByRemovingPercentEncoding] ?: k;
                        v = [v stringByRemovingPercentEncoding] ?: v;
                        if (gBuySpoof16 && ([k isEqualToString:@"buyTokens"] || [k isEqualToString:@"buySignatureTypes"] ||
                            [k isEqualToString:@"publicInputComponents"])) continue; // drop iOS-27 keys only when spoofing
                        NSString *t = [v stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                        if (t.length && ([t characterAtIndex:0] == '{' || [t characterAtIndex:0] == '(')) continue; // skip structured
                        if (k.length) { m[k] = v; overlaid++; }
                    }
                }
                NSString *ptok = nil;
                @synchronized (@"ARAuthWait") { ptok = gAuthToken; }
                if (!ptok.length) {
                    NSString *dsFromFile = nil;
                    NSString *fileTok = ARReadPwTok(&dsFromFile);
                    if (fileTok.length) {
                        @synchronized (@"ARAuthWait") { gAuthToken = [fileTok copy]; if (dsFromFile.length) gAuthDsid = [dsFromFile copy]; }
                        ptok = fileTok;
                        ar_log(@"AUTHZ passwordToken loaded from relay file (len=%lu)", (unsigned long)fileTok.length);
                    }
                }
                BOOL injected = NO;
                if (gBuySpoof16) {
                    // iOS-16 spoof path: match the phone's WORKING request = afds + kbsync
                    // (+ auth flags), NO passwordToken (the phone sends none with kbsync).
                    if (afds.length || kbsync.length || ptok.length) {
                        m[@"hasConfirmedPaymentSheet"] = @"true";
                        m[@"hasBeenAuthedForBuy"] = @"true";
                        m[@"ageCheck"] = @"true";
                        if (afds.length)   m[@"afds"]   = afds;
                        if (kbsync.length) m[@"kbsync"] = kbsync;
                        if (kbsync.length) [m removeObjectForKey:@"passwordToken"];
                        else if (ptok.length) m[@"passwordToken"] = ptok;
                        injected = YES;
                    }
                } else if (dlg.length) {
                    // Path A — native iOS-27 resubmit: send back EXACTLY what the server handed us in
                    // okButtonAction.buyParams. The scalar overlay above already set confirmedPaymentUUID
                    // + isInApp + the auth flags; the structured buyTokens/publicInputComponents/
                    // buySignatureTypes stay as the original plist arrays. The server's buyParams carry
                    // NO passwordToken and DROP kbsync, so match that exactly.
                    m[@"hasConfirmedPaymentSheet"] = @"true";
                    m[@"hasBeenAuthedForBuy"] = @"true";
                    m[@"ageCheck"] = @"true";
                    [m removeObjectForKey:@"kbsync"];
                    if (ptok.length) { m[@"passwordToken"] = ptok; ar_log(@"BUYINJECT native passwordToken supplied (len=%lu)", (unsigned long)ptok.length); }
                    else { [m removeObjectForKey:@"passwordToken"]; }
                    injected = YES;
                }
                if (ARDt1Store()) {
                    NSString *devIdB = nil;
                    @try { devIdB = ((NSString *(*)(id, SEL, id))objc_msgSend)(self, @selector(valueForHTTPHeaderField:), @"X-Mme-Device-Id"); } @catch (__unused NSException *e) {}
                    NSString *g12 = ARStoreGuid12(devIdB ?: @"");
                    if (g12.length) m[@"guid"] = g12;
                    m[@"hasBeenAuthedForBuy"] = @"true";
                    m[@"hasConfirmedPaymentSheet"] = @"true";
                    m[@"ageCheck"] = @"true";
                    [m removeObjectForKey:@"kbsync"];
                    // dt:1 server replies MZCommerce.ASN.MissingPasswordToken (m-allowed=1, isFree=1):
                    // supply the passwordToken (captured by the authDialog/authenticate hooks) instead of dropping it.
                    if (ptok.length) { m[@"passwordToken"] = ptok; ar_log(@"BUYINJECT dt:1 passwordToken supplied (len=%lu)", (unsigned long)ptok.length); }
                    else { [m removeObjectForKey:@"passwordToken"]; ar_log(@"BUYINJECT dt:1 no passwordToken yet (authenticate once, then retap Get)"); }
                }
                m[@"serialNumber"] = ARPhoneSerial();
                m[@"guid"] = ARPhoneGuid();
                ar_log(@"IDFIX buyProduct serial=%@ guid=%@", ARPhoneSerial(), ARPhoneGuid());
                NSData *nb = [NSPropertyListSerialization dataWithPropertyList:m
                                 format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
                if (nb) {
                    newBody = nb;
                    @try { NSString *bodyStr = [[NSString alloc] initWithData:nb encoding:NSUTF8StringEncoding];
                           if (bodyStr) [bodyStr writeToFile:BUYBODY_PATH atomically:YES encoding:NSUTF8StringEncoding error:NULL]; } @catch (__unused NSException *e) {}  // DIAG
                    if (injected) { @try {
                        ((void (*)(id, SEL, id, id))objc_msgSend)(self, @selector(setValue:forHTTPHeaderField:),
                            @"2", @"X-Apple-TID-Action");
                    } @catch (__unused NSException *e) {} }
                    @try { // IDFIX: align buyProduct URL guid to the phone (match body + SAP)
                        id urlo = ((id (*)(id, SEL))objc_msgSend)(self, @selector(URL));
                        NSString *abs = [urlo respondsToSelector:@selector(absoluteString)] ? [urlo absoluteString] : nil;
                        NSString *pg = ARPhoneGuid();
                        if (pg.length && abs.length) {
                            NSRange g = [abs rangeOfString:@"guid="];
                            if (g.location != NSNotFound) {
                                NSUInteger st = g.location + 5;
                                NSRange amp = [abs rangeOfString:@"&" options:0 range:NSMakeRange(st, abs.length - st)];
                                NSUInteger en = (amp.location == NSNotFound) ? abs.length : amp.location;
                                if (![[abs substringWithRange:NSMakeRange(st, en-st)] isEqualToString:pg]) {
                                    NSString *newAbs = [NSString stringWithFormat:@"%@%@%@", [abs substringToIndex:st], pg, [abs substringFromIndex:en]];
                                    id nu = [NSURL URLWithString:newAbs];
                                    if (nu) { ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setURL:), nu);
                                              ar_log(@"IDFIX buyProduct URL guid -> %@", pg); }
                                }
                            }
                        }
                    } @catch (__unused NSException *e) {}
                    if (gBuySpoof16) { @try {
                        ((void (*)(id, SEL, id, id))objc_msgSend)(self, @selector(setValue:forHTTPHeaderField:),
                            @"AppStore/3.0 iOS/16.7.16 model/iPhone10,5 hwp/t8015 build/20H392 (6; dt:161) AMS/1", @"User-Agent");
                        ((void (*)(id, SEL, id, id))objc_msgSend)(self, @selector(setValue:forHTTPHeaderField:),
                            @"143450-7,29", @"X-Apple-Store-Front");
                        ((void (*)(id, SEL, id, id))objc_msgSend)(self, @selector(setValue:forHTTPHeaderField:),
                            @"iPhone10,5 iPhone9,2", @"X-Apple-TA-Device");
                        ((void (*)(id, SEL, id, id))objc_msgSend)(self, @selector(setValue:forHTTPHeaderField:),
                            @"FB", @"X-Apple-TID-Action");
                        @try {
                            NSString *xt = nil; @synchronized (@"ARXToken") { xt = gXToken; }
                            if (xt.length) { ((void (*)(id, SEL, id, id))objc_msgSend)(self, @selector(setValue:forHTTPHeaderField:), xt, @"X-Token");
                                              ar_log(@"BUYINJECT X-Token set from phone media token (%lu)", (unsigned long)xt.length); }
                        } @catch (__unused NSException *e) {}
                        @try {
                            NSString *ck = nil; @synchronized (@"ARCookies") { ck = gCookies; }
                            if (ck.length) { ((void (*)(id, SEL, id, id))objc_msgSend)(self, @selector(setValue:forHTTPHeaderField:), ck, @"Cookie");
                                              ar_log(@"BUYINJECT Cookie set from phone session (%lu)", (unsigned long)ck.length); }
                        } @catch (__unused NSException *e) {}
                        @try {
                            NSString *devId = ((NSString *(*)(id, SEL, id))objc_msgSend)(self, @selector(valueForHTTPHeaderField:), @"X-Mme-Device-Id");
                            id url = ((id (*)(id, SEL))objc_msgSend)(self, @selector(URL));
                            NSString *abs = [url respondsToSelector:@selector(absoluteString)] ? [url absoluteString] : nil;
                            if (devId.length && abs.length) {
                                NSRange g = [abs rangeOfString:@"guid="];
                                if (g.location != NSNotFound) {
                                    NSUInteger st = g.location + 5;
                                    NSRange amp = [abs rangeOfString:@"&" options:0 range:NSMakeRange(st, abs.length - st)];
                                    NSUInteger en = (amp.location == NSNotFound) ? abs.length : amp.location;
                                    NSString *newAbs = [NSString stringWithFormat:@"%@%@%@",
                                        [abs substringToIndex:st], devId, [abs substringFromIndex:en]];
                                    id nu = [NSURL URLWithString:newAbs];
                                    if (nu) { ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setURL:), nu);
                                              ar_log(@"BUYINJECT guid rewritten in URL -> %@", devId); }
                                }
                            }
                        } @catch (__unused NSException *e) {}
                    } @catch (__unused NSException *e) {} }
                    if (ARDt1Store()) { @try {
                        ((void (*)(id, SEL, id, id))objc_msgSend)(self, @selector(setValue:forHTTPHeaderField:),
                            @"MacAppStore/3.0 TestFlight/4.4.0 (Macintosh; OS X 13.1; 22C65) AppleWebKit/8614.3.7.1.5 AMS/1 (dt:1)", @"User-Agent");
                        NSString *devIdC = ((NSString *(*)(id, SEL, id))objc_msgSend)(self, @selector(valueForHTTPHeaderField:), @"X-Mme-Device-Id");
                        NSString *g12 = ARStoreGuid12(devIdC ?: @"");
                        id url = ((id (*)(id, SEL))objc_msgSend)(self, @selector(URL));
                        NSString *abs = [url respondsToSelector:@selector(absoluteString)] ? [url absoluteString] : nil;
                        if (g12.length && abs.length) {
                            NSRange gg = [abs rangeOfString:@"guid="];
                            if (gg.location != NSNotFound) {
                                NSUInteger st = gg.location + 5;
                                NSRange amp = [abs rangeOfString:@"&" options:0 range:NSMakeRange(st, abs.length - st)];
                                NSUInteger en = (amp.location == NSNotFound) ? abs.length : amp.location;
                                NSString *newAbs = [NSString stringWithFormat:@"%@%@%@", [abs substringToIndex:st], g12, [abs substringFromIndex:en]];
                                id nu = [NSURL URLWithString:newAbs];
                                if (nu) ((void (*)(id, SEL, id))objc_msgSend)(self, @selector(setURL:), nu);
                            }
                        }
                        ar_log(@"BUYINJECT dt:1 MacAppStore UA + guid12=%@", g12);
                    } @catch (__unused NSException *e) {} }
                    @try { id bh = ((id (*)(id, SEL))objc_msgSend)(self, @selector(allHTTPHeaderFields));
                           if (bh) [[bh description] writeToFile:BUYHDR_PATH atomically:YES encoding:NSUTF8StringEncoding error:NULL]; } @catch (__unused NSException *e) {}  // DIAG headers
                    ar_log(@"BUYINJECT spoof16=%d: %@ (len %lu->%lu)", gBuySpoof16 ? 1 : 0,
                           injected ? (gBuySpoof16
                               ? [NSString stringWithFormat:@"afds(%lu)+kbsync(%lu)+pwtok(%lu)+%d buyParams", (unsigned long)afds.length, (unsigned long)kbsync.length, (unsigned long)ptok.length, overlaid]
                               : [NSString stringWithFormat:@"NATIVE verbatim: %d dlg scalars, kbsync+pwtok dropped", overlaid])
                               : @"observe (no dialog yet)",
                           (unsigned long)[d length], (unsigned long)nb.length);
                }
            } else if (d) {
                NSString *s = nil;
                @try { id o = [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL];
                       if (o) s = [o description]; } @catch (__unused NSException *e) {}
                if (!s) { @try { s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding]; } @catch (__unused NSException *e) {} }
                if (s.length > 1800) s = [s substringToIndex:1800];
                ar_log(@"BUYBODY url=%@ len=%lu body=%@ (afds=%@)", u, (unsigned long)[d length],
                       s ?: @"<binary>", afds.length ? @"ready" : @"<none>");
            }
        }
    } @catch (__unused NSException *e) {}
    if (orig_setHTTPBody) ((void (*)(id, SEL, id))orig_setHTTPBody)(self, _cmd, newBody);
}

// ===== FDS-SEP PROBE (DIAG) =====
// Force AFDS-V2 support -> YES so appstored attempts the SEP branch, and interpose the
// Security C primitives (scoped to a short FDS time window) to reveal the keychain label
// + signature algorithm the V2 branch uses -- the exact op to bridge to the phone (BAA-style).
static BOOL hooked_devSupportsAFDS(id self, SEL _cmd) { ar_log(@"FDSSEP deviceSupportsAFDSValues -> forced YES"); return YES; }
static BOOL hooked_devSupportsAFDSV2(id self, SEL _cmd) { ar_log(@"FDSSEP deviceSupportsAFDSValuesV2 -> forced YES"); return YES; }
static BOOL hooked_devSupportsAFDSV2Bag(id self, SEL _cmd, id bag, id logKey) { ar_log(@"FDSSEP deviceSupportsAFDSV2WithBag:logKey: bag=%@ -> forced YES", bag ? NSStringFromClass([bag class]) : @"nil"); return YES; }
static IMP orig_devSupportsAFDS = NULL, orig_devSupportsAFDSV2 = NULL, orig_devSupportsAFDSV2Bag = NULL;
static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *) = NULL;
static CFDataRef (*orig_SecKeyCreateSignature)(SecKeyRef, SecKeyAlgorithm, CFDataRef, CFErrorRef *) = NULL;
static CFDataRef (*orig_SecKeyCreateDecryptedData)(SecKeyRef, SecKeyAlgorithm, CFDataRef, CFErrorRef *) = NULL;
static CFDataRef (*orig_SecKeyCreateEncryptedData)(SecKeyRef, SecKeyAlgorithm, CFDataRef, CFErrorRef *) = NULL;
static SecKeyRef (*orig_SecKeyCreateWithData)(CFDataRef, CFDictionaryRef, CFErrorRef *) = NULL;
static int (*orig_IOConnectCallMethod)(unsigned int, unsigned int, const unsigned long long *, unsigned int, const void *, unsigned long, unsigned long long *, unsigned int *, void *, unsigned long *) = NULL;
static int (*orig_IOConnectCallStructMethod)(unsigned int, unsigned int, const void *, unsigned long, void *, unsigned long *) = NULL;
static int (*orig_IOConnectCallScalarMethod)(unsigned int, unsigned int, const unsigned long long *, unsigned int, unsigned long long *, unsigned int *) = NULL;
static int (*orig_IOConnectCallAsyncMethod)(unsigned int, unsigned int, unsigned int, unsigned long long *, unsigned int, const unsigned long long *, unsigned int, const void *, unsigned long, unsigned long long *, unsigned int *, void *, unsigned long *) = NULL;
static int (*orig_IOConnectCallAsyncStructMethod)(unsigned int, unsigned int, unsigned int, unsigned long long *, unsigned int, const void *, unsigned long, void *, unsigned long *) = NULL;
static int (*orig_DeviceIdentityIsSupported)(void *) = NULL;

static OSStatus ar_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) {
        @try {
            NSDictionary *q = (__bridge NSDictionary *)query;
            if ([q isKindOfClass:[NSDictionary class]]) {
                id atag = q[(__bridge id)kSecAttrApplicationTag];
                NSString *atagS = [atag isKindOfClass:[NSData class]]
                    ? ([[NSString alloc] initWithData:atag encoding:NSUTF8StringEncoding] ?: [atag description])
                    : [atag description];
                ar_log(@"FDSSEP SecItemCopyMatching class=%@ labl=%@ atag=%@ klbl=%@",
                       q[(__bridge id)kSecClass], q[(__bridge id)kSecAttrLabel], atagS,
                       [q[(__bridge id)kSecAttrApplicationLabel] description]);
            }
        } @catch (__unused NSException *e) {}
    }
    return orig_SecItemCopyMatching ? orig_SecItemCopyMatching(query, result) : errSecInternalError;
}

static CFDataRef ar_SecKeyCreateSignature(SecKeyRef key, SecKeyAlgorithm algorithm,
                                          CFDataRef dataToSign, CFErrorRef *error) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) {
        @try {
            ar_log(@"FDSSEP SecKeyCreateSignature algo=%@ dataLen=%ld",
                   (__bridge NSString *)algorithm, dataToSign ? (long)CFDataGetLength(dataToSign) : -1);
        } @catch (__unused NSException *e) {}
    }
    return orig_SecKeyCreateSignature ? orig_SecKeyCreateSignature(key, algorithm, dataToSign, error) : NULL;
}
static CFDataRef ar_SecKeyCreateDecryptedData(SecKeyRef key, SecKeyAlgorithm algorithm, CFDataRef in, CFErrorRef *error) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FDSSEP SecKeyCreateDecryptedData algo=%@", (__bridge NSString *)algorithm);
    return orig_SecKeyCreateDecryptedData ? orig_SecKeyCreateDecryptedData(key, algorithm, in, error) : NULL;
}
static CFDataRef ar_SecKeyCreateEncryptedData(SecKeyRef key, SecKeyAlgorithm algorithm, CFDataRef in, CFErrorRef *error) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FDSSEP SecKeyCreateEncryptedData algo=%@", (__bridge NSString *)algorithm);
    return orig_SecKeyCreateEncryptedData ? orig_SecKeyCreateEncryptedData(key, algorithm, in, error) : NULL;
}
static SecKeyRef ar_SecKeyCreateWithData(CFDataRef d, CFDictionaryRef attrs, CFErrorRef *error) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FDSSEP SecKeyCreateWithData");
    return orig_SecKeyCreateWithData ? orig_SecKeyCreateWithData(d, attrs, error) : NULL;
}
static int ar_IOConnectCallMethod(unsigned int conn, unsigned int selx, const unsigned long long *in, unsigned int inCnt, const void *inS, unsigned long inSCnt, unsigned long long *out, unsigned int *outCnt, void *outS, unsigned long *outSCnt) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FPDIKIT IOConnectCallMethod conn=%u sel=%u inCnt=%u inSCnt=%lu", conn, selx, inCnt, inSCnt);
    return orig_IOConnectCallMethod ? orig_IOConnectCallMethod(conn, selx, in, inCnt, inS, inSCnt, out, outCnt, outS, outSCnt) : -1;
}
static int ar_IOConnectCallStructMethod(unsigned int conn, unsigned int selx, const void *inS, unsigned long inSCnt, void *outS, unsigned long *outSCnt) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FPDIKIT IOConnectCallStructMethod conn=%u sel=%u inSCnt=%lu", conn, selx, inSCnt);
    return orig_IOConnectCallStructMethod ? orig_IOConnectCallStructMethod(conn, selx, inS, inSCnt, outS, outSCnt) : -1;
}
static int ar_IOConnectCallScalarMethod(unsigned int conn, unsigned int selx, const unsigned long long *in, unsigned int inCnt, unsigned long long *out, unsigned int *outCnt) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FPDIKIT IOConnectCallScalarMethod conn=%u sel=%u inCnt=%u", conn, selx, inCnt);
    return orig_IOConnectCallScalarMethod ? orig_IOConnectCallScalarMethod(conn, selx, in, inCnt, out, outCnt) : -1;
}
static int ar_DeviceIdentityIsSupported(void *a) {
    int real = orig_DeviceIdentityIsSupported ? orig_DeviceIdentityIsSupported(a) : -1;
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FPGATE DeviceIdentityIsSupported real=%d -> forced 1", real);
    return 1;   // force "supported" so the FPDI flow proceeds to the session/crypto
}
static int ar_IOConnectCallAsyncMethod(unsigned int conn, unsigned int selx, unsigned int wp, unsigned long long *ref, unsigned int refCnt, const unsigned long long *in, unsigned int inCnt, const void *inS, unsigned long inSCnt, unsigned long long *out, unsigned int *outCnt, void *outS, unsigned long *outSCnt) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FPDIKIT IOConnectCallAsyncMethod conn=%u sel=%u inCnt=%u inSCnt=%lu", conn, selx, inCnt, inSCnt);
    return orig_IOConnectCallAsyncMethod ? orig_IOConnectCallAsyncMethod(conn,selx,wp,ref,refCnt,in,inCnt,inS,inSCnt,out,outCnt,outS,outSCnt) : -1;
}
static int ar_IOConnectCallAsyncStructMethod(unsigned int conn, unsigned int selx, unsigned int wp, unsigned long long *ref, unsigned int refCnt, const void *inS, unsigned long inSCnt, void *outS, unsigned long *outSCnt) {
    if (CFAbsoluteTimeGetCurrent() < gFdsWinUntil) ar_log(@"FPDIKIT IOConnectCallAsyncStructMethod conn=%u sel=%u inSCnt=%lu", conn, selx, inSCnt);
    return orig_IOConnectCallAsyncStructMethod ? orig_IOConnectCallAsyncStructMethod(conn,selx,wp,ref,refCnt,inS,inSCnt,outS,outSCnt) : -1;
}
// ===== end FDS-SEP PROBE =====

// ===== FPDI (FairPlay Device Identity = afds) TRACE =====
// AMSFairPlayDeviceIdentitySession is the SEP-backed FairPlay handshake that produces the
// afds / X-Apple-FPDISignature. The guest SEP has no FairPlay identity, so these fail here;
// the phone's does. Trace where it breaks, to bridge the failing op(s) to the phone.
static IMP o_fpdiInitL = NULL, o_fpdiCreation = NULL, o_fpdiInitData = NULL, o_fpdiSetup = NULL, o_fpdiSign = NULL;
static IMP o_fpdiHeadersFor = NULL, o_fpdiInitSess = NULL;
static id h_fpdiInitL(id self, SEL _cmd, long long level, NSError **err) {
    id r = o_fpdiInitL ? ((id (*)(id, SEL, long long, NSError **))o_fpdiInitL)(self, _cmd, level, err) : nil;
    ar_log(@"FPDI initWithLevel:%lld -> %@ err=%@", level, r ? @"session" : @"nil", (err && *err) ? [*err description] : @"nil");
    return r;
}
static NSData *h_fpdiCreation(id self, SEL _cmd, NSError **err) {
    NSData *r = o_fpdiCreation ? ((NSData *(*)(id, SEL, NSError **))o_fpdiCreation)(self, _cmd, err) : nil;
    ar_log(@"FPDI creationData -> %luB err=%@", (unsigned long)r.length, (err && *err) ? [*err description] : @"nil");
    return r;
}
static NSData *h_fpdiInitData(id self, SEL _cmd, NSData *resp, NSError **err) {
    NSData *r = o_fpdiInitData ? ((NSData *(*)(id, SEL, NSData *, NSError **))o_fpdiInitData)(self, _cmd, resp, err) : nil;
    ar_log(@"FPDI initData(resp=%luB) -> %luB err=%@", (unsigned long)resp.length, (unsigned long)r.length, (err && *err) ? [*err description] : @"nil");
    return r;
}
static BOOL h_fpdiSetup(id self, SEL _cmd, NSData *resp, NSError **err) {
    BOOL r = o_fpdiSetup ? ((BOOL (*)(id, SEL, NSData *, NSError **))o_fpdiSetup)(self, _cmd, resp, err) : NO;
    ar_log(@"FPDI setupSession(resp=%luB) -> %d err=%@", (unsigned long)resp.length, r, (err && *err) ? [*err description] : @"nil");
    return r;
}
static NSData *h_fpdiSign(id self, SEL _cmd, NSData *data, NSError **err) {
    NSData *r = o_fpdiSign ? ((NSData *(*)(id, SEL, NSData *, NSError **))o_fpdiSign)(self, _cmd, data, err) : nil;
    ar_log(@"FPDI signatureForData(%luB) -> %luB err=%@", (unsigned long)data.length, (unsigned long)r.length, (err && *err) ? [*err description] : @"nil");
    return r;
}
static void h_fpdiHeadersFor(id self, SEL _cmd, id req, id bag, id buyParams, id netProvider, id completion) {
    // Do NOT wrap the completion: it is a Swift async closure (wrapping it breaks the ABI -> PAC fail).
    // Record entry + dump the bag's FPDI config (bag is an ObjC AMSBag; safe to read). Forward untouched.
    ar_log(@"FPDIREAL headersFor ENTER");
    gFdsWinUntil = CFAbsoluteTimeGetCurrent() + 8.0;   // capture bag reads driving fpdiLevelFor
    // (typed-probe removed: BAGK accessor hooks now log AMS's real bag reads)
    if (o_fpdiHeadersFor) ((void(*)(id,SEL,id,id,id,id,id))o_fpdiHeadersFor)(self,_cmd,req,bag,buyParams,netProvider,completion);
}
static void h_fpdiInitSess(id self, SEL _cmd, id forArg, id buyParams, id reqMethod, id netProvider, id bag, id completion) {
    ar_log(@"FPDIREAL initializeSessionFor ENTER");
    if (o_fpdiInitSess) ((void(*)(id,SEL,id,id,id,id,id,id))o_fpdiInitSess)(self,_cmd,forArg,buyParams,reqMethod,netProvider,bag,completion);
}
static IMP o_sbagStr=NULL,o_sbagInt=NULL,o_sbagBool=NULL,o_sbagDict=NULL,o_sbagURL=NULL,o_sbagArr=NULL;
static id h_sbagStr(id self,SEL _cmd,id key){ id r=o_sbagStr?((id(*)(id,SEL,id))o_sbagStr)(self,_cmd,key):nil; if(CFAbsoluteTimeGetCurrent()<gFdsWinUntil) ar_log(@"BAGK str[%@]=%@",key,r); return r; }
static id h_sbagDict(id self,SEL _cmd,id key){ id r=o_sbagDict?((id(*)(id,SEL,id))o_sbagDict)(self,_cmd,key):nil; if(CFAbsoluteTimeGetCurrent()<gFdsWinUntil) ar_log(@"BAGK dict[%@]=%@",key,r?[r description]:@"nil"); return r; }
static id h_sbagURL(id self,SEL _cmd,id key){ id r=o_sbagURL?((id(*)(id,SEL,id))o_sbagURL)(self,_cmd,key):nil; if(CFAbsoluteTimeGetCurrent()<gFdsWinUntil) ar_log(@"BAGK url[%@]=%@",key,r); return r; }
static id h_sbagArr(id self,SEL _cmd,id key){ id r=o_sbagArr?((id(*)(id,SEL,id))o_sbagArr)(self,_cmd,key):nil; if(CFAbsoluteTimeGetCurrent()<gFdsWinUntil) ar_log(@"BAGK arr[%@]=%@",key,r?[r description]:@"nil"); return r; }
static NSInteger h_sbagInt(id self,SEL _cmd,id key){ NSInteger r=o_sbagInt?((NSInteger(*)(id,SEL,id))o_sbagInt)(self,_cmd,key):0; if(CFAbsoluteTimeGetCurrent()<gFdsWinUntil) ar_log(@"BAGK int[%@]=%ld",key,(long)r); return r; }
static BOOL h_sbagBool(id self,SEL _cmd,id key){ BOOL r=o_sbagBool?((BOOL(*)(id,SEL,id))o_sbagBool)(self,_cmd,key):NO; if(CFAbsoluteTimeGetCurrent()<gFdsWinUntil) ar_log(@"BAGK bool[%@]=%d",key,(int)r); return r; }
static void ARDumpClass(const char *clsname) {
    Class c = objc_getClass(clsname);
    if (!c) { ar_log(@"FPDIDUMP %s -> (absent)", clsname); return; }
    for (int pass = 0; pass < 2; pass++) {
        Class target = (pass == 0) ? c : object_getClass(c); // instance, then class methods
        unsigned int n = 0;
        Method *ms = class_copyMethodList(target, &n);
        NSMutableArray *names = [NSMutableArray array];
        for (unsigned int i = 0; i < n; i++) {
            const char *sn = sel_getName(method_getName(ms[i]));
            [names addObject:[NSString stringWithUTF8String:sn]];
        }
        if (ms) free(ms);
        [names sortUsingSelector:@selector(compare:)];
        // chunk to keep log lines readable
        NSMutableString *line = [NSMutableString string];
        for (NSString *nm in names) {
            if (line.length + nm.length > 480) { ar_log(@"FPDIDUMP %s %@: %@", clsname, pass==0?@"-":@"+", line); line = [NSMutableString string]; }
            [line appendFormat:@"%@ ", nm];
        }
        if (line.length) ar_log(@"FPDIDUMP %s %@: %@", clsname, pass==0?@"-":@"+", line);
    }
}
static void ARDumpFPDICode(void);
static void ARDumpAMSText(void);
static void ARInstallFPDITrace(void) {
    static BOOL done = NO;
    if (done) return;
    Class fp = NSClassFromString(@"AMSFairPlayDeviceIdentitySession");
    if (!fp) return;
    done = YES;
    ARDumpClass("AMSFairPlayDeviceIdentityProvider");
    ARDumpClass("AMSFairPlayDeviceIdentitySession");
    ARDumpClass("AMSFairPlayDeviceIdentity");
    ARDumpClass("AMSFairPlayDeviceIdentityManager");
    ARDumpClass("AMSSendableBag");
    ARDumpClass("AMSBag");
    ARDumpClass("AMSBridgedBagValue");
    ARReplaceInstanceMethod(fp, NSSelectorFromString(@"initWithLevel:error:"), (IMP)h_fpdiInitL, (IMP *)&o_fpdiInitL);
    ARReplaceInstanceMethod(fp, NSSelectorFromString(@"creationDataWithError:"), (IMP)h_fpdiCreation, (IMP *)&o_fpdiCreation);
    ARReplaceInstanceMethod(fp, NSSelectorFromString(@"initializationDataWithCreationResponseData:error:"), (IMP)h_fpdiInitData, (IMP *)&o_fpdiInitData);
    ARReplaceInstanceMethod(fp, NSSelectorFromString(@"setupSessionWithInitializationResponseData:error:"), (IMP)h_fpdiSetup, (IMP *)&o_fpdiSetup);
    ARReplaceInstanceMethod(fp, NSSelectorFromString(@"signatureForData:error:"), (IMP)h_fpdiSign, (IMP *)&o_fpdiSign);
    ar_log(@"FPDI session trace hooks installed on AMSFairPlayDeviceIdentitySession");
    Class fpi = NSClassFromString(@"AMSFairPlayDeviceIdentity");
    if (fpi) {
        ARReplaceInstanceMethod(fpi, NSSelectorFromString(@"headersFor:bag:buyParams:networkProvider:completionHandler:"), (IMP)h_fpdiHeadersFor, (IMP *)&o_fpdiHeadersFor);
        ARReplaceInstanceMethod(fpi, NSSelectorFromString(@"initializeSessionFor:buyParams:requestMethod:networkProvider:bag:completionHandler:"), (IMP)h_fpdiInitSess, (IMP *)&o_fpdiInitSess);
        ar_log(@"FPDIREAL hooks installed on AMSFairPlayDeviceIdentity");
    }
    Class sbag = NSClassFromString(@"AMSSendableBag");
    if (sbag) {
        ARReplaceInstanceMethod(sbag, @selector(stringForKey:),     (IMP)h_sbagStr,  (IMP*)&o_sbagStr);
        ARReplaceInstanceMethod(sbag, @selector(dictionaryForKey:), (IMP)h_sbagDict, (IMP*)&o_sbagDict);
        ARReplaceInstanceMethod(sbag, @selector(URLForKey:),        (IMP)h_sbagURL,  (IMP*)&o_sbagURL);
        ARReplaceInstanceMethod(sbag, @selector(arrayForKey:),      (IMP)h_sbagArr,  (IMP*)&o_sbagArr);
        ARReplaceInstanceMethod(sbag, @selector(integerForKey:),    (IMP)h_sbagInt,  (IMP*)&o_sbagInt);
        ARReplaceInstanceMethod(sbag, @selector(boolForKey:),       (IMP)h_sbagBool, (IMP*)&o_sbagBool);
        ar_log(@"BAGK accessor hooks installed on AMSSendableBag");
    }
}

// Force-drive the FPDI session on the guest to learn what signatureForData:/creationData
// call underneath and where they fail (the guest has the class but no SEP FairPlay identity).
static void ARProbeFPDI(void) {
    static BOOL done = NO;
    if (done) return; done = YES;
    Class fp = NSClassFromString(@"AMSFairPlayDeviceIdentitySession");
    if (!fp) { ar_log(@"FPDIPROBE class absent"); return; }
    gFdsWinUntil = CFAbsoluteTimeGetCurrent() + 20.0;   // open SecKey (fishhook) trace window
    NSData *dummy = [@"0123456789abcdef0123456789abcdef" dataUsingEncoding:NSUTF8StringEncoding];
    for (long long lvl = 0; lvl <= 3; lvl++) {
        @try {
            NSError *err = nil;
            id sess = ((id (*)(id, SEL))objc_msgSend)(fp, @selector(alloc));
            sess = ((id (*)(id, SEL, long long, NSError **))objc_msgSend)(sess, @selector(initWithLevel:error:), lvl, &err);
            ar_log(@"FPDIPROBE lvl=%lld init -> %@ err=%@", lvl, sess ? @"ok" : @"nil", err ? [err description] : @"nil");
            if (!sess) continue;
            NSError *e2 = nil;
            id creation = ((id (*)(id, SEL, NSError **))objc_msgSend)(sess, @selector(creationDataWithError:), &e2);
            ar_log(@"FPDIPROBE lvl=%lld creationData -> %luB err=%@", lvl, (unsigned long)[creation length], e2 ? [e2 description] : @"nil");
            NSError *e3 = nil;
            id sig = ((id (*)(id, SEL, id, NSError **))objc_msgSend)(sess, @selector(signatureForData:error:), dummy, &e3);
            ar_log(@"FPDIPROBE lvl=%lld signatureForData(dummy) -> %luB err=%@", lvl, (unsigned long)[sig length], e3 ? [e3 description] : @"nil");
        } @catch (__unused NSException *ex) { ar_log(@"FPDIPROBE lvl=%lld EXC %@", lvl, [ex reason]); }
    }
    ar_log(@"FPDIPROBE done");
}
// ===== end FPDI TRACE =====

static BOOL ARIdSpoofMG(void) {
    static BOOL loaded=NO, on=YES;
    if (!loaded) { id v=ARConfigDict()[@"idSpoofMG"]; if (v) on=[v boolValue]; loaded=YES; }
    return on;
}
// Root device-identity spoof: libMobileGestalt is the source AMS/StoreKit reads for
// the serial + chip/ecid that end up in the auth/native + buyProduct bodies. Rebind
// MGCopyAnswer so every consumer sees the phone identity (matches SAP/BAA). Only 3
// keys overridden; everything else passes through. Gated by idSpoofMG.
static CFTypeRef (*orig_MGCopyAnswer)(CFStringRef) = NULL;
static CFTypeRef ar_MGCopyAnswer(CFStringRef prop) {
    @try {
        if (ARIdSpoofMG() && prop) {
            char buf[80]={0};
            if (CFStringGetCString(prop, buf, sizeof(buf), kCFStringEncodingUTF8)) {
                if (strcmp(buf,"SerialNumber")==0) {
                    NSString *sn=ARPhoneSerial();
                    if (sn.length) { ar_log(@"MGSPOOF SerialNumber -> %@", sn); return (CFTypeRef)CFBridgingRetain([sn copy]); }
                } else if (strcmp(buf,"UniqueDeviceID")==0) {
                    NSString *g=ARPhoneGuid();
                    if (g.length) { ar_log(@"MGSPOOF UniqueDeviceID -> %@", g); return (CFTypeRef)CFBridgingRetain([g copy]); }
                } else if (strcmp(buf,"ChipID")==0) {
                    id ch=ARFetchPhoneIdentity()[@"chip"];
                    if ([ch isKindOfClass:[NSString class]] && [ch length]) { long long v=strtoll([ch UTF8String],NULL,16); ar_log(@"MGSPOOF ChipID -> 0x%llx", v); return (CFTypeRef)CFBridgingRetain(@(v)); }
                } else if (strcmp(buf,"UniqueChipID")==0) {
                    id ec=ARFetchPhoneIdentity()[@"ecid"];
                    if ([ec isKindOfClass:[NSString class]] && [ec length]) { long long v=strtoll([ec UTF8String],NULL,16); ar_log(@"MGSPOOF UniqueChipID -> 0x%llx", v); return (CFTypeRef)CFBridgingRetain(@(v)); }
                } else if (strcmp(buf,"ProductType")==0) {
                    if (ARSpoofProductType()) { NSString *pt=ARPhoneProductType(); if (pt.length) { ar_log(@"MGSPOOF ProductType -> %@", pt); return (CFTypeRef)CFBridgingRetain([pt copy]); } }
                } else if (strcmp(buf,"ModelNumber")==0) {
                    if (ARSpoofProductType()) { id mn=ARConfigDict()[@"phoneModelNumber"]; if ([mn isKindOfClass:[NSString class]] && [mn length]) { ar_log(@"MGSPOOF ModelNumber -> %@", mn); return (CFTypeRef)CFBridgingRetain([mn copy]); } }
                }
            }
        }
    } @catch (__unused NSException *e) {}
    return orig_MGCopyAnswer ? orig_MGCopyAnswer(prop) : NULL;
}
static CFTypeRef (*orig_MGCopyAnswerWithError)(CFStringRef, void *, void *) = NULL;
static CFTypeRef ar_MGCopyAnswerWithError(CFStringRef prop, void *a1, void *a2) {
    @try {
        if (ARIdSpoofMG() && prop) {
            char buf[80]={0};
            if (CFStringGetCString(prop, buf, sizeof(buf), kCFStringEncodingUTF8)) {
                if (strcmp(buf,"SerialNumber")==0) { NSString *sn=ARPhoneSerial(); if (sn.length) { ar_log(@"MGSPOOF(E) SerialNumber -> %@", sn); return (CFTypeRef)CFBridgingRetain([sn copy]); } }
                else if (strcmp(buf,"UniqueDeviceID")==0) { NSString *g=ARPhoneGuid(); if (g.length) { ar_log(@"MGSPOOF(E) UniqueDeviceID -> %@", g); return (CFTypeRef)CFBridgingRetain([g copy]); } }
                else if (strcmp(buf,"ChipID")==0) { id ch=ARFetchPhoneIdentity()[@"chip"]; if ([ch isKindOfClass:[NSString class]] && [ch length]) { long long v=strtoll([ch UTF8String],NULL,16); ar_log(@"MGSPOOF(E) ChipID -> 0x%llx", v); return (CFTypeRef)CFBridgingRetain(@(v)); } }
                else if (strcmp(buf,"UniqueChipID")==0) { id ec=ARFetchPhoneIdentity()[@"ecid"]; if ([ec isKindOfClass:[NSString class]] && [ec length]) { long long v=strtoll([ec UTF8String],NULL,16); ar_log(@"MGSPOOF(E) UniqueChipID -> 0x%llx", v); return (CFTypeRef)CFBridgingRetain(@(v)); } }
                else if (strcmp(buf,"ProductType")==0) { if (ARSpoofProductType()) { NSString *pt=ARPhoneProductType(); if (pt.length) { ar_log(@"MGSPOOF(E) ProductType -> %@", pt); return (CFTypeRef)CFBridgingRetain([pt copy]); } } }
                else if (strcmp(buf,"ModelNumber")==0) { if (ARSpoofProductType()) { id mn=ARConfigDict()[@"phoneModelNumber"]; if ([mn isKindOfClass:[NSString class]] && [mn length]) { ar_log(@"MGSPOOF(E) ModelNumber -> %@", mn); return (CFTypeRef)CFBridgingRetain([mn copy]); } } }
            }
        }
    } @catch (__unused NSException *e) {}
    return orig_MGCopyAnswerWithError ? orig_MGCopyAnswerWithError(prop,a1,a2) : NULL;
}
// IOKit serial source: the VM serial (vphone-1337) is injected at runtime and
// read via IORegistryEntry[Create|Search]CFProperty(key="IOPlatformSerialNumber"),
// NOT via MGCopyAnswer (that hook never fired for SerialNumber) -> this is where
// AMS/auth actually read the serial. Return the phone serial instead.
static CFTypeRef (*orig_IORegCreate)(unsigned int, CFStringRef, CFAllocatorRef, uint32_t) = NULL;
static CFTypeRef ar_IORegCreate(unsigned int entry, CFStringRef key, CFAllocatorRef alloc, uint32_t opts) {
    if (ARIdSpoofMG() && key) { @try {
        NSString *k = (__bridge NSString *)key;
        if ([k isEqualToString:@"IOPlatformSerialNumber"]) {
            NSString *sn = ARPhoneSerial();
            if (sn.length) { ar_log(@"IOSPOOF IOPlatformSerialNumber -> %@", sn); return (CFTypeRef)CFBridgingRetain([sn copy]); }
        }
    } @catch (__unused NSException *e) {} }
    return orig_IORegCreate ? orig_IORegCreate(entry, key, alloc, opts) : NULL;
}
static CFTypeRef (*orig_IORegSearch)(unsigned int, const char *, CFStringRef, CFAllocatorRef, uint32_t) = NULL;
static CFTypeRef ar_IORegSearch(unsigned int entry, const char *plane, CFStringRef key, CFAllocatorRef alloc, uint32_t opts) {
    if (ARIdSpoofMG() && key) { @try {
        NSString *k = (__bridge NSString *)key;
        if ([k isEqualToString:@"IOPlatformSerialNumber"]) {
            NSString *sn = ARPhoneSerial();
            if (sn.length) { ar_log(@"IOSPOOF(search) IOPlatformSerialNumber -> %@", sn); return (CFTypeRef)CFBridgingRetain([sn copy]); }
        }
    } @catch (__unused NSException *e) {} }
    return orig_IORegSearch ? orig_IORegSearch(entry, plane, key, alloc, opts) : NULL;
}
typedef void (*ARMSHookFunction_t)(void *, void *, void **);
static void ARInstallMGSpoof(void) {
    static BOOL done=NO;
    if (done || !ARIdSpoofMG()) return;
    done=YES;
    (void)ARPhoneSerial(); (void)ARFetchPhoneIdentity();  // prewarm so the hook never blocks
    // Primary: ellekit MSHookFunction inline hook (patches the prologue), which
    // ALSO catches shared-cache-internal callers (AMS/AuthKit C code -> MG) that
    // fishhook cannot rebind (intra-cache calls are direct bl, not via GOT). This
    // is what finally makes auth/v1/native read serial/guid as the phone.
    ARMSHookFunction_t MSHook = NULL;
    void *ekh = NULL; const char *usedLib=NULL, *usedSym=NULL;
    static char usedLibBuf[1024];
    const char *syms[] = { "MSHookFunction", "EKHook", "SubHookFunction", "LHHookFunctions", NULL };
    // Only libinjector is mapped in these processes; the hooking primitive lives
    // in libellekit.dylib, which we load explicitly from the discovered jbroot.
    char injectorPath[1024]; injectorPath[0]=0;
    uint32_t ic = _dyld_image_count();
    for (uint32_t i=0; i<ic && !MSHook; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm) continue;
        if (!(strcasestr(nm,"ellekit")||strcasestr(nm,"substrate")||strcasestr(nm,"libhooker")||strcasestr(nm,"substitute")||strcasestr(nm,"injector"))) continue;
        if (!injectorPath[0]) { strlcpy(injectorPath, nm, sizeof(injectorPath)); }
        void *h = dlopen(nm, RTLD_NOW|RTLD_GLOBAL);
        for (int si=0; syms[si]; si++) {
            void *fp = h ? dlsym(h, syms[si]) : NULL;
            if (fp) { ar_log(@"MGSPOOF hooklib %s exports %s=%p", nm, syms[si], fp);
                      if (!MSHook) { MSHook=(ARMSHookFunction_t)fp; ekh=h; strlcpy(usedLibBuf,nm,sizeof(usedLibBuf)); usedLib=usedLibBuf; usedSym=syms[si]; } }
        }
    }
    // Derive <jbroot>/usr/lib/libellekit.dylib from the injector path and load it.
    if (!MSHook && injectorPath[0]) {
        const char *marker = strstr(injectorPath, "/usr/lib/");
        const char *cand_names[] = { "libellekit.dylib", "ellekit/libellekit.dylib", "libsubstrate.dylib", NULL };
        for (int ci=0; cand_names[ci] && !MSHook; ci++) {
            char ekpath[1024]; ekpath[0]=0;
            if (marker) { size_t n=(size_t)(marker-injectorPath)+strlen("/usr/lib/"); if (n<sizeof(ekpath)){ memcpy(ekpath,injectorPath,n); ekpath[n]=0; strlcat(ekpath,cand_names[ci],sizeof(ekpath)); } }
            if (!ekpath[0]) continue;
            void *h = dlopen(ekpath, RTLD_NOW|RTLD_GLOBAL);
            if (!h) { ar_log(@"MGSPOOF ekdlopen %s FAILED (%s)", ekpath, dlerror()?:"?"); continue; }
            for (int si=0; syms[si]; si++) { void *fp=dlsym(h,syms[si]);
                if (fp){ ar_log(@"MGSPOOF ellekit %s exports %s=%p", ekpath, syms[si], fp);
                         if(!MSHook){ MSHook=(ARMSHookFunction_t)fp; ekh=h; strlcpy(usedLibBuf,ekpath,sizeof(usedLibBuf)); usedLib=usedLibBuf; usedSym=syms[si]; } } }
            if (!MSHook) ar_log(@"MGSPOOF ekdlopen %s ok but no hook symbol", ekpath);
        }
    }
    if (!MSHook) { for (int si=0; syms[si] && !MSHook; si++){ void *fp=dlsym(RTLD_DEFAULT,syms[si]); if(fp){MSHook=(ARMSHookFunction_t)fp; usedSym=syms[si]; usedLib="(RTLD_DEFAULT)";} } }
    void *mg  = dlsym(RTLD_DEFAULT, "MGCopyAnswer");
    void *mge = dlsym(RTLD_DEFAULT, "MGCopyAnswerWithError");
    ar_log(@"MGSPOOF inline-probe hook=%p sym=%s lib=%s ekh=%p mg=%p mge=%p", (void*)MSHook, usedSym?:"(none)", usedLib?:"(none)", ekh, mg, mge);
    BOOL inlined = NO;
    if (MSHook && mg) {
        MSHook(mg, (void *)ar_MGCopyAnswer, (void **)&orig_MGCopyAnswer);
        if (mge) MSHook(mge, (void *)ar_MGCopyAnswerWithError, (void **)&orig_MGCopyAnswerWithError);
        inlined = (orig_MGCopyAnswer != NULL);
        ar_log(@"MGSPOOF inline applied via %s: orig_mg=%p orig_mge=%p inlined=%d", usedSym, (void*)orig_MGCopyAnswer, (void*)orig_MGCopyAnswerWithError, (int)inlined);
    }
    if (!inlined) {   // fallback: fishhook (cross-image stubs only)
        struct rebinding mgrebs[2] = {
            {"MGCopyAnswer", (void *)ar_MGCopyAnswer, (void **)&orig_MGCopyAnswer},
            {"MGCopyAnswerWithError", (void *)ar_MGCopyAnswerWithError, (void **)&orig_MGCopyAnswerWithError},
        };
        int rb = rebind_symbols(mgrebs, 2);
        ar_log(@"MGSPOOF fishhook fallback rc=%d", rb);
    }
    // IOKit serial hook: inline (same MSHook) preferred, fishhook fallback.
    void *iorc = dlsym(RTLD_DEFAULT, "IORegistryEntryCreateCFProperty");
    void *iors = dlsym(RTLD_DEFAULT, "IORegistryEntrySearchCFProperty");
    BOOL ioInlined = NO;
    if (MSHook && iorc) {
        MSHook(iorc, (void *)ar_IORegCreate, (void **)&orig_IORegCreate);
        if (iors) MSHook(iors, (void *)ar_IORegSearch, (void **)&orig_IORegSearch);
        ioInlined = (orig_IORegCreate != NULL);
    }
    if (!ioInlined) {
        struct rebinding iorebs[2] = {
            {"IORegistryEntryCreateCFProperty", (void *)ar_IORegCreate, (void **)&orig_IORegCreate},
            {"IORegistryEntrySearchCFProperty", (void *)ar_IORegSearch, (void **)&orig_IORegSearch},
        };
        int iorb = rebind_symbols(iorebs, 2);
        ar_log(@"IOSPOOF fishhook fallback rc=%d", iorb);
    }
    ar_log(@"IOSPOOF installed ioInlined=%d iorc=%p iors=%p (serial=%@)", (int)ioInlined, iorc, iors, ARPhoneSerial());
    ar_log(@"MGSPOOF installed inline=%d (serial=%@ chip=%@ ecid=%@)", (int)inlined, ARPhoneSerial(), ARFetchPhoneIdentity()[@"chip"], ARFetchPhoneIdentity()[@"ecid"]);
}
static NSString *(*orig_ams_uniqueDeviceId)(id, SEL) = NULL;
static NSString *hooked_ams_uniqueDeviceId(id self, SEL _cmd) {
    if (ARIdSpoofMG()) { NSString *g=ARPhoneGuid(); if (g.length) { ar_log(@"AMSSPOOF +[AMSDevice uniqueDeviceId] -> %@", g); return g; } }
    return orig_ams_uniqueDeviceId ? orig_ams_uniqueDeviceId(self, _cmd) : nil;
}
static NSString *(*orig_ams_serialNumber)(id, SEL) = NULL;
static NSString *hooked_ams_serialNumber(id self, SEL _cmd) {
    if (ARIdSpoofMG()) { NSString *sn=ARPhoneSerial(); if (sn.length) { ar_log(@"AMSSPOOF +[AMSDevice serialNumber] -> %@", sn); return sn; } }
    return orig_ams_serialNumber ? orig_ams_serialNumber(self, _cmd) : nil;
}
static void ARInstallAMSDeviceSpoof(void) {
    static BOOL done=NO; static int tries=0;
    if (done || !ARIdSpoofMG()) return;
    Class amsdev = NSClassFromString(@"AMSDevice");
    if (!amsdev) {  // AMS loads lazily (esp. AppStore UI); retry until it appears
        if (tries++ < 180) dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(1.0*NSEC_PER_SEC)), dispatch_get_global_queue(0,0), ^{ ARInstallAMSDeviceSpoof(); });
        return;
    }
    done=YES;
    ARReplaceClassMethod(amsdev, NSSelectorFromString(@"uniqueDeviceId"), (IMP)hooked_ams_uniqueDeviceId, (IMP *)&orig_ams_uniqueDeviceId);
    ARReplaceClassMethod(amsdev, NSSelectorFromString(@"serialNumber"), (IMP)hooked_ams_serialNumber, (IMP *)&orig_ams_serialNumber);
    ar_log(@"AMSSPOOF AMSDevice uniqueDeviceId+serialNumber swizzled (tries=%d)", tries);
}
static BOOL (*orig_ams_setBodyParameters)(id, SEL, id, long, void *) = NULL;
static BOOL hooked_ams_setBodyParameters(id self, SEL _cmd, id params, long enc, void *err) {
    @try {
        if (ARIdSpoofMG() && [params isKindOfClass:[NSDictionary class]]) {
            BOOL need=NO;
            if ([params[@"guid"] isKindOfClass:[NSString class]] && ![params[@"guid"] isEqualToString:ARPhoneGuid()]) need=YES;
            if ([params[@"serialNumber"] isKindOfClass:[NSString class]] && ![params[@"serialNumber"] isEqualToString:ARPhoneSerial()]) need=YES;
            if (need) {
                NSMutableDictionary *m=[params mutableCopy];
                if ([m[@"guid"] isKindOfClass:[NSString class]]) m[@"guid"]=ARPhoneGuid();
                if ([m[@"serialNumber"] isKindOfClass:[NSString class]]) m[@"serialNumber"]=ARPhoneSerial();
                ar_log(@"AMSBODY rewrote serial/guid -> phone (keys=%lu)", (unsigned long)[m count]);
                params=m;
            }
        }
    } @catch (__unused NSException *e) {}
    return orig_ams_setBodyParameters ? orig_ams_setBodyParameters(self, _cmd, params, enc, err) : NO;
}
static void ARInstallAMSBodyHook(void) {
    static BOOL done=NO; static int tries=0;
    if (done || !ARIdSpoofMG()) return;
    Class c = NSClassFromString(@"NSMutableURLRequest");
    SEL sl = NSSelectorFromString(@"ams_setBodyParameters:encoding:error:");
    if (!c || !class_getInstanceMethod(c, sl)) {
        if (tries++ < 180) dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(1.0*NSEC_PER_SEC)), dispatch_get_global_queue(0,0), ^{ ARInstallAMSBodyHook(); });
        return;
    }
    done=YES;
    ARReplaceInstanceMethod(c, sl, (IMP)hooked_ams_setBodyParameters, (IMP *)&orig_ams_setBodyParameters);
    ar_log(@"AMSBODY hook installed (ams_setBodyParameters)");
}
static void ARInstallBuyBodyObserve(void) {
    static BOOL bodyDone = NO, fdsDone = NO;
    if (!bodyDone) {
        Class c = NSClassFromString(@"NSMutableURLRequest");
        if (c) {
            ARReplaceInstanceMethod(c, NSSelectorFromString(@"setHTTPBody:"),
                                    (IMP)hooked_setHTTPBody, (IMP *)&orig_setHTTPBody);
            gBuySpoof16 = [ARConfigDict()[@"buySpoof16"] boolValue];
            ar_log(@"BUYSPOOF16 = %d (config buySpoof16)", gBuySpoof16 ? 1 : 0);
            bodyDone = YES;
            ar_log(@"BUYBODY observer installed");
        }
    }
    if (!fdsDone) {
        Class f = NSClassFromString(@"AMSGenerateFDSTask");
        if (f) {
            ARReplaceInstanceMethod(f, NSSelectorFromString(@"runTask"),
                                    (IMP)hooked_fdsRunTask, (IMP *)&orig_fdsRunTask);
            ARReplaceInstanceMethod(f, NSSelectorFromString(@"deviceSupportsAFDSValues"),
                                    (IMP)hooked_devSupportsAFDS, (IMP *)&orig_devSupportsAFDS);
            ARReplaceInstanceMethod(f, NSSelectorFromString(@"deviceSupportsAFDSValuesV2"),
                                    (IMP)hooked_devSupportsAFDSV2, (IMP *)&orig_devSupportsAFDSV2);
            Class fm = object_getClass(f);
            if (fm) ARReplaceInstanceMethod(fm, NSSelectorFromString(@"deviceSupportsAFDSV2WithBag:logKey:"),
                                    (IMP)hooked_devSupportsAFDSV2Bag, (IMP *)&orig_devSupportsAFDSV2Bag);
            struct rebinding rebs[10] = {
                {"SecItemCopyMatching",       (void *)ar_SecItemCopyMatching,       (void **)&orig_SecItemCopyMatching},
                {"SecKeyCreateSignature",     (void *)ar_SecKeyCreateSignature,     (void **)&orig_SecKeyCreateSignature},
                {"SecKeyCreateDecryptedData", (void *)ar_SecKeyCreateDecryptedData, (void **)&orig_SecKeyCreateDecryptedData},
                {"SecKeyCreateEncryptedData", (void *)ar_SecKeyCreateEncryptedData, (void **)&orig_SecKeyCreateEncryptedData},
                {"SecKeyCreateWithData",      (void *)ar_SecKeyCreateWithData,      (void **)&orig_SecKeyCreateWithData},
                {"IOConnectCallMethod",       (void *)ar_IOConnectCallMethod,       (void **)&orig_IOConnectCallMethod},
                {"IOConnectCallStructMethod", (void *)ar_IOConnectCallStructMethod, (void **)&orig_IOConnectCallStructMethod},
                {"DeviceIdentityIsSupported", (void *)ar_DeviceIdentityIsSupported, (void **)&orig_DeviceIdentityIsSupported},
                {"IOConnectCallAsyncMethod",  (void *)ar_IOConnectCallAsyncMethod,  (void **)&orig_IOConnectCallAsyncMethod},
                {"IOConnectCallAsyncStructMethod", (void *)ar_IOConnectCallAsyncStructMethod, (void **)&orig_IOConnectCallAsyncStructMethod},
            };
            int rb = rebind_symbols(rebs, 10);
            ar_log(@"FDSSEP fishhook rebind_symbols rc=%d (+DeviceIdentityIsSupported force)", rb);
            fdsDone = YES;
            ARInstallFPDITrace();
            ar_log(@"AFDS runTask hook installed + AFDS-V2 support forced YES (FDS-SEP probe)");
        }
    }
}

static BOOL gBuyHooked = NO;
static BOOL gBuyScanned = NO;
static void ARInstallBuyObserver(void) {
    if (gBuyHooked) return;
    if (!ARIsStoreClient()) { gBuyHooked = YES; return; }   // only store clients; don't retry
    Class sc = NSClassFromString(@"AMSURLSession");
    if (!sc) return;                        // AppleMediaServices not loaded yet
    BOOL firstScan = !gBuyScanned;
    int hooked = 0;

    // Primary: the completion funnel (this AMS build's request API is promise-based,
    // so there is no …Request:completion: to wrap; everything funnels here).
    SEL funnel = NSSelectorFromString(@"_completeTaskWithTaskInfo:result:decodedObject:error:");
    if (orig_amsCompleteTask) hooked++;
    else if ([sc instancesRespondToSelector:funnel] &&
             ARReplaceInstanceMethod(sc, funnel, (IMP)hooked_amsCompleteTask, &orig_amsCompleteTask)) hooked++;

    // Transport-agnostic: hook the plist decoder so the buyProduct reply is caught
    // regardless of which networking stack delivered it (proven by the Frida bridge).
    Class plc = NSClassFromString(@"NSPropertyListSerialization");
    if (plc && !orig_plistWithData &&
        ARReplaceClassMethod(plc, NSSelectorFromString(@"propertyListWithData:options:format:error:"),
                             (IMP)hooked_plistWithData, &orig_plistWithData)) hooked++;

    // Secondary: any explicit …Request:…:completion: method (none on this build;
    // keeps the completion-wrap path available on other AMS versions).
    unsigned int n = 0; Method *ms = class_copyMethodList(sc, &n);
    for (unsigned int i = 0; i < n && gBuyCount < AR_BUY_MAX; i++) {
        SEL s = method_getName(ms[i]); const char *nm = sel_getName(s);
        if (strstr(nm, "completion:") == NULL) continue;
        if (!(strncmp(nm, "performRequest", 14) == 0 || strncmp(nm, "sendRequest", 11) == 0 ||
              strncmp(nm, "resumeRequest", 13) == 0 || strncmp(nm, "enqueueRequest", 14) == 0)) continue;
        unsigned int na = method_getNumberOfArguments(ms[i]);
        IMP imp = na == 4 ? (IMP)hooked_amsPerform : na == 5 ? (IMP)hooked_amsPerform3 : NULL;
        if (!imp) continue;
        int idx = gBuyCount; gBuySel[idx] = s;
        if (ARReplaceInstanceMethod(sc, s, imp, &gBuyOrig[idx])) { gBuyCount++; hooked++; }
    }

    // Second capture point: dataTaskWithRequest:…:completionHandler: — raw
    // NSURLSession completion ^(NSData*,NSURLResponse*,NSError*). Exists on this
    // build; covers the completion-handler path (the funnel covers the promise path).
    for (unsigned int i = 0; i < n && gBuyCount < AR_BUY_MAX; i++) {
        SEL s = method_getName(ms[i]); const char *nm = sel_getName(s);
        if (strncmp(nm, "dataTaskWithRequest", 19) != 0) continue;
        if (strstr(nm, "completionHandler:") == NULL) continue;
        unsigned int na = method_getNumberOfArguments(ms[i]);
        IMP imp = na == 4 ? (IMP)hooked_amsDataTask4 :
                  na == 5 ? (IMP)hooked_amsDataTask5 :
                  na == 6 ? (IMP)hooked_amsDataTask6 : NULL;
        if (!imp) continue;
        int idx = gBuyCount; gBuySel[idx] = s;
        if (ARReplaceInstanceMethod(sc, s, imp, &gBuyOrig[idx])) { gBuyCount++; hooked++; }
    }
    if (ms) free(ms);

    if (firstScan) gBuyScanned = YES;
    if (hooked == 0) {
        gBuyHooked = NO;                    // retry on next image load
        if (firstScan) ar_log(@"buyProduct observer: AMSURLSession present but funnel not found yet");
        return;
    }
    gBuyHooked = YES;
    ar_log(@"buyProduct observer installed (funnel=%@)", orig_amsCompleteTask ? @"yes" : @"no");
}

// AMSPaymentSheetTask / AMSMescalFairPlay (AppleMediaServices) load lazily in
// appstored/accountsd; retry each enabled install when a new image is added,
// until it succeeds. Registered only when at least one fix is enabled.
static void ARImageLoadCb(const struct mach_header *mh, intptr_t slide) {
    (void)mh; (void)slide;
    if (ARPaymentFixEnabled() && !gPaymentSheetHooked) ARInstallPaymentSheetFix();
    if (ARMescalRelay()      && !gMescalHooked)       ARInstallMescalRelay();
    if (ARMescalRelay()      && !orig_amsAnisetteHeaders) ARInstallAMSAnisette();
    if (ARLogBuyProduct() && ARIsStoreClient() && !gBuyHooked) ARInstallBuyObserver();
}

#pragma mark - Install

static sigjmp_buf gPatchJmp;
static volatile sig_atomic_t gPatchFaulted;
static void ARPatchSig(int s){ (void)s; gPatchFaulted=1; siglongjmp(gPatchJmp,1); }
__attribute__((noinline)) static int ARPatchTarget(void){ __asm__ volatile("" ::: "memory"); return 1; }
static void ARCodePatchProbe(void){
    static BOOL done=NO; if(done) return; done=YES;
    ar_log(@"CODEPATCH start (all CS bypasses on; granular, no sigsetjmp)");
    int before=ARPatchTarget();
    ar_log(@"CODEPATCH before=%d", before);
    void*fn=ptrauth_strip((void*)&ARPatchTarget, ptrauth_key_function_pointer);
    uintptr_t page=((uintptr_t)fn) & ~((uintptr_t)0x3fff);
    kern_return_t kr=mach_vm_protect(mach_task_self(),(mach_vm_address_t)page,0x4000,0,VM_PROT_READ|VM_PROT_WRITE|VM_PROT_EXECUTE);
    ar_log(@"CODEPATCH vm_protect(rwx) kr=%d (%s) fn=%p", kr, mach_error_string(kr), fn);
    if(kr!=KERN_SUCCESS){ ar_log(@"CODEPATCH stop: rwx refused"); return; }
    uint32_t patch[2]={0x52800540u /*mov w0,#42*/, 0xd65f03c0u /*ret*/};
    memcpy(fn, patch, sizeof(patch));
    ar_log(@"CODEPATCH wrote 8 bytes");
    sys_icache_invalidate(fn, sizeof(patch));
    ar_log(@"CODEPATCH icache invalidated; calling patched fn...");
    int after=ARPatchTarget();
    ar_log(@"CODEPATCH after=%d -> %s", after, after==42?"EXECUTABLE CODE PATCH WORKS":"no change");
}
static const void* ARAMSBase(void){
    uint32_t n=_dyld_image_count();
    for(uint32_t i=0;i<n;i++){ const char*nm=_dyld_get_image_name(i); if(nm&&strstr(nm,"AppleMediaServices")) return _dyld_get_image_header(i); }
    return NULL;
}
static void ARDumpIMP(const char*clsName,const char*selName){
    Class c=objc_getClass(clsName); if(!c){ ar_log(@"FPDICODE %s absent",clsName); return; }
    SEL sel=sel_registerName(selName);
    IMP imp=class_getMethodImplementation(c,sel);
    if(!imp){ ar_log(@"FPDICODE %s %s no-imp",clsName,selName); return; }
    const void*base=ARAMSBase();
    void*rawimp=ptrauth_strip((void*)imp, ptrauth_key_function_pointer);
    long off=base?((long)(uintptr_t)rawimp-(long)(uintptr_t)base):-1;
    struct sigaction sa,ob,os; memset(&sa,0,sizeof(sa)); sa.sa_handler=ARPatchSig; sigemptyset(&sa.sa_mask);
    sigaction(SIGBUS,&sa,&ob); sigaction(SIGSEGV,&sa,&os);
    if(sigsetjmp(gPatchJmp,1)==0){
        volatile uint8_t*p=(volatile uint8_t*)rawimp; char hb[600]; int k=0;
        for(int i=0;i<256 && k<596;i++){ static const char hx[]="0123456789abcdef"; uint8_t b=p[i]; hb[k++]=hx[b>>4]; hb[k++]=hx[b&15]; }
        hb[k]=0;
        ar_log(@"FPDICODE %s | %s | imp=%p amsoff=0x%lx | %s",clsName,selName,rawimp,off,hb);
    } else {
        ar_log(@"FPDICODE %s | %s | imp=%p amsoff=0x%lx | READ-FAULTED",clsName,selName,rawimp,off);
    }
    sigaction(SIGBUS,&ob,NULL); sigaction(SIGSEGV,&os,NULL);
}
static void ARDumpAMSText(void){
    static BOOL d=NO; if(d)return; d=YES;
    const void*base=ARAMSBase(); if(!base){ ar_log(@"AMSDUMP no base"); return; }
    const char*path="/var/mobile/Library/Caches/amstext.bin";
    FILE*fp=fopen(path,"wb"); if(!fp){ ar_log(@"AMSDUMP fopen fail errno=%d",errno); return; }
    struct sigaction sa,ob,os; memset(&sa,0,sizeof(sa)); sa.sa_handler=ARPatchSig; sigemptyset(&sa.sa_mask);
    sigaction(SIGBUS,&sa,&ob); sigaction(SIGSEGV,&sa,&os);
    size_t len=0xA30000; const uint8_t*p=(const uint8_t*)base; size_t good=0;
    static uint8_t buf[0x4000];
    for(size_t off=0; off<len; off+=0x4000){
        if(sigsetjmp(gPatchJmp,1)==0){ memcpy(buf,p+off,0x4000); good+=0x4000; }
        else { memset(buf,0,0x4000); }
        fwrite(buf,1,0x4000,fp);
    }
    sigaction(SIGBUS,&ob,NULL); sigaction(SIGSEGV,&os,NULL);
    fclose(fp);
    ar_log(@"AMSDUMP wrote %zu/%zu bytes to %s base=%p",good,len,path,base);
}
static void ARDumpFPDICode(void){
    static BOOL d=NO; if(d)return; d=YES;
    ar_log(@"FPDICODE AMS base=%p",ARAMSBase());
    ARDumpIMP("AMSFairPlayDeviceIdentity","fpdiLevelFor:bag:buyParams:requestMethod:completionHandler:");
    ARDumpIMP("AMSFairPlayDeviceIdentity","headersFor:bag:buyParams:networkProvider:completionHandler:");
    ARDumpIMP("AMSFairPlayDeviceIdentity","initializeSessionFor:buyParams:requestMethod:networkProvider:bag:completionHandler:");
    ARDumpIMP("AMSFairPlayDeviceIdentitySession","creationDataWithError:");
    ARDumpIMP("AMSFairPlayDeviceIdentitySession","signatureForData:error:");
}
static void ARInstallHooks(void) {
    // fairplaydeviceidentityd: the daemon that performs the FPDI (afds iOS-27) crypto.
    // The guest's has no fpdi-rk-ucrt SEP key -> FPDICreate -44651. Trace its SecItem/
    // SecKey/IOKit so we see exactly which key it looks up and which sign/selector it
    // uses, to bridge that one op to the phone (which HAS fpdi-rk-ucrt + signs it).
    {
        const char *pn = getprogname() ?: "";
        if (strstr(pn, "fairplayd")) {   // matches fairplayd AND fairplaydeviceidentityd
            static BOOL fpdidDone = NO;
            if (!fpdidDone) {
                fpdidDone = YES;
                struct rebinding rebs[11] = {
                    {"SecItemCopyMatching",       (void *)ar_SecItemCopyMatching,       (void **)&orig_SecItemCopyMatching},
                    {"SecKeyCreateSignature",     (void *)ar_SecKeyCreateSignature,     (void **)&orig_SecKeyCreateSignature},
                    {"SecKeyCreateDecryptedData", (void *)ar_SecKeyCreateDecryptedData, (void **)&orig_SecKeyCreateDecryptedData},
                    {"SecKeyCreateEncryptedData", (void *)ar_SecKeyCreateEncryptedData, (void **)&orig_SecKeyCreateEncryptedData},
                    {"SecKeyCreateWithData",      (void *)ar_SecKeyCreateWithData,      (void **)&orig_SecKeyCreateWithData},
                    {"IOConnectCallMethod",       (void *)ar_IOConnectCallMethod,       (void **)&orig_IOConnectCallMethod},
                    {"IOConnectCallStructMethod", (void *)ar_IOConnectCallStructMethod, (void **)&orig_IOConnectCallStructMethod},
                    {"IOConnectCallScalarMethod", (void *)ar_IOConnectCallScalarMethod, (void **)&orig_IOConnectCallScalarMethod},
                    {"DeviceIdentityIsSupported", (void *)ar_DeviceIdentityIsSupported, (void **)&orig_DeviceIdentityIsSupported},
                    {"IOConnectCallAsyncMethod",  (void *)ar_IOConnectCallAsyncMethod,  (void **)&orig_IOConnectCallAsyncMethod},
                    {"IOConnectCallAsyncStructMethod", (void *)ar_IOConnectCallAsyncStructMethod, (void **)&orig_IOConnectCallAsyncStructMethod},
                };
                int rb = rebind_symbols(rebs, 11);
                gFdsWinUntil = CFAbsoluteTimeGetCurrent() + 1.0e9;   // always-on trace in this daemon
                ar_log(@"FPDID daemon trace armed (%s) rebind rc=%d", pn, rb);
            }
            return;   // nothing else to hook here
        }
    }
    ARBridgeBaseURL();
    ar_log(@"installing hooks (bridge=%@ heavy=%d)", ARBridgeBaseURL(), (int)ARIsHeavyProcess());

    Class ctrl = NSClassFromString(@"AKAnisetteProvisioningController");
    if (ctrl) {
        ARReplaceInstanceMethod(ctrl, @selector(anisetteDataWithError:),
                                (IMP)hooked_anisetteDataWithError, (IMP *)&orig_anisetteDataWithError);
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"anisetteDataForURLRequest:error:"),
                                (IMP)hooked_anisetteDataForURLRequestError,
                                (IMP *)&orig_anisetteDataForURLRequestError);
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"fetchAnisetteDataAndProvisionIfNecessary:error:"),
                                (IMP)hooked_fetchAnisetteError, (IMP *)&orig_fetchAnisetteError);
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"_fetchAnisetteDataAndProvisionIfNecessary:error:"),
                                (IMP)hooked_fetchAnisetteErrorInternal,
                                (IMP *)&orig_fetchAnisetteErrorInternal);
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"anisetteDataWithCompletion:"),
                                (IMP)hooked_anisetteDataWithCompletion,
                                (IMP *)&orig_anisetteDataWithCompletion);
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"anisetteDataForURLRequest:completion:"),
                                (IMP)hooked_anisetteDataForURLRequestCompletion,
                                (IMP *)&orig_anisetteDataForURLRequestCompletion);
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"fetchAnisetteDataAndProvisionIfNecessary:withCompletion:"),
                                (IMP)hooked_fetchAnisetteCompletion, (IMP *)&orig_fetchAnisetteCompletion);
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"_fetchAnisetteDataAndProvisionIfNecessary:withCompletion:"),
                                (IMP)hooked_fetchAnisetteCompletionInternal,
                                (IMP *)&orig_fetchAnisetteCompletionInternal);
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"provisionWithCompletion:"),
                                (IMP)hooked_provisionWithCompletion, (IMP *)&orig_provisionWithCompletion);
    } else {
        ar_log(@"AKAnisetteProvisioningController not loaded yet");
    }

    Class device = NSClassFromString(@"AKDevice");
    if (device) {
        ARReplaceInstanceMethod(device, @selector(uniqueDeviceIdentifier),
                                (IMP)hooked_uniqueDeviceIdentifier, (IMP *)&orig_uniqueDeviceIdentifier);
        ARReplaceInstanceMethod(device, @selector(serverFriendlyDescription),
                                (IMP)hooked_serverFriendlyDescription, (IMP *)&orig_serverFriendlyDescription);
        ARReplaceInstanceMethod(device, @selector(localUserUUID),
                                (IMP)hooked_localUserUUID, (IMP *)&orig_localUserUUID);
        ARReplaceInstanceMethod(device, @selector(serialNumber),
                                (IMP)hooked_serialNumber, (IMP *)&orig_serialNumber);
        ARReplaceInstanceMethod(device, NSSelectorFromString(@"isStrongDeviceIdentitySupported"),
                                (IMP)hooked_isStrongDeviceIdentitySupported,
                                (IMP *)&orig_isStrongDeviceIdentitySupported);
    }

    if (ARPushRelay()) {
        Class apsc = NSClassFromString(@"APSConnection");
        if (apsc) {
            ARReplaceInstanceMethod(apsc, @selector(publicToken),
                                    (IMP)hooked_publicToken, (IMP *)&orig_publicToken);
        } else {
            ar_log(@"APSConnection not loaded yet (pushRelay)");
        }
    }

    if (ARDt1Store()) {
        Class amsua = NSClassFromString(@"AMSUserAgent");
        if (amsua) {
            if (!ARReplaceClassMethod(amsua, NSSelectorFromString(@"_sharedComponentFairPlayDeviceType"), (IMP)hooked_fp_devtype, (IMP *)&orig_fp_devtype))
                ARReplaceInstanceMethod(amsua, NSSelectorFromString(@"_sharedComponentFairPlayDeviceType"), (IMP)hooked_fp_devtype, (IMP *)&orig_fp_devtype);
        }
        Class ssd = NSClassFromString(@"SSDevice");
        if (ssd) {
            ARReplaceInstanceMethod(ssd, NSSelectorFromString(@"_fairPlayDeviceTypeString"), (IMP)hooked_ss_fp_devtype, (IMP *)&orig_ss_fp_devtype);
        }
    }

    Class req = NSClassFromString(@"NSMutableURLRequest");
    if (req) {
        ARReplaceInstanceMethod(req, @selector(ak_addAnisetteHeaders),
                                (IMP)hooked_ak_addAnisetteHeaders, (IMP *)&orig_ak_addAnisetteHeaders);
        ARReplaceInstanceMethod(req, @selector(ak_addClientInfoHeader),
                                (IMP)hooked_ak_addClientInfoHeader, (IMP *)&orig_ak_addClientInfoHeader);
        ARReplaceInstanceMethod(req, @selector(ak_addDeviceUDIDHeader),
                                (IMP)hooked_ak_addDeviceUDIDHeader, (IMP *)&orig_ak_addDeviceUDIDHeader);
        ARReplaceInstanceMethod(req, @selector(ak_addLocalUserUUIDHashHeader),
                                (IMP)hooked_ak_addLocalUserUUIDHashHeader,
                                (IMP *)&orig_ak_addLocalUserUUIDHashHeader);
        ARReplaceInstanceMethod(req, NSSelectorFromString(@"ak_addDeviceModel"),
                                (IMP)hooked_ak_addDeviceModel, (IMP *)&orig_ak_addDeviceModel);
        ARReplaceInstanceMethod(req, NSSelectorFromString(@"ak_addDeviceSerialNumberHeader"),
                                (IMP)hooked_ak_addDeviceSerialNumberHeader,
                                (IMP *)&orig_ak_addDeviceSerialNumberHeader);
        ARReplaceInstanceMethod(req, NSSelectorFromString(@"aa_addClientInfoHeaders"),
                                (IMP)hooked_aa_addClientInfoHeaders, (IMP *)&orig_aa_addClientInfoHeaders);
        ARReplaceInstanceMethod(req, NSSelectorFromString(@"ak_addAttestationDataHeaders"),
                                (IMP)hooked_ak_addAttestationDataHeaders,
                                (IMP *)&orig_ak_addAttestationDataHeaders);
    }

    // NSURLSession: stamp the snapshot onto GSA sign-in requests, which never
    // reach ak_addAnisetteHeaders (the "Verification Failed" path).
    Class urlSession = NSClassFromString(@"NSURLSession");
    if (urlSession) {
        ARReplaceInstanceMethod(urlSession, NSSelectorFromString(@"dataTaskWithRequest:completionHandler:"),
                                (IMP)hooked_dataTaskWithRequestCompletion,
                                (IMP *)&orig_dataTaskWithRequestCompletion);
        ARReplaceInstanceMethod(urlSession, NSSelectorFromString(@"dataTaskWithRequest:"),
                                (IMP)hooked_dataTaskWithRequest,
                                (IMP *)&orig_dataTaskWithRequest);
        ARReplaceInstanceMethod(urlSession, NSSelectorFromString(@"uploadTaskWithRequest:fromData:completionHandler:"),
                                (IMP)hooked_uploadTaskFromDataCompletion,
                                (IMP *)&orig_uploadTaskFromDataCompletion);
        ar_log(@"NSURLSession GSA header injection installed");
    }

    // --- AuthKit BAA / Absinthe (not IDS NAC) ---
    ar_log(@"BAA hooks: disableStrongDI=%d", (int)ARDisableStrongDI());

    BOOL asyncOK = ARHookAsyncCompletions();
    if (!asyncOK)
        ar_log(@"async completion hooks off (hookAsyncCompletions not set) — "
               @"NSXPC reply block cannot be re-invoked on iOS 27.2");

    Class signCtrl = NSClassFromString(@"AKAppleIDSigningController");
    if (signCtrl && asyncOK) {
        ARReplaceInstanceMethod(signCtrl, NSSelectorFromString(@"signingHeadersForRequest:completion:"),
                                (IMP)hooked_signingHeadersForRequest,
                                (IMP *)&orig_signingHeadersForRequest);
        ARReplaceInstanceMethod(signCtrl, NSSelectorFromString(@"absintheSignatureForData:completion:"),
                                (IMP)hooked_absintheSignatureForData,
                                (IMP *)&orig_absintheSignatureForData);
        ARReplaceInstanceMethod(signCtrl, NSSelectorFromString(@"attestationDataForRequest:completion:"),
                                (IMP)hooked_signCtrlAttestation,
                                (IMP *)&orig_signCtrlAttestation);
    } else if (!signCtrl) {
        ar_log(@"AKAppleIDSigningController not loaded yet");
    }

    if (ctrl) {
        // Synchronous variant: safe, returns a value (no escaping completion),
        // and overlays the attestation through ARWrapAttestationResult. Always on.
        ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"attestationDataForRequestData:error:"),
                                (IMP)hooked_attestReqDataError,
                                (IMP *)&orig_attestReqDataError);
        if (asyncOK) {
            ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"attestationDataForRequest:completion:"),
                                    (IMP)hooked_attestReqCompletion,
                                    (IMP *)&orig_attestReqCompletion);
            ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"attestationDataForRequestData:completion:"),
                                    (IMP)hooked_attestReqDataCompletion,
                                    (IMP *)&orig_attestReqDataCompletion);
            ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"fetchPeerAttestationDataForRequest:completion:"),
                                    (IMP)hooked_attestPeerCompletion,
                                    (IMP *)&orig_attestPeerCompletion);
            ARReplaceInstanceMethod(ctrl, NSSelectorFromString(@"fetchSignedDeviceInfoHeadersWithCompletion:"),
                                    (IMP)hooked_fetchSignedDeviceInfo,
                                    (IMP *)&orig_fetchSignedDeviceInfo);
        }
    }

    // AKNativeAnisetteService: the engine akd ACTUALLY uses on this VM (the
    // controller above is a facade that routes here, then into the local ADI
    // which fails with -45017). Serving the snapshot here is what lets sign-in
    // proceed. All hooks are synchronous / short-circuit, so none re-invoke an
    // escaping NSXPC reply block. Mirrors deploy/agent-src/agent.js.
    Class nas = NSClassFromString(@"AKNativeAnisetteService");
    if (nas) {
        ARReplaceInstanceMethod(nas, NSSelectorFromString(@"_tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:"),
                                (IMP)hooked_nasTqRoutingLastKnown, (IMP *)&orig_nasTqRoutingLastKnown);
        ARReplaceInstanceMethod(nas, NSSelectorFromString(@"_tq_anisetteDataForDSID:withError:"),
                                (IMP)hooked_nasTqForDSID, (IMP *)&orig_nasTqForDSID);
        ARReplaceInstanceMethod(nas, NSSelectorFromString(@"fetchAnisetteDataAndProvisionIfNecessary:withCompletion:"),
                                (IMP)hooked_nasFetchCompletion, (IMP *)&orig_nasFetchCompletion);
        ARReplaceInstanceMethod(nas, NSSelectorFromString(@"legacyAnisetteDataForDSID:withCompletion:"),
                                (IMP)hooked_nasLegacyForDSID, (IMP *)&orig_nasLegacyForDSID);
        ARReplaceInstanceMethod(nas, NSSelectorFromString(@"_isProcessExemptedFromVMBAA"),
                                (IMP)hooked_nasExemptVMBAA, (IMP *)&orig_nasExemptVMBAA);
        ar_log(@"AKNativeAnisetteService hooks installed (the engine akd uses)");
    } else {
        ar_log(@"AKNativeAnisetteService not loaded yet");
    }

    // The XPC service's methods. Off unless the plist says hookXPCService=YES:
    // the `completion` they receive on iOS 27.2 is not a block (akd died
    // calling it twice on 2026-12-11, EXC_ARM_PAC_FAIL then a jump to
    // 0xffffffff00000000), and a crash in akd under launchd is a crash loop
    // once the tweak is injected at every start. The controller hooks above
    // are the ones the Frida agent uses, and sign-in works on them alone.
    // deploy/svc_completion_probe.py logs what that argument really is.
    Class svc = NSClassFromString(@"AKAnisetteProvisioningService");
    if (svc && ![ARConfigDict()[@"hookXPCService"] boolValue]) {
        ar_log(@"AKAnisetteProvisioningService hooks off (hookXPCService not set)");
        svc = Nil;
    }
    if (svc) {
        ARReplaceInstanceMethod(svc, NSSelectorFromString(@"attestationDataForDevice:withRequest:completion:"),
                                (IMP)hooked_svcAttestDevice, (IMP *)&orig_svcAttestDevice);
        ARReplaceInstanceMethod(svc, NSSelectorFromString(@"attestationDataForRequestData:completion:"),
                                (IMP)hooked_svcAttestReqData, (IMP *)&orig_svcAttestReqData);
        ARReplaceInstanceMethod(svc, NSSelectorFromString(@"absintheSignatureForData:completion:"),
                                (IMP)hooked_svcAbsintheSig, (IMP *)&orig_svcAbsintheSig);
        ARReplaceInstanceMethod(svc, NSSelectorFromString(@"fetchSignedDeviceInfoHeadersWithCompletion:"),
                                (IMP)hooked_svcFetchSignedDI, (IMP *)&orig_svcFetchSignedDI);
    }

    Class baa = NSClassFromString(@"AKBAAAttestationData");
    if (baa) {
        ARReplaceInstanceMethod(baa, NSSelectorFromString(@"updateFromAnisetteData:"),
                                (IMP)hooked_baaUpdateFromAnisette,
                                (IMP *)&orig_baaUpdateFromAnisette);
        ARReplaceInstanceMethod(baa, NSSelectorFromString(@"_addAnisetteHeaders:"),
                                (IMP)hooked_baaAddAnisetteHeaders,
                                (IMP *)&orig_baaAddAnisetteHeaders);
        ARReplaceInstanceMethod(baa, NSSelectorFromString(@"allHeaders"),
                                (IMP)hooked_baaAllHeaders, (IMP *)&orig_baaAllHeaders);
        ARReplaceInstanceMethod(baa, NSSelectorFromString(@"allHeadersWithOptions:"),
                                (IMP)hooked_baaAllHeadersOpts, (IMP *)&orig_baaAllHeadersOpts);
        ARReplaceInstanceMethod(baa, NSSelectorFromString(@"encodeWithCoder:"),
                                (IMP)hooked_baaEncodeWithCoder, (IMP *)&orig_baaEncodeWithCoder);
    } else {
        ar_log(@"AKBAAAttestationData not loaded yet");
    }

    // AppleAccount Absinthe/NAC (Preferences). The three AAAbsintheContext NAC
    // operations are obfuscated 12-char selectors ("XXXXXXXXXXXX:error:"): proxy
    // each to the real phone over HTTP (deploy/absinthe_http_bridge.py), classify
    // by return type (object = data, char = bool). Mirrors absinthe_guest.js.
    Class absCtx = NSClassFromString(@"AAAbsintheContext");
    if (absCtx) {
        unsigned int n = 0;
        Method *ms = class_copyMethodList(absCtx, &n);
        for (unsigned int i = 0; i < n && gNacCount < AR_NAC_MAX; i++) {
            SEL sel = method_getName(ms[i]);
            const char *nm = sel_getName(sel);
            if (strlen(nm) != 19 || strcmp(nm + 12, ":error:") != 0) continue;
            BOOL alnum = YES;
            for (int k = 0; k < 12; k++) {
                char c = nm[k];
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) { alnum = NO; break; }
            }
            if (!alnum) continue;
            char *rt = method_copyReturnType(ms[i]);
            BOOL isBool = rt && (rt[0] == 'c' || rt[0] == 'B');
            if (rt) free(rt);
            int idx = gNacCount;
            gNacSel[idx] = sel;
            if (ARReplaceInstanceMethod(absCtx, sel,
                                        isBool ? (IMP)hooked_nac_bool : (IMP)hooked_nac_data,
                                        &gNacOrig[idx])) {
                gNacCount++;
                ar_log(@"NAC proxied -[AAAbsintheContext %s] (%s)", nm, isBool ? "bool" : "data");
            }
        }
        if (ms) free(ms);
        if (gNacCount == 0) ar_log(@"AAAbsintheContext present but no NAC selectors matched");
        else ar_log(@"AAAbsintheContext NAC: %d selector(s) proxied to phone via %@", gNacCount, ARNacBaseURL());
    } else {
        ar_log(@"AAAbsintheContext not loaded (not the Preferences sign-in process?)");
    }

    Class strongSigner = NSClassFromString(@"AKStrongDeviceIdentitySigner");
    if (strongSigner) {
        ARReplaceInstanceMethod(strongSigner,
                                NSSelectorFromString(@"_shouldExcludeBAAForProcessName:requestHostName:completion:"),
                                (IMP)hooked_shouldExcludeBAA, (IMP *)&orig_shouldExcludeBAA);
        ARReplaceInstanceMethod(strongSigner,
                                NSSelectorFromString(@"baaV1HeadersForRequestData:attestationData:completion:"),
                                (IMP)hooked_baaV1Headers, (IMP *)&orig_baaV1Headers);
    }

    Class diWrap = NSClassFromString(@"AKDeviceIdentityWrapper");
    if (diWrap) {
        ARReplaceInstanceMethod(diWrap, NSSelectorFromString(@"createBAASignatureForDataFields:completion:"),
                                (IMP)hooked_createBAASignature, (IMP *)&orig_createBAASignature);
    }

    // App Store authorization-sheet (Angel) fix, opt-in. Install now if the class
    // is already present, and watch image loads for appstored's lazy load of it.
    if (ARPaymentFixEnabled()) ARInstallPaymentSheetFix();

    // Mescal (FairPlay SAP) relay for the App Store "Get"/buyProduct path.
    if (ARMescalRelay()) ARInstallMescalRelay();
    // iTunes AMD anisette (X-Apple-AMD*) for the buyProduct SP machine step.
    if (ARMescalRelay()) ARInstallAMSAnisette();

    // buyProduct response observer (store clients only) — read the server verdict.
    if (ARLogBuyProduct() && ARIsStoreClient()) ARInstallBuyObserver();

    // B/M3: one-shot dump of the native authenticate chain's API (store client or
    // the App Store UI app, where AKAppleIDAuthenticationController lives).
    if (ARLogBuyProduct() && (ARIsStoreClient() || ARIsAppStoreUI())) { ARDumpAuthClasses(); ARInstallAuthObserve(); }
    if (ARLogBuyProduct() && ARIsStoreClient()) ARInstallBuyBodyObserve();
    ARInstallMGSpoof();  // ogni processo in cui il tweak e iniettato (guard idSpoofMG/done interna)
    if (ARIsStoreClient() || ARIsAppStoreUI() || ARIsAccountDaemon()) ARInstallAMSDeviceSpoof();
    if (ARIsStoreClient() || ARIsAppStoreUI() || ARIsAccountDaemon()) ARInstallAMSBodyHook();

    // App Store UI app: poll for and present the authorization password sheet that
    // appstored relays but cannot show itself. Self-gates on process + pref; the
    // timer retries presentation until the app has a key window / top VC.
    if (ARAuthDialogRelay() && ARIsAppStoreUI()) ARInstallAuthDialogPresenter();

    // Watch image loads once if any AMS feature is enabled but not yet installed
    // (AMSPaymentSheetTask / AMSMescalFairPlay / AMSURLSession load lazily).
    if ((ARPaymentFixEnabled() && !gPaymentSheetHooked) ||
        (ARMescalRelay()      && !gMescalHooked) ||
        (ARMescalRelay()      && !orig_amsAnisetteHeaders) ||
        (ARLogBuyProduct() && ARIsStoreClient() && !gBuyHooked)) {
        static BOOL imgCbRegistered = NO;
        if (!imgCbRegistered) {
            _dyld_register_func_for_add_image(ARImageLoadCb);
            imgCbRegistered = YES;
            ar_log(@"watching image loads for lazy AMS classes (payment sheet / mescal relay)");
        }
    }

    if (ARIsHeavyProcess()) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            (void)ARCurrentSnapshot(YES);
        });
    }
}

// Exported so Frida can force hook install if GCD deferred work hasn't run yet.
__attribute__((visibility("default")))
void AnisetteRemoteForceInstall(void) {
    ar_log(@"AnisetteRemoteForceInstall()");
    ARInstallHooks();
}

__attribute__((constructor))
static void AnisetteRemoteInit(void) {
    // Log immediately (proves ctor ran). Hook install is deferred one hop so
    // dlopen under Frida's pthread returns before ObjC swizzling.
    ar_log(@"ctor enter — scheduling hooks");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        ar_log(@"ctor deferred — installing hooks");
        ARInstallHooks();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                           ARInstallHooks();
                       });
    });
}
