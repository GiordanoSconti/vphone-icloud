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
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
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

// paymentSheetFix: "off" (default) | "legacy". On this guest appstored presents
// the App Store authorization sheet in-process via SPKPaymentSheet /
// ServicesPaymentAngel, which never launches the Angel, so the sheet silently
// never appears. "legacy" pins the SPK-decision getters to NO (steering onto the
// AuthKit presentation that the working iCloud dialogs use) and fills the nil
// presenting-scene getters with the App Store's foreground scene.
static BOOL ARPaymentFixLegacy(void) {
    static BOOL loaded = NO;
    static BOOL on = NO;
    if (!loaded) {
        id m = ARConfigDict()[@"paymentSheetFix"];
        on = [m isKindOfClass:[NSString class]] && [m caseInsensitiveCompare:@"legacy"] == NSOrderedSame;
        loaded = YES;
    }
    return on;
}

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
        BOOL v = orig_isStrongDeviceIdentitySupported
                     ? orig_isStrongDeviceIdentitySupported(self, _cmd)
                     : NO;
        ar_log(@"isStrongDeviceIdentitySupported → %d (attestationMode=strong)", (int)v);
        return v;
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

static BOOL gPaymentSheetHooked = NO;
static void ARInstallPaymentSheetFix(void) {
    if (gPaymentSheetHooked) return;
    Class ps = NSClassFromString(@"AMSPaymentSheetTask");
    if (!ps) return;                       // AppleMediaServices not loaded yet
    gPaymentSheetHooked = YES;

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
static IMP orig_plistWithData = NULL;
static id hooked_plistWithData(Class self, SEL _cmd, id data, NSUInteger opts, void *fmt, NSError **err) {
    id result = orig_plistWithData
        ? ((id (*)(Class, SEL, id, NSUInteger, void *, NSError **))orig_plistWithData)(self, _cmd, data, opts, fmt, err)
        : nil;
    @try {
        if ([result isKindOfClass:[NSDictionary class]]) {
            NSDictionary *d = result;
            if (d[@"failureType"] || d[@"songList"] || d[@"dialog"] || d[@"customerMessage"] ||
                d[@"download-queue-item-count"] || d[@"jingleDocType"] || d[@"cancel-purchase-batch"]) {
                NSString *s = [d description];
                if (s.length > 2200) s = [s substringToIndex:2200];
                ar_log(@"BUY [plist] %@", s);
            }
        }
    } @catch (__unused NSException *e) {}
    return result;
}

// +[AMSAnisette _headersForRequest:account:type:] — for type 2 the store wants the
// iTunes AMD anisette headers (X-Apple-AMD / X-Apple-AMD-M), the "SP" machine step
// of buyProduct (customerMessage "AMD-Action:buyProduct:SP"). The SEP-less guest
// can't build them, so relay to the phone's AMSAnisette (mirrors fp_sap_bridge.py's
// anisette2) and return those headers. Other types fall through to the original.
static IMP orig_amsAnisetteHeaders = NULL;
static id hooked_amsAnisetteHeaders(Class self, SEL _cmd, id req, id account, long type) {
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
                        return hdrs;
                    }
                }
            }
            ar_log(@"anisette2 (AMD) type=2 relay failed status=%ld — falling back to local", (long)status);
        }
    } @catch (__unused NSException *e) {}
    return orig_amsAnisetteHeaders
        ? ((id (*)(Class, SEL, id, id, long))orig_amsAnisetteHeaders)(self, _cmd, req, account, type)
        : nil;
}

static void ARInstallAMSAnisette(void) {
    if (orig_amsAnisetteHeaders) return;
    Class amsAni = NSClassFromString(@"AMSAnisette");
    if (!amsAni) return;                    // AppleMediaServices not loaded yet
    ARReplaceClassMethod(amsAni, NSSelectorFromString(@"_headersForRequest:account:type:"),
                         (IMP)hooked_amsAnisetteHeaders, &orig_amsAnisetteHeaders);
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
    if (ARPaymentFixLegacy() && !gPaymentSheetHooked) ARInstallPaymentSheetFix();
    if (ARMescalRelay()      && !gMescalHooked)       ARInstallMescalRelay();
    if (ARMescalRelay()      && !orig_amsAnisetteHeaders) ARInstallAMSAnisette();
    if (ARLogBuyProduct() && ARIsStoreClient() && !gBuyHooked) ARInstallBuyObserver();
}

#pragma mark - Install

static void ARInstallHooks(void) {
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
    if (ARPaymentFixLegacy()) ARInstallPaymentSheetFix();

    // Mescal (FairPlay SAP) relay for the App Store "Get"/buyProduct path.
    if (ARMescalRelay()) ARInstallMescalRelay();
    // iTunes AMD anisette (X-Apple-AMD*) for the buyProduct SP machine step.
    if (ARMescalRelay()) ARInstallAMSAnisette();

    // buyProduct response observer (store clients only) — read the server verdict.
    if (ARLogBuyProduct() && ARIsStoreClient()) ARInstallBuyObserver();

    // Watch image loads once if any AMS feature is enabled but not yet installed
    // (AMSPaymentSheetTask / AMSMescalFairPlay / AMSURLSession load lazily).
    if ((ARPaymentFixLegacy() && !gPaymentSheetHooked) ||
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
