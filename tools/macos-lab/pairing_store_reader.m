// Exact, read-only Keychain query. Never logs attribute values or key data.
// Data retrieval uses a two-step supported pattern: an attributes-only select
// (which works on both the file and data-protection keychains) that confirms
// exactly one match and returns a persistent reference, then a retrieval of that
// exact item by its persistent reference. This avoids the unsupported
// kSecMatchLimitAll + kSecReturnData combination that the file (default) keychain
// rejects with errSecParam (-50), and it pins the selected item against change.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <CommonCrypto/CommonCrypto.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdlib.h>

static int Report(NSDictionary *report, int code) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:report options:0 error:NULL];
    if (data) { fwrite(data.bytes, 1, data.length, stdout); putchar('\n'); }
    return code;
}

// First 12 hex chars of SHA-256: a one-way fingerprint, never the value itself.
static NSString *Sha12(NSData *data) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    return [NSString stringWithFormat:@"%02x%02x%02x%02x%02x%02x",
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]];
}

// A field name is "private" if it looks like secret key material. Such fields are
// summarized by length only, never by any fingerprint.
static BOOL NameLooksPrivate(NSString *name) {
    NSString *lower = name.lowercaseString;
    for (NSString *needle in @[@"sk", @"secret", @"seed", @"priv"]) {
        if ([lower containsString:needle]) return YES;
    }
    return NO;
}

// Sanitized summary of a single leaf value: type, length, and for non-private
// data a sha256-12 fingerprint. Never emits raw bytes, strings, or numbers.
static NSDictionary *SummarizeLeaf(NSString *name, id value) {
    NSMutableDictionary *entry = [@{@"field": name ?: @"?",
        @"type": NSStringFromClass([value class]) ?: @"?"} mutableCopy];
    if ([value isKindOfClass:[NSData class]]) {
        entry[@"len"] = @([(NSData *)value length]);
        if (NameLooksPrivate(name)) entry[@"private_omitted"] = @YES;
        else entry[@"sha12"] = Sha12(value);
    } else if ([value isKindOfClass:[NSString class]]) {
        entry[@"len"] = @([(NSString *)value length]);
    } else if ([value isKindOfClass:[NSArray class]] || [value isKindOfClass:[NSDictionary class]]) {
        entry[@"count"] = @([(id)value count]);
    }
    return entry;
}

// A plist-serializable copy of a record: only NSData/NSString/NSNumber/NSDate
// values survive, so non-serializable attributes (e.g. accc SecAccessControl,
// persistent refs) are dropped. v_Data and the metadata attributes are retained.
static NSDictionary *PlistSafeRecord(NSDictionary *record) {
    NSMutableDictionary *safe = [NSMutableDictionary dictionary];
    for (id key in record) {
        id value = record[key];
        if ([value isKindOfClass:[NSData class]] || [value isKindOfClass:[NSString class]] ||
            [value isKindOfClass:[NSNumber class]] || [value isKindOfClass:[NSDate class]]) {
            safe[[key description]] = value;
        }
    }
    return safe;
}

// Sanitized summary of a record's keychain attributes (not its secret data).
// Excludes the data blob and the persistent reference.
static NSArray *SummarizeAttributes(NSDictionary *record) {
    NSMutableArray *attributes = [NSMutableArray array];
    for (id key in [record.allKeys sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
            return [[a description] compare:[b description]]; }]) {
        if ([key isEqual:(__bridge id)kSecValueData] ||
            [key isEqual:(__bridge id)kSecValuePersistentRef]) continue;
        [attributes addObject:SummarizeLeaf([key description], record[key])];
    }
    return attributes;
}

// Sanitized structural summary of the record's data blob: length, one-way
// fingerprint, and, when it parses as a property list, its inner field schema.
static NSDictionary *SummarizeBlob(NSData *blob) {
    NSMutableDictionary *data = [@{@"len": @(blob.length), @"sha12": Sha12(blob)} mutableCopy];
    id plist = [NSPropertyListSerialization propertyListWithData:blob options:0 format:NULL error:NULL];
    if ([plist isKindOfClass:[NSDictionary class]]) {
        data[@"blob_format"] = @"plist_dict";
        NSMutableArray *inner = [NSMutableArray array];
        for (id key in [[plist allKeys] sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
                return [[a description] compare:[b description]]; }]) {
            [inner addObject:SummarizeLeaf([key description], plist[key])];
        }
        data[@"inner_fields"] = inner;
    } else {
        data[@"blob_format"] = @"opaque_not_plist";
    }
    return data;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool { @try {
        NSMutableDictionary *args = [NSMutableDictionary dictionary];
        NSSet *allowed = [NSSet setWithArray:@[@"--group", @"--type", @"--service",
            @"--keychain", @"--export-record", @"--inspect-structure"]];
        for (int i = 1; i < argc; i += 2) {
            NSString *key = [NSString stringWithUTF8String:argv[i]];
            if (i + 1 >= argc || ![allowed containsObject:key] || args[key])
                return Report(@{@"status": @"invalid_arguments"}, 2);
            NSString *value = [NSString stringWithUTF8String:argv[i + 1]];
            if (!value.length) return Report(@{@"status": @"invalid_arguments"}, 2);
            args[key] = value;
        }
        NSString *group = args[@"--group"], *typeText = args[@"--type"], *service = args[@"--service"];
        NSString *keychain = args[@"--keychain"], *output = args[@"--export-record"];
        BOOL structure = args[@"--inspect-structure"] != nil;
        if (output && structure) return Report(@{@"status": @"invalid_arguments"}, 2);
        NSRegularExpression *groupPattern = [NSRegularExpression regularExpressionWithPattern:@"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$" options:0 error:NULL];
        NSRegularExpression *typePattern = [NSRegularExpression regularExpressionWithPattern:@"^(0[xX][0-9a-fA-F]+|[0-9]+)$" options:0 error:NULL];
        NSRegularExpression *servicePattern = [NSRegularExpression regularExpressionWithPattern:@"^[\\x20-\\x7e]{1,256}$" options:0 error:NULL];
        // Exactly one selector (type or service) narrows the match beyond the group.
        if (!group || (!typeText == !service) ||
            ![groupPattern numberOfMatchesInString:group options:0 range:NSMakeRange(0, group.length)] ||
            (typeText && ![typePattern numberOfMatchesInString:typeText options:0 range:NSMakeRange(0, typeText.length)]) ||
            (service && ![servicePattern numberOfMatchesInString:service options:0 range:NSMakeRange(0, service.length)]) ||
            ![@[@"data-protection", @"default"] containsObject:keychain ?: @""])
            return Report(@{@"status": @"invalid_query"}, 2);
        unsigned long long numericType = 0;
        if (typeText) {
            errno = 0;
            numericType = strtoull(typeText.UTF8String, NULL, [typeText.lowercaseString hasPrefix:@"0x"] ? 16 : 10);
            if (errno || numericType > UINT32_MAX) return Report(@{@"status": @"invalid_type"}, 2);
        }
        BOOL wantData = (output != nil) || structure;
        BOOL dataProtection = [keychain isEqualToString:@"data-protection"];
        // Export directory must already exist, be owned by this user and private.
        NSString *parent = output.stringByDeletingLastPathComponent;
        int directory = -1;
        if (output) {
            if (!output.isAbsolutePath || ![output isEqualToString:output.stringByStandardizingPath])
                return Report(@{@"status": @"invalid_export_path"}, 2);
            directory = open(parent.fileSystemRepresentation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            struct stat st;
            if (directory < 0 || fstat(directory, &st) || st.st_uid != getuid() || (st.st_mode & 077)) {
                if (directory >= 0) close(directory);
                return Report(@{@"status": @"export_directory_must_be_owned_and_0700"}, 2);
            }
        }
        LAContext *auth = [[LAContext alloc] init];
        auth.interactionNotAllowed = YES;
        // Step 1: attributes-only selection (supported with kSecMatchLimitAll on
        // both keychains). Request a persistent reference so step 2 can retrieve
        // exactly this item, never a re-matched one.
        NSMutableDictionary *select = [@{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrAccessGroup: group,
            (__bridge id)kSecAttrSynchronizable: (__bridge id)kSecAttrSynchronizableAny,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecUseAuthenticationContext: auth,
        } mutableCopy];
        if (typeText) select[(__bridge id)kSecAttrType] = @(numericType);
        if (service) select[(__bridge id)kSecAttrService] = service;
        if (dataProtection) select[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
        if (wantData) select[(__bridge id)kSecReturnPersistentRef] = @YES;
        CFTypeRef rawSelect = NULL;
        OSStatus selectStatus = SecItemCopyMatching((__bridge CFDictionaryRef)select, &rawSelect);
        id selected = CFBridgingRelease(rawSelect);
        if (selectStatus != errSecSuccess) {
            if (directory >= 0) close(directory);
            return Report(@{@"status": @"query_failed", @"stage": @"select", @"osstatus": @(selectStatus)}, 3);
        }
        NSArray *records = [selected isKindOfClass:[NSArray class]] ? selected : (selected ? @[selected] : @[]);
        if (!wantData) return Report(@{@"status": @"inspected", @"osstatus": @0,
            @"record_count": @(records.count), @"secret_data_requested": @NO}, 0);
        if (records.count != 1 || ![records[0] isKindOfClass:[NSDictionary class]]) {
            if (directory >= 0) close(directory);
            return Report(@{@"status": @"requires_exactly_one_record", @"record_count": @(records.count)}, 4);
        }
        NSDictionary *selectedAttributes = records[0];
        NSData *persistentRef = selectedAttributes[(__bridge id)kSecValuePersistentRef];
        if (![persistentRef isKindOfClass:[NSData class]]) {
            if (directory >= 0) close(directory);
            return Report(@{@"status": @"persistent_ref_missing"}, 4);
        }
        // Step 2: retrieve exactly the selected item by its persistent reference
        // (default kSecMatchLimitOne + kSecReturnData is supported on both keychains).
        NSMutableDictionary *fetch = [@{
            (__bridge id)kSecValuePersistentRef: persistentRef,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecReturnData: @YES,
            (__bridge id)kSecUseAuthenticationContext: auth,
        } mutableCopy];
        if (dataProtection) fetch[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
        CFTypeRef rawFetch = NULL;
        OSStatus fetchStatus = SecItemCopyMatching((__bridge CFDictionaryRef)fetch, &rawFetch);
        id fetched = CFBridgingRelease(rawFetch);
        NSData *recordData = ([fetched isKindOfClass:[NSDictionary class]] &&
            [fetched[(__bridge id)kSecValueData] isKindOfClass:[NSData class]])
            ? fetched[(__bridge id)kSecValueData] : nil;
        if (structure) {
            // No secret material leaves the process: only names, types, lengths,
            // and one-way fingerprints of non-private fields. The data blob is
            // summarized only if its retrieval was permitted; a gated retrieval
            // (e.g. -25308 interaction-required) reports status, never the data.
            NSMutableDictionary *report = [@{
                @"status": @"structure_summarized",
                @"access_group": group, @"keychain": keychain,
                @"attributes": SummarizeAttributes(selectedAttributes),
                @"secret_data_exported": @NO,
            } mutableCopy];
            if (typeText) report[@"type"] = @(numericType);
            if (service) report[@"service"] = service;
            report[@"record_data"] = recordData ? SummarizeBlob(recordData)
                : @{@"access": @"unavailable", @"retrieve_osstatus": @(fetchStatus)};
            return Report(report, 0);
        }
        if (fetchStatus != errSecSuccess) {
            if (directory >= 0) close(directory);
            return Report(@{@"status": @"query_failed", @"stage": @"retrieve", @"osstatus": @(fetchStatus)}, 3);
        }
        if (!recordData) {
            if (directory >= 0) close(directory);
            return Report(@{@"status": @"record_data_missing"}, 4);
        }
        NSDictionary *record = fetched;
        NSMutableDictionary *envelope = [@{@"format": @"opensidecar-selected-keychain-record-v1",
            @"access_group": group, @"keychain": keychain, @"record": PlistSafeRecord(record)} mutableCopy];
        if (typeText) envelope[@"type"] = @(numericType);
        if (service) envelope[@"service"] = service;
        NSData *data = [NSPropertyListSerialization dataWithPropertyList:envelope
            format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
        if (!data || data.length > 1048576) {
            close(directory);
            return Report(@{@"status": @"record_not_exportable"}, 4);
        }
        int fd = openat(directory, output.lastPathComponent.fileSystemRepresentation,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        close(directory);
        if (fd < 0) return Report(@{@"status": @"exclusive_export_open_failed"}, 5);
        const uint8_t *bytes = data.bytes;
        size_t remaining = data.length;
        BOOL ok = YES;
        while (remaining) {
            ssize_t wrote = write(fd, bytes, remaining);
            if (wrote < 0 && errno == EINTR) continue;
            if (wrote <= 0) { ok = NO; break; }
            bytes += wrote; remaining -= (size_t)wrote;
        }
        if (ok && fsync(fd)) ok = NO;
        if (close(fd)) ok = NO;
        return Report(@{@"status": ok ? @"exported_protected_record" : @"export_incomplete",
            @"credential_clone_created": @NO}, ok ? 0 : 5);
    } @catch (NSException *exception) {
        (void)exception;
        return Report(@{@"status": @"reader_failed"}, 6);
    } }
}
