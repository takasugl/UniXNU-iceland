// SPDX-License-Identifier: BSD-2-Clause-Patent
// Built only by mac_launcher.py. No first-install or persistent operation.
#import <AppKit/AppKit.h>
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/getsect.h>
#import <mach-o/ldsyms.h>
#import <sys/stat.h>
#import <unistd.h>
#import "config.h"

typedef struct {
    NSString *name;
    const char *section;
    size_t size;
    NSString *digest;
} Payload;
static const Payload files[] = PAYLOADS;
enum { Loader, Kit, Tool };
static NSString *const notice = @"OPD2513 只读预检 · 只能临时启动，不能首装或刷写分区。\n"
                                 "含本地固件和工具，仅供本机所有者自用，请勿分发。";

static void require(BOOL ok, NSString *reason) {
    if (!ok) @throw [NSException exceptionWithName:@"Iceland" reason:reason userInfo:nil];
}

static void verify(const Payload *p, NSData *data) {
    require(data && data.length == p->size && data.length <= UINT32_MAX, @"启动文件长度不符。");
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, hash);
    NSMutableString *hex = [NSMutableString string];
    for (size_t i = 0; i < sizeof(hash); ++i) [hex appendFormat:@"%02x", hash[i]];
    require([hex isEqual:p->digest], @"启动文件校验失败，已停止。");
}

// A nil destination is the complete offline check. It never extracts or runs the tool.
static void stage(NSString *root) {
    for (size_t i = 0; i < sizeof(files) / sizeof(*files); ++i) {
        const Payload *p = &files[i];
        unsigned long size = 0;
        uint8_t *bytes = getsectiondata(&_mh_execute_header, "__ICELAND", p->section, &size);
        require(bytes && size == p->size, @"缺少内置启动文件。");
        NSData *blob = [NSData dataWithBytesNoCopy:bytes length:size freeWhenDone:NO];
        verify(p, blob);
        if (root) {
            NSString *path = [root stringByAppendingPathComponent:p->name];
            require([blob writeToFile:path options:NSDataWritingWithoutOverwriting error:NULL] &&
                    chmod(path.fileSystemRepresentation, i == Tool ? 0500 : 0400) == 0,
                    @"无法准备临时文件，请检查磁盘剩余空间。");
        }
    }
}

static NSString *checkedPath(NSString *root, int index) {
    const Payload *p = &files[index];
    NSString *path = [root stringByAppendingPathComponent:p->name];
    struct stat st;
    require(path.isAbsolutePath && lstat(path.fileSystemRepresentation, &st) == 0 &&
            S_ISREG(st.st_mode) && st.st_uid == getuid() && st.st_nlink == 1 &&
            (st.st_mode & 07777) == (index == Tool ? 0500 : 0400) && st.st_size == (off_t)p->size,
            @"临时文件发生变化。");
    @autoreleasepool {
        verify(p, [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:NULL]);
    }
    return path;
}

// Use only the pinned local executable, with no shell, inherited startup settings
// or serial overrides. Keep combined device output private even on failures.
static NSString *runTool(NSString *root, NSArray *args, int seconds) {
    NSString *path = checkedPath(root, Tool);
    NSString *log = [root stringByAppendingPathComponent:@"response"];
    int fd = open(log.fileSystemRepresentation, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    require(fd >= 0, @"无法准备临时输出。");
    NSFileHandle *sink = [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
    require(unlink(log.fileSystemRepresentation) == 0, @"无法清理临时输出。");
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:path];
    task.currentDirectoryURL = [NSURL fileURLWithPath:root];
    task.arguments = args;
    task.environment = @{@"PATH": @"/usr/bin:/bin", @"LANG": @"C", @"HOME": root, @"TMPDIR": root};
    task.standardInput = NSFileHandle.fileHandleWithNullDevice;
    task.standardOutput = task.standardError = sink;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    task.terminationHandler = ^(NSTask *child) { (void)child; dispatch_semaphore_signal(done); };
    require([task launchAndReturnError:NULL], @"无法启动内置 Fastboot。");
    if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, seconds * NSEC_PER_SEC))) {
        if (task.running) kill(task.processIdentifier, SIGKILL);
        [task waitUntilExit];
        require(NO, @"Fastboot 超时，已停止，不会自动重试。");
    }
    require(task.terminationReason == NSTaskTerminationReasonExit && task.terminationStatus == 0,
            @"Fastboot 返回错误，请检查 USB 连接和当前模式。");
    [sink seekToFileOffset:0];
    NSData *data = [sink readDataOfLength:1048577];
    [sink closeFile];
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    require(data.length <= 1048576 && text, @"Fastboot 返回的数据异常。");
    return text;
}

typedef NSString *(^Transport)(NSArray *args, int timeout);

static BOOL matches(NSString *text, NSString *pattern) {
    return [text rangeOfString:pattern options:NSRegularExpressionSearch].location != NSNotFound;
}

static NSArray *lines(NSString *text) {
    return [text componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet];
}

static NSString *trim(NSString *text) {
    return [text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
}

static NSArray *device(Transport run) {
    NSArray *result = nil;
    for (NSString *line in lines(run(@[@"devices", @"-l"], 10))) {
        if (!trim(line).length) continue;
        NSMutableArray *parts = [NSMutableArray array];
        for (NSString *part in [line componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceCharacterSet])
            if (part.length) [parts addObject:part];
        require(!result && parts.count == 3 && [parts[1] isEqual:@"fastboot"] &&
                matches(parts[2], @"\\Ausb:[A-Za-z0-9._:-]+\\z"), @"请只连接一台原厂 Fastboot 平板。");
        result = parts;
    }
    return result;
}

static void variable(Transport run, NSString *target, NSString *key, NSString *expected) {
    NSString *prefix = [key stringByAppendingString:@":"];
    NSMutableArray<NSString *> *values = [NSMutableArray array];
    for (NSString *line in lines(run(@[@"-s", target, @"getvar", key], 10)))
        if ([line hasPrefix:prefix]) [values addObject:trim([line substringFromIndex:prefix.length])];
    BOOL valid = [values isEqual:@[expected]];
    if ([key hasPrefix:@"partition-size:"])
        valid = values.count == 1 && matches(values.firstObject, @"\\A0[xX][0-9a-fA-F]{1,16}\\z") &&
                strtoull(values.firstObject.UTF8String, NULL, 16) == strtoull(expected.UTF8String, NULL, 16);
    require(valid, [NSString stringWithFormat:@"设备检查未通过（%@）。已停止。", key]);
}

static void transfer(Transport run, NSString *root, int index, NSString *target) {
    NSString *path = checkedPath(root, index);
    NSString *ack = run(@[@"-s", target, @"boot", path], 120);
    NSMutableArray *actions = [NSMutableArray array];
    for (NSString *line in lines(ack)) {
        if (matches(line, @"^Sending 'boot\\.img'\\s+.*?\\bOKAY\\b")) [actions addObject:@"send"];
        if (matches(line, @"^Booting\\s+.*?\\bOKAY\\b")) [actions addObject:@"boot"];
    }
    require([actions isEqual:@[@"send", @"boot"]], @"未收到完整的传输和启动回执，请检查平板。");
}

static void checkConsole(NSString *console) {
    int markers = 0, models = 0, modes = 0;
    BOOL started = NO;
    for (NSString *raw in lines(console)) {
        NSString *tag = @"(bootloader) ";
        NSString *line = trim([raw hasPrefix:tag] ? [raw substringFromIndex:tag.length] : raw);
        if ([line isEqual:RAM_MARKER]) ++markers;
        if ([line hasPrefix:@"Model:"]) {
            ++models;
            require([line isEqual:@"Model: OnePlus Pad 3 Pro OPD2513"], @"平板型号不符。");
        }
        if ([line hasPrefix:@"ABL boot mode:"]) {
            ++modes;
            require([line hasPrefix:@"ABL boot mode: normal ("], @"平板引导模式异常。");
        }
        if ([line containsString:@"starting U-Boot fastboot over USB"]) started = YES;
    }
    require(markers == 1 && models == 1 && modes == 1 && started, @"未识别到预期的临时 U-Boot。");
}

// Native equivalent of start._send. The build imports start.NATIVE in order.
// No user-supplied Fastboot command, device selector or file path is accepted.
static void sendRAM(NSString *root, Transport execute, void (^pauseHalfSecond)(void)) {
    Transport run = ^NSString *(NSArray *args, int timeout) {
        NSString *text = execute(args, timeout);
        require(!matches(text, @"(?i)\\bFAILED\\b|fastboot: error:"), @"Fastboot 操作失败，已停止。");
        return text;
    };
    NSArray *initial = device(run);
    require(initial && matches(initial[0], @"\\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\\z"),
            @"未找到处于原厂 Fastboot 的平板。");
    NSString *serial = initial[0], *usb = initial[2];
    for (NSArray *entry in NATIVE_VARS) variable(run, serial, entry[0], entry[1]);
    variable(run, serial, @"serialno", serial);
    require([device(run) isEqual:initial], @"USB 设备发生变化，已停止。");
    transfer(run, root, Loader, serial);
    NSArray *found = nil;
    for (int attempt = 0; attempt < 60; ++attempt) {
        pauseHalfSecond();
        NSArray *next = device(run);
        if (!next || [next isEqual:initial]) continue;
        require([next[2] isEqual:usb] && matches(next[0], @"\\A\\?+\\z"), @"USB 接口或临时引导身份不符。");
        found = next;
        break;
    }
    require(found != nil, @"未等到同一 USB 接口上的临时 U-Boot。");
    variable(run, usb, @"version-bootloader", LOADER_VERSION);
    checkConsole(run(@[@"-s", usb, @"oem", @"console"], 10));
    require([device(run) isEqual:found], @"第二段传输前 USB 设备发生变化。");
    transfer(run, root, Kit, usb);
}

static void launch(void) {
    NSString *pattern = [NSTemporaryDirectory() stringByAppendingPathComponent:@"iceland-XXXXXX"];
    char *buf = strdup(pattern.fileSystemRepresentation);
    NSString *root = buf && mkdtemp(buf) ? [NSString stringWithUTF8String:buf] : nil;
    free(buf);
    require(root != nil, @"无法建立私有临时目录。");
    @try {
        stage(root);
        sendRAM(root, ^NSString *(NSArray *args, int seconds) {
            return runTool(root, args, seconds);
        }, ^{ [NSThread sleepForTimeInterval:0.5]; });
    } @finally {
        require([NSFileManager.defaultManager removeItemAtPath:root error:NULL], @"临时目录清理失败，请检查磁盘。");
    }
}

static NSAlert *message(NSString *title, NSString *detail) {
    NSAlert *dialog = [[NSAlert alloc] init];
    dialog.messageText = title;
    dialog.informativeText = detail;
    return dialog;
}

static NSString *failure(NSException *exception) {
    return [exception.name isEqual:@"Iceland"] ? exception.reason : @"运行失败，已停止。请检查平板当前状态。";
}

static int interactive(void) {
    [NSApplication.sharedApplication setActivationPolicy:NSApplicationActivationPolicyAccessory];
    [NSApp activateIgnoringOtherApps:YES];
    NSAlert *prompt = message(@"一加平板 3 Pro · 只读预检",
        [notice stringByAppendingString:@"\n\n请只连接一台已解锁的平板，停在原厂 Fastboot。"
                                         "需要当前 B 槽已成功启动过，且电量足够。全程保持 USB 连接。"]);
    [prompt addButtonWithTitle:@"取消"];
    [prompt addButtonWithTitle:@"临时启动"];
    if ([prompt runModal] != NSAlertSecondButtonReturn) return 0;

    NSAlert *progress = message(@"正在核对设备并临时启动", @"将分两段发送到内存。请保持 USB 连接。");
    [progress addButtonWithTitle:@"请稍候"].enabled = NO;
    NSProgressIndicator *spinner = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(0, 0, 250, 16)];
    spinner.indeterminate = YES;
    progress.accessoryView = spinner;
    [spinner startAnimation:nil];
    __block NSString *error = nil;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            @try { launch(); }
            @catch (NSException *e) { error = failure(e); }
            dispatch_async(dispatch_get_main_queue(), ^{ [NSApp stopModal]; });
        }
    });
    [progress runModal];
    if (error) {
        [message(@"临时启动未完成", error) runModal];
        return 1;
    }
    [message(@"平板已确认接收两段启动文件", @"请等待平板显示只读预检界面。传输回执不能确认界面已启动。") runModal];
    return 0;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc > 1 && (argc != 2 || strcmp(argv[1], "--check"))) return 2;
        @try {
            stage(nil);
            if (argc == 2) {
                printf("%s\n内置工具和两段镜像校验通过。未连接设备。\nSHA-256 %s\n",
                       notice.UTF8String, MANIFEST_SHA.UTF8String);
                return 0;
            }
            return interactive();
        } @catch (NSException *e) {
            fprintf(stderr, "%s\n", failure(e).UTF8String);
            return 1;
        }
    }
}
