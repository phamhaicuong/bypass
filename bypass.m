#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "clean_hdr.h"

static char g_log_path[1024];
static uint32_t g_main_idx = 0;
static const struct mach_header_64 *g_main_hdr = NULL;
static const char *g_main_name = NULL;
static uint8_t *g_fake_hdr = NULL;
static struct dyld_all_image_infos *g_fake_all_infos = NULL;

static uint32_t (*orig_image_count)(void) = NULL;
static const struct mach_header *(*orig_get_header)(uint32_t) = NULL;
static const char *(*orig_get_name)(uint32_t) = NULL;
static int (*orig_dladdr)(const void *, Dl_info *) = NULL;
static void *(*orig_dlsym)(void *, const char *) = NULL;
static kern_return_t (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t *) = NULL;

static IMP orig_loginButtonPressed = NULL;

static void mlog_init(void) {
    const char *home = getenv("HOME");
    if (!home) return;
    snprintf(g_log_path, sizeof(g_log_path), "%s/Documents/m1nt_log.txt", home);
    FILE *fp = fopen(g_log_path, "w");
    if (fp) {
        fprintf(fp, "[m1nt] ctor start (clean_hdr=%zu bytes)\n", kCleanHeaderLen);
        fclose(fp);
    }
}

static void mlog(const char *fmt, ...) {
    if (!g_log_path[0]) return;
    FILE *fp = fopen(g_log_path, "a");
    if (!fp) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(fp, fmt, ap);
    va_end(ap);
    fclose(fp);
}

static int is_hidden_name(const char *nm) {
    if (!nm) return 0;
    return strstr(nm, "bypass.dylib") != NULL ||
           strstr(nm, "LoadControl") != NULL ||
           strstr(nm, "libsubstrate") != NULL ||
           strstr(nm, "Substrate") != NULL ||
           strstr(nm, "ElleKit") != NULL ||
           strstr(nm, "Substitute") != NULL;
}

static int32_t map_image_index(uint32_t target) {
    uint32_t real_cnt = orig_image_count();
    uint32_t vis = 0;
    for (uint32_t i = 0; i < real_cnt; i++) {
        const char *nm = orig_get_name(i);
        if (is_hidden_name(nm)) continue;
        if (vis == target) return (int32_t)i;
        vis++;
    }
    return -1;
}

static uint32_t hook_image_count(void) {
    uint32_t real_cnt = orig_image_count();
    uint32_t vis = 0;
    for (uint32_t i = 0; i < real_cnt; i++) {
        if (!is_hidden_name(orig_get_name(i))) vis++;
    }
    static int logged = 0;
    if (logged < 3) {
        logged++;
        mlog("[m1nt] _dyld_image_count: %u -> %u\n", real_cnt, vis);
    }
    return vis;
}

static const struct mach_header *hook_get_header(uint32_t idx) {
    int32_t r = map_image_index(idx);
    if (r < 0) return NULL;
    if ((uint32_t)r == g_main_idx && g_fake_hdr) {
        static int logged = 0;
        if (logged < 5) {
            logged++;
            mlog("[m1nt] _dyld_get_image_header(%u) -> fake_hdr %p\n", idx, g_fake_hdr);
        }
        return (const struct mach_header *)g_fake_hdr;
    }
    return orig_get_header((uint32_t)r);
}

static const char *hook_get_name(uint32_t idx) {
    int32_t r = map_image_index(idx);
    if (r < 0) return NULL;
    return orig_get_name((uint32_t)r);
}

static int hook_dladdr(const void *addr, Dl_info *info) {
    int ret = orig_dladdr(addr, info);
    if (ret != 0 && info && is_hidden_name(info->dli_fname)) {
        info->dli_fname = g_main_name;
        info->dli_fbase = (void *)g_main_hdr;
    }
    return ret;
}

static kern_return_t hook_task_info(task_name_t target_task, task_flavor_t flavor,
                                    task_info_t task_info_out, mach_msg_type_number_t *task_info_outCnt) {
    kern_return_t kr = orig_task_info(target_task, flavor, task_info_out, task_info_outCnt);
    if (kr == KERN_SUCCESS && flavor == TASK_DYLD_INFO && target_task == mach_task_self() &&
        task_info_out && task_info_outCnt && *task_info_outCnt >= TASK_DYLD_INFO_COUNT) {
        task_dyld_info_data_t *tdi = (task_dyld_info_data_t *)task_info_out;
        const struct dyld_all_image_infos *src = (const struct dyld_all_image_infos *)(uintptr_t)tdi->all_image_info_addr;
        if (src && src->infoArray && src->infoArrayCount > 0 && src->infoArrayCount < 10000) {
            if (!g_fake_all_infos) {
                struct dyld_all_image_infos *copy_infos = (struct dyld_all_image_infos *)malloc(sizeof(struct dyld_all_image_infos));
                struct dyld_image_info *arr = (struct dyld_image_info *)malloc(sizeof(struct dyld_image_info) * src->infoArrayCount);
                if (copy_infos && arr) {
                    memcpy(copy_infos, src, sizeof(struct dyld_all_image_infos));
                    uint32_t out_n = 0;
                    for (uint32_t i = 0; i < src->infoArrayCount; i++) {
                        if (is_hidden_name(src->infoArray[i].imageFilePath)) continue;
                        arr[out_n] = src->infoArray[i];
                        if (src->infoArray[i].imageLoadAddress == (const struct mach_header *)g_main_hdr && g_fake_hdr) {
                            arr[out_n].imageLoadAddress = (const struct mach_header *)g_fake_hdr;
                        }
                        out_n++;
                    }
                    copy_infos->infoArray = arr;
                    copy_infos->infoArrayCount = out_n;
                    g_fake_all_infos = copy_infos;
                }
            }
            if (g_fake_all_infos) {
                tdi->all_image_info_addr = (mach_vm_address_t)(uintptr_t)g_fake_all_infos;
                mlog("[m1nt] task_info(TASK_DYLD_INFO) spoofed %u -> %u\n", src->infoArrayCount, g_fake_all_infos->infoArrayCount);
            }
        }
    }
    return kr;
}

static void *hook_dlsym(void *handle, const char *symbol) {
    if (symbol) {
        if (strcmp(symbol, "_dyld_image_count") == 0) return (void *)hook_image_count;
        if (strcmp(symbol, "_dyld_get_image_header") == 0) return (void *)hook_get_header;
        if (strcmp(symbol, "_dyld_get_image_name") == 0) return (void *)hook_get_name;
        if (strcmp(symbol, "dladdr") == 0) return (void *)hook_dladdr;
        if (strcmp(symbol, "dlsym") == 0) return (void *)hook_dlsym;
        if (strcmp(symbol, "task_info") == 0) return (void *)hook_task_info;

        static int logged = 0;
        if (logged < 60 && (strstr(symbol, "dyld") || strstr(symbol, "open") || strstr(symbol, "stat") ||
                            strstr(symbol, "sysctl") || strstr(symbol, "csops") || strstr(symbol, "ptrace") ||
                            strstr(symbol, "task") || strstr(symbol, "vm_"))) {
            logged++;
            mlog("[m1nt] dlsym(%s)\n", symbol);
        }
    }
    return orig_dlsym(handle, symbol);
}

struct got_hook {
    const char *name;
    void *orig;
    void *repl;
};

static int is_target_section(const char *segname, const char *sectname) {
    if (strncmp(segname, "__DATA", 6) != 0) return 0;
    return strncmp(sectname, "__got", 16) == 0 ||
           strncmp(sectname, "__la_symbol_ptr", 16) == 0 ||
           strncmp(sectname, "__nl_symbol_ptr", 16) == 0;
}

static void build_fake_header(void) {
    uint64_t text_fsz = 0;
    const uint8_t *p = (const uint8_t *)(g_main_hdr + 1);
    for (uint32_t i = 0; i < g_main_hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)p;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                text_fsz = seg->filesize;
                break;
            }
        }
        p += lc->cmdsize;
    }
    if (text_fsz >= kCleanHeaderLen && text_fsz < 64ULL * 1024 * 1024) {
        g_fake_hdr = (uint8_t *)malloc((size_t)text_fsz);
        if (g_fake_hdr) {
            memcpy(g_fake_hdr, g_main_hdr, (size_t)text_fsz);
            memcpy(g_fake_hdr, kCleanHeader, kCleanHeaderLen);
            mlog("[m1nt] fake_hdr built: %llu bytes (main=%p -> fake=%p)\n",
                 (unsigned long long)text_fsz, g_main_hdr, g_fake_hdr);
        }
    } else {
        mlog("[m1nt] ERR bad text_fsz=%llu clean=%zu\n", (unsigned long long)text_fsz, kCleanHeaderLen);
    }
}

static void patch_got_in_main(intptr_t slide) {
    struct got_hook hooks[] = {
        { "_dyld_image_count",      (void *)orig_image_count, (void *)hook_image_count },
        { "_dyld_get_image_header", (void *)orig_get_header,  (void *)hook_get_header  },
        { "_dyld_get_image_name",   (void *)orig_get_name,    (void *)hook_get_name    },
        { "dladdr",                 (void *)orig_dladdr,      (void *)hook_dladdr      },
        { "dlsym",                  (void *)orig_dlsym,       (void *)hook_dlsym       },
        { "task_info",              (void *)orig_task_info,   (void *)hook_task_info   },
    };
    const size_t nhooks = sizeof(hooks) / sizeof(hooks[0]);
    int total = 0;

    const uint8_t *p = (const uint8_t *)(g_main_hdr + 1);
    for (uint32_t i = 0; i < g_main_hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)p;
            const struct section_64 *sec = (const struct section_64 *)(p + sizeof(struct segment_command_64));
            for (uint32_t s = 0; s < seg->nsects; s++) {
                if (!is_target_section(seg->segname, sec[s].sectname) || sec[s].size == 0) continue;

                uintptr_t start = (uintptr_t)((uint64_t)sec[s].addr + (uint64_t)slide);
                uintptr_t end = start + (uintptr_t)sec[s].size;
                vm_address_t page_start = (vm_address_t)(start & ~((uintptr_t)vm_page_size - 1));
                vm_size_t page_len = (vm_size_t)(((end + vm_page_size - 1) & ~((uintptr_t)vm_page_size - 1)) - page_start);

                kern_return_t kr = vm_protect(mach_task_self(), page_start, page_len, FALSE,
                                              VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                if (kr != KERN_SUCCESS) {
                    kr = vm_protect(mach_task_self(), page_start, page_len, FALSE,
                                    VM_PROT_READ | VM_PROT_WRITE);
                }
                if (kr != KERN_SUCCESS) {
                    mlog("[m1nt] ERR vm_protect %.16s.%.16s kr=%d\n", seg->segname, sec[s].sectname, kr);
                    continue;
                }

                size_t cnt = (size_t)sec[s].size / sizeof(void *);
                void **slots = (void **)start;
                for (size_t k = 0; k < cnt; k++) {
                    for (size_t h = 0; h < nhooks; h++) {
                        if (hooks[h].orig && slots[k] == hooks[h].orig) {
                            slots[k] = hooks[h].repl;
                            total++;
                            mlog("[m1nt] patched %.16s.%.16s -> %s\n",
                                 seg->segname, sec[s].sectname, hooks[h].name);
                        }
                    }
                }
                if (seg->initprot == VM_PROT_READ) {
                    vm_protect(mach_task_self(), page_start, page_len, FALSE, VM_PROT_READ);
                }
            }
        }
        p += lc->cmdsize;
    }
    mlog("[m1nt] total GOT patched: %d\n", total);
}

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

static void installObjCHooks(void) {
    Class cls = NSClassFromString(@"AuthGateViewController");
    if (!cls) {
        mlog("[m1nt] AuthGateViewController not found\n");
        return;
    }
    Method m = class_getInstanceMethod(cls, NSSelectorFromString(@"loginButtonPressed:"));
    if (m) {
        orig_loginButtonPressed = method_setImplementation(m, (IMP)hook_loginButtonPressed);
        mlog("[m1nt] loginButtonPressed: hooked OK\n");
    } else {
        mlog("[m1nt] loginButtonPressed: selector missing\n");
    }
}

__attribute__((constructor))
static void entry(void) {
    mlog_init();

    orig_image_count = _dyld_image_count;
    orig_get_header  = _dyld_get_image_header;
    orig_get_name    = _dyld_get_image_name;
    orig_dladdr      = dladdr;
    orig_dlsym       = dlsym;
    orig_task_info   = task_info;

    uint32_t cnt = orig_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const struct mach_header *h = orig_get_header(i);
        if (h && h->magic == MH_MAGIC_64 && h->filetype == MH_EXECUTE) {
            g_main_idx = i;
            g_main_hdr = (const struct mach_header_64 *)h;
            g_main_name = orig_get_name(i);
            break;
        }
    }

    if (g_main_hdr) {
        intptr_t slide = _dyld_get_image_vmaddr_slide(g_main_idx);
        mlog("[m1nt] main[%u]=%p slide=0x%lx name=%s\n", g_main_idx, g_main_hdr, (long)slide, g_main_name ? g_main_name : "?");
        build_fake_header();
        patch_got_in_main(slide);
    } else {
        mlog("[m1nt] ERR MH_EXECUTE not found\n");
    }

    [[NSNotificationCenter defaultCenter]
        addObserverForName:UIApplicationDidFinishLaunchingNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
                    mlog("[m1nt] DidFinishLaunching reached!\n");
                    installObjCHooks();
                }];
}
