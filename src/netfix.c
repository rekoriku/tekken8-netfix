#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "ip_filter.h"
#include "netfix.h"

/* ---- Configuration ------------------------------------------------------ */

typedef struct NetfixConfig {
    bool block_local_ip_leak;
    bool filter_opponent_candidates;
    bool block_vpn_virtual_ranges;
    bool allow_lan;
    bool fix_p2p_swallowed_error;
    bool fix_watchdog_error_code;
    bool fix_exchange_id_mismatch;
    bool fix_on_exception_ticket;
    bool verbose_log;
} NetfixConfig;

static NetfixConfig g_cfg = {
    .block_local_ip_leak = true,
    .filter_opponent_candidates = true,
    .block_vpn_virtual_ranges = true,
    .allow_lan = false,
    .fix_p2p_swallowed_error = true,
    .fix_watchdog_error_code = true,
    .fix_exchange_id_mismatch = true,
    .fix_on_exception_ticket = true,
    .verbose_log = false,
};

/* ---- Thread-safe logging with 1 MiB .old rotation ----------------------- */

static const size_t kMaxLogBytes = 1024U * 1024U;

static CRITICAL_SECTION g_log_lock;
static bool g_log_lock_init = false;
static FILE *g_log_file = NULL;
static size_t g_log_bytes = 0;
static wchar_t g_log_path[MAX_PATH] = {0};
static wchar_t g_log_old_path[MAX_PATH] = {0};

static bool build_sibling_path(HMODULE mod, const wchar_t *filename, wchar_t *out, size_t out_cap) {
    DWORD n = GetModuleFileNameW(mod, out, (DWORD)out_cap);
    if (n == 0 || n >= out_cap) {
        return false;
    }
    size_t slash = 0;
    bool found = false;
    for (size_t i = 0; i < (size_t)n; i++) {
        if (out[i] == L'\\' || out[i] == L'/') {
            slash = i;
            found = true;
        }
    }
    size_t dir_len = found ? (slash + 1U) : 0U;
    size_t name_len = wcslen(filename);
    if (dir_len + name_len + 1U > out_cap) {
        return false;
    }
    wmemcpy(out + dir_len, filename, name_len + 1U);
    return true;
}

static size_t query_file_size(const wchar_t *path) {
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fad)) {
        return 0U;
    }
    uint64_t sz = ((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow;
    return (sz > (uint64_t)SIZE_MAX) ? SIZE_MAX : (size_t)sz;
}

static void rotate_log_locked(void) {
    if (g_log_file != NULL) {
        fclose(g_log_file);
        g_log_file = NULL;
    }
    if (g_log_path[0] != L'\0' && g_log_old_path[0] != L'\0') {
        MoveFileExW(g_log_path, g_log_old_path, MOVEFILE_REPLACE_EXISTING);
        g_log_file = _wfopen(g_log_path, L"w");
        g_log_bytes = 0U;
        if (g_log_file != NULL) {
            int n = fprintf(g_log_file, "[tekken8-netfix] log rotated (previous saved to tekken_netfix.log.old)\n");
            if (n > 0) {
                g_log_bytes += (size_t)n;
            }
            fflush(g_log_file);
        }
    }
}

static void init_log_file(HMODULE self_module) {
    if (!build_sibling_path(self_module, L"tekken_netfix.log", g_log_path, MAX_PATH) ||
        !build_sibling_path(self_module, L"tekken_netfix.log.old", g_log_old_path, MAX_PATH)) {
        return;
    }

    EnterCriticalSection(&g_log_lock);
    size_t existing = query_file_size(g_log_path);
    if (existing >= kMaxLogBytes) {
        MoveFileExW(g_log_path, g_log_old_path, MOVEFILE_REPLACE_EXISTING);
        g_log_file = _wfopen(g_log_path, L"w");
        g_log_bytes = 0U;
    } else {
        g_log_file = _wfopen(g_log_path, L"a");
        g_log_bytes = existing;
    }
    LeaveCriticalSection(&g_log_lock);
}

static void netfix_log(const char *fmt, ...) {
    if (!g_log_lock_init) {
        return;
    }
    EnterCriticalSection(&g_log_lock);
    if (g_log_file != NULL) {
        if (g_log_bytes >= kMaxLogBytes) {
            rotate_log_locked();
        }
        if (g_log_file != NULL) {
            SYSTEMTIME st;
            GetLocalTime(&st);
            int n1 = fprintf(
                g_log_file,
                "[%04u-%02u-%02u %02u:%02u:%02u.%03u] ",
                (unsigned)st.wYear,
                (unsigned)st.wMonth,
                (unsigned)st.wDay,
                (unsigned)st.wHour,
                (unsigned)st.wMinute,
                (unsigned)st.wSecond,
                (unsigned)st.wMilliseconds
            );
            va_list ap;
            va_start(ap, fmt);
            int n2 = vfprintf(g_log_file, fmt, ap);
            va_end(ap);
            fputc('\n', g_log_file);
            fflush(g_log_file);
            if (n1 > 0) {
                g_log_bytes += (size_t)n1;
            }
            if (n2 > 0) {
                g_log_bytes += (size_t)n2;
            }
            g_log_bytes += 1U;
        }
    }
    LeaveCriticalSection(&g_log_lock);
}

static bool read_ini_bool(const wchar_t *ini_path, const wchar_t *key, bool def_val) {
    UINT val = GetPrivateProfileIntW(L"netfix", key, def_val ? 1U : 0U, ini_path);
    return val != 0U;
}

static void load_config(HMODULE self_module) {
    wchar_t ini_path[MAX_PATH];
    if (!build_sibling_path(self_module, L"tekken_netfix.ini", ini_path, MAX_PATH)) {
        return;
    }
    if (GetFileAttributesW(ini_path) == INVALID_FILE_ATTRIBUTES) {
        return;
    }
    g_cfg.block_local_ip_leak = read_ini_bool(ini_path, L"block_local_ip_leak", true);
    g_cfg.filter_opponent_candidates = read_ini_bool(ini_path, L"filter_opponent_candidates", true);
    g_cfg.block_vpn_virtual_ranges = read_ini_bool(ini_path, L"block_vpn_virtual_ranges", true);
    g_cfg.allow_lan = read_ini_bool(ini_path, L"allow_lan", false);
    g_cfg.fix_p2p_swallowed_error = read_ini_bool(ini_path, L"fix_p2p_swallowed_error", true);
    g_cfg.fix_watchdog_error_code = read_ini_bool(ini_path, L"fix_watchdog_error_code", true);
    g_cfg.fix_exchange_id_mismatch = read_ini_bool(ini_path, L"fix_exchange_id_mismatch", true);
    g_cfg.fix_on_exception_ticket = read_ini_bool(ini_path, L"fix_on_exception_ticket", true);
    g_cfg.verbose_log = read_ini_bool(ini_path, L"verbose_log", false);
    netfix_log(
        "loaded config from tekken_netfix.ini (allow_lan=%d, block_vpn=%d, verbose_log=%d)",
        g_cfg.allow_lan ? 1 : 0,
        g_cfg.block_vpn_virtual_ranges ? 1 : 0,
        g_cfg.verbose_log ? 1 : 0
    );
}

/* ---- PE helpers --------------------------------------------------------- */

typedef struct PeTextInfo {
    uint8_t *text_base;
    size_t text_size;
    uint32_t timestamp;
    uint32_t size_of_image;
} PeTextInfo;

static bool inspect_pe_text(HMODULE mod, PeTextInfo *out) {
    uint8_t *base = (uint8_t *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (memcmp(sec[i].Name, ".text", 5) == 0 && (sec[i].Name[5] == '\0')) {
            size_t sz = sec[i].Misc.VirtualSize;
            if (sz == 0) {
                sz = sec[i].SizeOfRawData;
            }
            out->text_base = base + sec[i].VirtualAddress;
            out->text_size = sz;
            out->timestamp = nt->FileHeader.TimeDateStamp;
            out->size_of_image = nt->OptionalHeader.SizeOfImage;
            return true;
        }
    }
    return false;
}

static bool patch_bytes(uint8_t *addr, const uint8_t *bytes, size_t len) {
    DWORD old_prot = 0;
    if (!VirtualProtect(addr, len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    memcpy(addr, bytes, len);
    DWORD dummy = 0;
    VirtualProtect(addr, len, old_prot, &dummy);
    FlushInstructionCache(GetCurrentProcess(), addr, len);
    return true;
}

/* ---- Trampoline allocator (single RWX page) ----------------------------- */

static uint8_t *g_tramp_page = NULL;
static size_t g_tramp_used = 0;
static const size_t kTrampPageSize = 4096U;
static const size_t kAbsJmpLen = 14U;

static uint8_t *alloc_trampoline(size_t bytes) {
    size_t aligned = (bytes + 15U) & ~((size_t)15U);
    if (g_tramp_page == NULL) {
        g_tramp_page = (uint8_t *)VirtualAlloc(
            NULL,
            kTrampPageSize,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE
        );
        if (g_tramp_page == NULL) {
            return NULL;
        }
        g_tramp_used = 0;
    }
    if (g_tramp_used + aligned > kTrampPageSize) {
        return NULL;
    }
    uint8_t *slot = g_tramp_page + g_tramp_used;
    g_tramp_used += aligned;
    return slot;
}

static void write_abs_jmp(uint8_t *dst, const void *target) {
    /* FF 25 00 00 00 00 <uint64_t target> : JMP QWORD PTR [RIP+0] */
    dst[0] = 0xffU;
    dst[1] = 0x25U;
    dst[2] = 0x00U;
    dst[3] = 0x00U;
    dst[4] = 0x00U;
    dst[5] = 0x00U;
    uint64_t addr = (uint64_t)(uintptr_t)target;
    memcpy(dst + 6, &addr, sizeof(addr));
}

static bool install_prologue_hook(
    uint8_t *target,
    size_t copy_len,
    const void *detour,
    void **out_trampoline
) {
    if (copy_len < kAbsJmpLen || copy_len > 32U) {
        return false;
    }
    uint8_t *tramp = alloc_trampoline(copy_len + kAbsJmpLen);
    if (tramp == NULL) {
        return false;
    }
    memcpy(tramp, target, copy_len);
    write_abs_jmp(tramp + copy_len, target + copy_len);
    FlushInstructionCache(GetCurrentProcess(), tramp, copy_len + kAbsJmpLen);

    uint8_t jmp_buf[32];
    write_abs_jmp(jmp_buf, detour);
    for (size_t i = kAbsJmpLen; i < copy_len; i++) {
        jmp_buf[i] = 0x90U;
    }
    if (!patch_bytes(target, jmp_buf, copy_len)) {
        return false;
    }
    *out_trampoline = (void *)tramp;
    return true;
}

static uint8_t *resolve_rel32_target(const uint8_t *instr_after_disp) {
    int32_t disp = 0;
    memcpy(&disp, instr_after_disp - 4, sizeof(disp));
    return (uint8_t *)(instr_after_disp + (intptr_t)disp);
}

/* ---- Fix 1: IAT hook on WS2_32!getaddrinfo ------------------------------ */

typedef int (WSAAPI *pfn_getaddrinfo)(
    PCSTR pNodeName,
    PCSTR pServiceName,
    const ADDRINFOA *pHints,
    PADDRINFOA *ppResult
);

static pfn_getaddrinfo g_orig_getaddrinfo = NULL;
static volatile LONG g_local_host_blocked_count = 0;

static int WSAAPI hook_getaddrinfo(
    PCSTR node,
    PCSTR service,
    const ADDRINFOA *hints,
    PADDRINFOA *res
) {
    if (service == NULL && node != NULL && node[0] != '\0') {
        bool family_ok = (hints == NULL) || (hints->ai_family == AF_INET) || (hints->ai_family == AF_UNSPEC);
        if (family_ok) {
            char local_host[256];
            if (gethostname(local_host, (int)sizeof(local_host)) == 0) {
                local_host[sizeof(local_host) - 1] = '\0';
                if (_stricmp(node, local_host) == 0) {
                    if (res != NULL) {
                        *res = NULL;
                    }
                    WSASetLastError(WSAHOST_NOT_FOUND);
                    LONG n = InterlockedIncrement(&g_local_host_blocked_count);
                    if (n <= 5 || (n % 50) == 0) {
                        if (g_cfg.verbose_log) {
                            netfix_log(
                                "[Fix1] blocked local-IP leak lookup getaddrinfo(\"%s\", NULL) -> WSAHOST_NOT_FOUND (count=%ld)",
                                node,
                                n
                            );
                        } else {
                            netfix_log(
                                "[Fix1] blocked local-IP leak lookup -> WSAHOST_NOT_FOUND (count=%ld)",
                                n
                            );
                        }
                    }
                    return WSAHOST_NOT_FOUND;
                }
            }
        }
    }
    return g_orig_getaddrinfo(node, service, hints, res);
}

static bool install_iat_getaddrinfo_hook(HMODULE exe_mod) {
    uint8_t *base = (uint8_t *)exe_mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const IMAGE_DATA_DIRECTORY *imp_dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir->VirtualAddress == 0 || imp_dir->Size == 0) {
        return false;
    }

    const IMAGE_IMPORT_DESCRIPTOR *desc = (const IMAGE_IMPORT_DESCRIPTOR *)(base + imp_dir->VirtualAddress);
    for (; desc->Name != 0; desc++) {
        const char *dll_name = (const char *)(base + desc->Name);
        if (_stricmp(dll_name, "ws2_32.dll") != 0) {
            continue;
        }
        if (desc->OriginalFirstThunk == 0 || desc->FirstThunk == 0) {
            continue;
        }
        const IMAGE_THUNK_DATA64 *ilt = (const IMAGE_THUNK_DATA64 *)(base + desc->OriginalFirstThunk);
        IMAGE_THUNK_DATA64 *iat = (IMAGE_THUNK_DATA64 *)(base + desc->FirstThunk);
        for (size_t i = 0; ilt[i].u1.AddressOfData != 0; i++) {
            if (IMAGE_SNAP_BY_ORDINAL64(ilt[i].u1.Ordinal)) {
                continue;
            }
            const IMAGE_IMPORT_BY_NAME *ibn = (const IMAGE_IMPORT_BY_NAME *)(base + ilt[i].u1.AddressOfData);
            if (strcmp((const char *)ibn->Name, "getaddrinfo") == 0) {
                g_orig_getaddrinfo = (pfn_getaddrinfo)(uintptr_t)iat[i].u1.Function;
                uint64_t new_fn = (uint64_t)(uintptr_t)&hook_getaddrinfo;
                if (!patch_bytes((uint8_t *)&iat[i].u1.Function, (const uint8_t *)&new_fn, sizeof(new_fn))) {
                    return false;
                }
                netfix_log(
                    "[Fix1] hooked WS2_32!getaddrinfo IAT (RVA 0x%zx)",
                    (size_t)((uint8_t *)&iat[i].u1.Function - base)
                );
                return true;
            }
        }
    }
    return false;
}

/* ---- MSVC ABI layouts (read-only, never alloc/free MSVC heap) ----------- */

typedef struct MsvcString {
    union {
        char sso[16];
        const char *ptr;
    } u;
    uint64_t size;
    uint64_t cap;
} MsvcString;

_Static_assert(sizeof(MsvcString) == 32, "MSVC x64 std::string must be 32 bytes");

typedef struct MsvcStringVec {
    MsvcString *first;
    MsvcString *last;
    MsvcString *end;
} MsvcStringVec;

static const char *msvc_str_data(const MsvcString *s) {
    return (s->cap >= 16U) ? s->u.ptr : s->u.sso;
}

static void append_unique_reason(char *buf, size_t cap, const char *reason) {
    if (buf == NULL || cap == 0 || reason == NULL) {
        return;
    }
    if (strstr(buf, reason) != NULL) {
        return;
    }
    size_t used = strlen(buf);
    size_t rlen = strlen(reason);
    size_t sep = (used > 0U) ? 2U : 0U;
    if (used + sep + rlen + 1U > cap) {
        return;
    }
    if (sep > 0U) {
        buf[used++] = ',';
        buf[used++] = ' ';
    }
    memcpy(buf + used, reason, rlen + 1U);
}

/* ---- Fix 2: P2P::Connect non-real opponent IP force-blocker ------------- */

typedef void *(*pfn_p2p_connect)(
    void *self,
    void *out_result,
    void *peer_id,
    const MsvcStringVec *addrs,
    uint64_t timeout_ms,
    uint8_t flag
);

static pfn_p2p_connect g_orig_p2p_connect = NULL;

static void *hook_p2p_connect(
    void *self,
    void *out_result,
    void *peer_id,
    const MsvcStringVec *addrs,
    uint64_t timeout_ms,
    uint8_t flag
) {
    if (addrs == NULL || addrs->first == NULL || addrs->last < addrs->first) {
        return g_orig_p2p_connect(self, out_result, peer_id, addrs, timeout_ms, flag);
    }

    size_t count = (size_t)(addrs->last - addrs->first);
    if (count == 0 || count > 64U) {
        return g_orig_p2p_connect(self, out_result, peer_id, addrs, timeout_ms, flag);
    }

    /*
     * Shallow-copy only surviving public unicast candidates into a stack-local
     * vector. Diarkis::Modules::P2P::Connect only reads addressList[i].c_str()
     * and never mutates or destroys the vector elements.
     */
    MsvcString kept[64];
    size_t kept_count = 0;
    size_t dropped_count = 0;
    char reasons_buf[192] = {0};

    for (size_t i = 0; i < count; i++) {
        const MsvcString *entry = &addrs->first[i];
        const char *raw = msvc_str_data(entry);
        size_t len = (size_t)entry->size;

        uint32_t ip_host = 0;
        uint16_t port = 0;
        if (!netfix_parse_ipv4_port(raw, len, &ip_host, &port)) {
            dropped_count++;
            append_unique_reason(reasons_buf, sizeof(reasons_buf), "malformed");
            if (g_cfg.verbose_log) {
                char safe_preview[64];
                size_t copy_n = len < (sizeof(safe_preview) - 1U) ? len : (sizeof(safe_preview) - 1U);
                if (raw != NULL && copy_n > 0) {
                    memcpy(safe_preview, raw, copy_n);
                }
                safe_preview[copy_n] = '\0';
                netfix_log("[Fix2] BLOCKED malformed P2P candidate: \"%s\"", safe_preview);
            }
            continue;
        }

        const char *reason = netfix_non_real_ip_reason(ip_host, g_cfg.block_vpn_virtual_ranges, g_cfg.allow_lan);
        if (reason != NULL) {
            dropped_count++;
            append_unique_reason(reasons_buf, sizeof(reasons_buf), reason);
            if (g_cfg.verbose_log) {
                char safe_preview[64];
                size_t copy_n = len < (sizeof(safe_preview) - 1U) ? len : (sizeof(safe_preview) - 1U);
                if (raw != NULL && copy_n > 0) {
                    memcpy(safe_preview, raw, copy_n);
                }
                safe_preview[copy_n] = '\0';
                netfix_log("[Fix2] BLOCKED non-real P2P candidate: %s (%s)", safe_preview, reason);
            }
            continue;
        }

        kept[kept_count++] = *entry;
    }

    if (dropped_count > 0) {
        netfix_log(
            "[Fix2] filtered P2P candidates: total=%zu kept=%zu dropped=%zu (%s)",
            count,
            kept_count,
            dropped_count,
            reasons_buf[0] != '\0' ? reasons_buf : "filtered"
        );
    }

    MsvcStringVec filtered = {
        .first = kept,
        .last = kept + kept_count,
        .end = kept + 64U,
    };
    return g_orig_p2p_connect(self, out_result, peer_id, &filtered, timeout_ms, flag);
}

/* ---- Fix 3: P2P wrapper swallowed-error recovery ------------------------ */

typedef void (*pfn_p2p_wrapper)(void *self, void *peer_id, const MsvcStringVec *addrs);
typedef void (*pfn_p2p_on_fail)(void *self, void *fail_args);

static pfn_p2p_wrapper g_orig_p2p_wrapper = NULL;

static size_t read_p2p_vec_count(const void *self) {
    const uint8_t *p = (const uint8_t *)self;
    uintptr_t first = 0;
    uintptr_t last = 0;
    memcpy(&first, p + 0x08, sizeof(first));
    memcpy(&last, p + 0x10, sizeof(last));
    if (last < first) {
        return 0;
    }
    return (size_t)((last - first) / 16U);
}

static void hook_p2p_wrapper(void *self, void *peer_id, const MsvcStringVec *addrs) {
    size_t before = (self != NULL) ? read_p2p_vec_count(self) : 0;
    g_orig_p2p_wrapper(self, peer_id, addrs);
    if (self == NULL) {
        return;
    }
    size_t after = read_p2p_vec_count(self);
    if (after == before) {
        /*
         * P2P::Connect returned an error and FUN_146a28b70 swallowed it without
         * pushing the P2P object or notifying DiarkisModuleMatch. Dispatch the
         * native DiarkisP2P::OnFail slot (vtable[+0x20]) so matchmaking falls
         * back to Diarkis relay cleanly instead of hanging in state 7 forever.
         */
        uintptr_t vtbl = 0;
        memcpy(&vtbl, self, sizeof(vtbl));
        if (vtbl != 0) {
            pfn_p2p_on_fail on_fail = NULL;
            memcpy(&on_fail, (const void *)(vtbl + 0x20U), sizeof(on_fail));
            if (on_fail != NULL) {
                netfix_log(
                    "[Fix3] P2P::Connect failed (swallowed by wrapper, vec_count=%zu); invoking OnFail",
                    after
                );
                on_fail(self, NULL);
            }
        }
    }
}

/* ---- Fix 6: OnException MatchmakingTicket completion -------------------- */

typedef struct MsvcSharedPtr {
    void *ptr;
    void *ctrl;
} MsvcSharedPtr;

typedef void (*pfn_on_exception)(void *self);
typedef void (*pfn_lock_ticket_weak)(void *weak_holder, MsvcSharedPtr *out_sp);
typedef void (*pfn_complete_ticket)(void *ticket_obj);

static pfn_on_exception g_orig_on_exception = NULL;
static pfn_lock_ticket_weak g_fn_lock_ticket_weak = NULL;
static pfn_complete_ticket g_fn_complete_ticket = NULL;

static void hook_on_exception(void *self) {
    bool had_callback = false;
    void *weak_holder = NULL;
    if (self != NULL) {
        void *cb = NULL;
        memcpy(&cb, (const uint8_t *)self + 0x210U, sizeof(cb));
        had_callback = (cb != NULL);
        memcpy(&weak_holder, (const uint8_t *)self + 0x18U, sizeof(weak_holder));
    }

    g_orig_on_exception(self);

    if (had_callback && weak_holder != NULL && g_fn_lock_ticket_weak != NULL && g_fn_complete_ticket != NULL) {
        MsvcSharedPtr sp = {NULL, NULL};
        g_fn_lock_ticket_weak(weak_holder, &sp);
        if (sp.ptr != NULL) {
            netfix_log("[Fix6] P2P OnException fired; completing MatchmakingTicket (0x3e5)");
            g_fn_complete_ticket(sp.ptr);
        }
        if (sp.ctrl != NULL) {
            volatile LONG *uses = (volatile LONG *)((uint8_t *)sp.ctrl + 0x08U);
            if (InterlockedExchangeAdd(uses, -1) == 1) {
                void (**vt)(void *) = *(void (***)(void *))sp.ctrl;
                vt[0](sp.ctrl);
                volatile LONG *weaks = (volatile LONG *)((uint8_t *)sp.ctrl + 0x0cU);
                if (InterlockedExchangeAdd(weaks, -1) == 1) {
                    vt[1](sp.ctrl);
                }
            }
        }
    }
}

static bool install_on_exception_hook(uint8_t *target, const void *detour, void **out_trampoline) {
    /*
     * Expected prologue (16 bytes):
     *   +0x00 (2): 40 53                   PUSH RBX
     *   +0x02 (4): 48 83 ec 60             SUB RSP, 0x60
     *   +0x06 (7): 48 8b 05 xx xx xx xx    MOV RAX, [RIP + disp32] (__security_cookie)
     *   +0x0d (3): 48 33 c4                XOR RAX, RSP
     */
    if (target[0] != 0x40U || target[1] != 0x53U ||
        target[2] != 0x48U || target[3] != 0x83U || target[4] != 0xecU || target[5] != 0x60U ||
        target[6] != 0x48U || target[7] != 0x8bU || target[8] != 0x05U ||
        target[13] != 0x48U || target[14] != 0x33U || target[15] != 0xc4U) {
        return false;
    }

    uint8_t *cookie_addr = resolve_rel32_target(target + 13U);
    uint64_t cookie_u64 = (uint64_t)(uintptr_t)cookie_addr;

    /*
     * Relocated position-independent trampoline (36 bytes):
     *   40 53                   PUSH RBX
     *   48 83 ec 60             SUB RSP, 0x60
     *   48 b8 <u64 cookie_addr> MOV RAX, imm64
     *   48 8b 00                MOV RAX, [RAX]
     *   48 33 c4                XOR RAX, RSP
     *   FF 25 00 00 00 00 <ret> JMP target + 16
     */
    uint8_t *tramp = alloc_trampoline(36U);
    if (tramp == NULL) {
        return false;
    }
    size_t p = 0;
    tramp[p++] = 0x40U;
    tramp[p++] = 0x53U;
    tramp[p++] = 0x48U;
    tramp[p++] = 0x83U;
    tramp[p++] = 0xecU;
    tramp[p++] = 0x60U;
    tramp[p++] = 0x48U;
    tramp[p++] = 0xb8U;
    memcpy(tramp + p, &cookie_u64, sizeof(cookie_u64));
    p += sizeof(cookie_u64);
    tramp[p++] = 0x48U;
    tramp[p++] = 0x8bU;
    tramp[p++] = 0x00U;
    tramp[p++] = 0x48U;
    tramp[p++] = 0x33U;
    tramp[p++] = 0xc4U;
    write_abs_jmp(tramp + p, target + 16U);
    FlushInstructionCache(GetCurrentProcess(), tramp, p + kAbsJmpLen);

    uint8_t jmp_buf[16];
    write_abs_jmp(jmp_buf, detour);
    jmp_buf[14] = 0x90U;
    jmp_buf[15] = 0x90U;
    if (!patch_bytes(target, jmp_buf, sizeof(jmp_buf))) {
        return false;
    }
    *out_trampoline = (void *)tramp;
    return true;
}

/* ---- Fix 4a/4b: Watchdog & Battle UDP silent error=0 in-place patch ----- */

static bool apply_error_zero_fix(
    const uint8_t *exe_base,
    uint8_t *site,
    uint8_t flag_a_lo,
    uint8_t flag_b_lo,
    const char *label
) {
    /*
     * Replaces the 34-byte sequence that defaults ECX to 0 when both flags are 0:
     *   +0x00 (5): b9 84 4e 00 00            MOV ECX, 0x4e84
     *   +0x05 (7): 80 bb <a_lo> 03 00 00 00  CMP byte ptr [RBX + 0x3XX], 0
     *   +0x0c (2): 75 14                     JNZ +0x14 (-> +0x22)
     *   +0x0e (7): 80 bb <b_lo> 03 00 00 00  CMP byte ptr [RBX + 0x3YY], 0
     *   +0x15 (2): 74 0b                     JZ  +0x0b (-> +0x22)
     *   +0x17 (5): b9 ad 9c 00 00            MOV ECX, 0x9cad
     *   +0x1c (6): 90 90 90 90 90 90         NOP x6
     */
    const uint8_t patch[34] = {
        0xb9U, 0x84U, 0x4eU, 0x00U, 0x00U,
        0x80U, 0xbbU, flag_a_lo, 0x03U, 0x00U, 0x00U, 0x00U,
        0x75U, 0x14U,
        0x80U, 0xbbU, flag_b_lo, 0x03U, 0x00U, 0x00U, 0x00U,
        0x74U, 0x0bU,
        0xb9U, 0xadU, 0x9cU, 0x00U, 0x00U,
        0x90U, 0x90U, 0x90U, 0x90U, 0x90U, 0x90U,
    };
    if (!patch_bytes(site, patch, sizeof(patch))) {
        netfix_log("%s: VirtualProtect failed (RVA 0x%zx)", label, (size_t)(site - exe_base));
        return false;
    }
    netfix_log("%s: patched silent error=0 -> 0x4e84 (RVA 0x%zx)", label, (size_t)(site - exe_base));
    return true;
}

/* ---- AOB patterns (verified against April & November 2026 binaries) ----- */

static const int16_t kPatP2PConnect[] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
    0x48, 0x8d, 0xac, 0x24, 0xb8, 0xfd, 0xff, 0xff,
    0x48, 0x81, 0xec, 0x48, 0x03, 0x00, 0x00,
    0x48, 0x8b, 0x05, -1, -1, -1, -1,
    0x48, 0x33, 0xc4, 0x48, 0x89, 0x85, 0x30, 0x02, 0x00, 0x00,
    0x4d, 0x8b, 0xe1, 0x4d, 0x8b, 0xf0,
};

static const int16_t kPatP2PWrapper[] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57,
    0x48, 0x8d, 0xac, 0x24, 0x70, 0xfe, 0xff, 0xff,
    0x48, 0x81, 0xec, 0x90, 0x02, 0x00, 0x00,
    0x48, 0x8b, 0x05, -1, -1, -1, -1,
    0x48, 0x33, 0xc4, 0x48, 0x89, 0x85, 0x80, 0x01, 0x00, 0x00,
    0x4d, 0x8b, 0xe0, 0x4c, 0x8b, 0xfa, 0x48, 0x8b, 0xd9,
};

static const int16_t kPatWatchdogErr0[] = {
    0x80, 0xbb, 0x9c, 0x03, 0x00, 0x00, 0x00,
    0x74, 0x07,
    0xb9, 0x84, 0x4e, 0x00, 0x00,
    0xeb, 0x12,
    0x0f, 0xb6, 0x83, 0x9d, 0x03, 0x00, 0x00,
    0xf6, 0xd8,
    0x48, 0x1b, 0xc9,
    0x81, 0xe1, 0xad, 0x9c, 0x00, 0x00,
    0x48, 0x89, 0x4c, 0x24, 0x20,
};

static const int16_t kPatBattleUdpErr0[] = {
    0x80, 0xbb, 0x94, 0x03, 0x00, 0x00, 0x00,
    0x74, 0x07,
    0xb9, 0x84, 0x4e, 0x00, 0x00,
    0xeb, 0x12,
    0x0f, 0xb6, 0x83, 0x95, 0x03, 0x00, 0x00,
    0xf6, 0xd8,
    0x48, 0x1b, 0xc9,
    0x81, 0xe1, 0xad, 0x9c, 0x00, 0x00,
    0x48, 0x89, 0x4d, 0xd7,
};

static const int16_t kPatBattleUdpExchangeIdTrue[] = {
    0x4c, 0x89, 0xad, 0x98, 0x01, 0x00, 0x00,
    0x48, 0xc7, 0x85, 0xa0, 0x01, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00,
    0xc6, 0x85, 0x88, 0x01, 0x00, 0x00, 0x00,
    0x0f, 0xb6, 0x54, 0x24, 0x48,
    0x48, 0x8d, 0x4c, 0x24, 0x50,
    0xe8, -1, -1, -1, -1,
    0x90,
    0x40, 0xb7, 0x01,
    0xe9,
};

static const int16_t kPatRoomP2PExchangeIdTrue[] = {
    0x4c, 0x89, 0x6d, 0x58,
    0x48, 0xc7, 0x45, 0x60, 0x0f, 0x00, 0x00, 0x00,
    0xc6, 0x45, 0x48, 0x00,
    0x0f, 0xb6, 0x54, 0x24, 0x48,
    0x48, 0x8d, 0x4c, 0x24, 0x50,
    0xe8, -1, -1, -1, -1,
    0x90,
    0x40, 0xb6, 0x01,
    0xe9,
};

static const int16_t kPatOnException[] = {
    0x40, 0x53,
    0x48, 0x83, 0xec, 0x60,
    0x48, 0x8b, 0x05, -1, -1, -1, -1,
    0x48, 0x33, 0xc4,
    0x48, 0x89, 0x44, 0x24, 0x50,
    0x48, 0x8b, 0xd9,
    0x48, 0x8b, 0x89, 0x10, 0x02, 0x00, 0x00,
    0x48, 0x85, 0xc9,
    0x0f, 0x84, -1, -1, -1, -1,
    0x0f, 0x57, 0xc0,
    0x0f, 0x11, 0x44, 0x24, 0x30,
    0x48, 0xc7, 0x44, 0x24, 0x40, 0x0d, 0x00, 0x00, 0x00,
};

static const int16_t kPatOnFailPrologue[] = {
    0x48, 0x89, 0x5c, 0x24, 0x10,
    0x57,
    0x48, 0x83, 0xec, 0x70,
    0x48, 0x8b, 0x05, -1, -1, -1, -1,
    0x48, 0x33, 0xc4,
    0x48, 0x89, 0x44, 0x24, 0x60,
    0x48, 0x8b, 0xd9,
    0x48, 0x8b, 0x89, 0x10, 0x02, 0x00, 0x00,
    0x48, 0x85, 0xc9,
    0x0f, 0x84, -1, -1, -1, -1,
    0x0f, 0x57, 0xc0,
    0x0f, 0x11, 0x44, 0x24, 0x40,
    0x33, 0xff,
    0x48, 0x89, 0x7c, 0x24, 0x50,
    0x48, 0xc7, 0x44, 0x24, 0x58, 0x0f, 0x00, 0x00, 0x00,
    0x40, 0x88, 0x7c, 0x24, 0x40,
    0x40, 0x88, 0x7c, 0x24, 0x20,
    0x89, 0x7c, 0x24, 0x28,
};

static const int16_t kPatOnFailTicketTail[] = {
    0x48, 0x8b, 0x4b, 0x18,
    0x48, 0x85, 0xc9,
    0x74, 0x51,
    0x48, 0x8d, 0x54, 0x24, 0x30,
    0xe8, -1, -1, -1, -1,
    0x90,
    0x48, 0x8b, 0x4c, 0x24, 0x30,
    0x48, 0x85, 0xc9,
    0x74, 0x06,
    0xe8, -1, -1, -1, -1,
    0x90,
};

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

static void apply_aob_patches(
    HMODULE exe_mod,
    uint8_t *text,
    size_t text_size,
    int *applied,
    int *skipped
) {
    const uint8_t *exe_base = (const uint8_t *)exe_mod;

    if (g_cfg.filter_opponent_candidates) {
        size_t off = 0, cnt = 0;
        if (netfix_aob_scan_unique(text, text_size, kPatP2PConnect, ARRAY_LEN(kPatP2PConnect), &off, &cnt)) {
            uint8_t *target = text + off;
            if (install_prologue_hook(target, 21U, (const void *)&hook_p2p_connect, (void **)&g_orig_p2p_connect)) {
                netfix_log("[Fix2] hooked Diarkis::Modules::P2P::Connect (RVA 0x%zx)", (size_t)(target - exe_base));
                (*applied)++;
            } else {
                netfix_log("[Fix2] FAILED to install hook (RVA 0x%zx)", (size_t)(target - exe_base));
                (*skipped)++;
            }
        } else {
            netfix_log("[Fix2] SKIPPED (AOB matches=%zu)", cnt);
            (*skipped)++;
        }
    }

    if (g_cfg.fix_p2p_swallowed_error) {
        size_t off = 0, cnt = 0;
        if (netfix_aob_scan_unique(text, text_size, kPatP2PWrapper, ARRAY_LEN(kPatP2PWrapper), &off, &cnt)) {
            uint8_t *target = text + off;
            if (install_prologue_hook(target, 19U, (const void *)&hook_p2p_wrapper, (void **)&g_orig_p2p_wrapper)) {
                netfix_log("[Fix3] hooked P2P wrapper (RVA 0x%zx)", (size_t)(target - exe_base));
                (*applied)++;
            } else {
                netfix_log("[Fix3] FAILED to install hook (RVA 0x%zx)", (size_t)(target - exe_base));
                (*skipped)++;
            }
        } else {
            netfix_log("[Fix3] SKIPPED (AOB matches=%zu)", cnt);
            (*skipped)++;
        }
    }

    if (g_cfg.fix_watchdog_error_code) {
        size_t off = 0, cnt = 0;
        if (netfix_aob_scan_unique(text, text_size, kPatWatchdogErr0, ARRAY_LEN(kPatWatchdogErr0), &off, &cnt)) {
            if (apply_error_zero_fix(exe_base, text + off, 0x9cU, 0x9dU, "[Fix4a Watchdog]")) {
                (*applied)++;
            } else {
                (*skipped)++;
            }
        } else {
            netfix_log("[Fix4a Watchdog] SKIPPED (AOB matches=%zu)", cnt);
            (*skipped)++;
        }

        off = 0;
        cnt = 0;
        if (netfix_aob_scan_unique(text, text_size, kPatBattleUdpErr0, ARRAY_LEN(kPatBattleUdpErr0), &off, &cnt)) {
            if (apply_error_zero_fix(exe_base, text + off, 0x94U, 0x95U, "[Fix4b BattleUDP]")) {
                (*applied)++;
            } else {
                (*skipped)++;
            }
        } else {
            netfix_log("[Fix4b BattleUDP] SKIPPED (AOB matches=%zu)", cnt);
            (*skipped)++;
        }
    }

    if (g_cfg.fix_exchange_id_mismatch) {
        size_t off = 0, cnt = 0;
        if (netfix_aob_scan_unique(
                text,
                text_size,
                kPatBattleUdpExchangeIdTrue,
                ARRAY_LEN(kPatBattleUdpExchangeIdTrue),
                &off,
                &cnt
            )) {
            /* Pattern ends with: 40 b7 01 e9 -> flip 01 at len-2 to 00 */
            uint8_t *imm_byte = text + off + ARRAY_LEN(kPatBattleUdpExchangeIdTrue) - 2U;
            const uint8_t zero = 0x00U;
            if (*imm_byte == 0x01U && patch_bytes(imm_byte, &zero, 1U)) {
                netfix_log("[Fix5a BattleUDP exchangeId] patched MOV DIL,1->0 (RVA 0x%zx)", (size_t)(imm_byte - exe_base));
                (*applied)++;
            } else {
                netfix_log("[Fix5a BattleUDP exchangeId] FAILED (RVA 0x%zx)", (size_t)(imm_byte - exe_base));
                (*skipped)++;
            }
        } else {
            netfix_log("[Fix5a BattleUDP exchangeId] SKIPPED (AOB matches=%zu)", cnt);
            (*skipped)++;
        }

        off = 0;
        cnt = 0;
        if (netfix_aob_scan_unique(
                text,
                text_size,
                kPatRoomP2PExchangeIdTrue,
                ARRAY_LEN(kPatRoomP2PExchangeIdTrue),
                &off,
                &cnt
            )) {
            /* Pattern ends with: 40 b6 01 e9 -> flip 01 at len-2 to 00 */
            uint8_t *imm_byte = text + off + ARRAY_LEN(kPatRoomP2PExchangeIdTrue) - 2U;
            const uint8_t zero = 0x00U;
            if (*imm_byte == 0x01U && patch_bytes(imm_byte, &zero, 1U)) {
                netfix_log("[Fix5b Room/P2P exchangeId] patched MOV SIL,1->0 (RVA 0x%zx)", (size_t)(imm_byte - exe_base));
                (*applied)++;
            } else {
                netfix_log("[Fix5b Room/P2P exchangeId] FAILED (RVA 0x%zx)", (size_t)(imm_byte - exe_base));
                (*skipped)++;
            }
        } else {
            netfix_log("[Fix5b Room/P2P exchangeId] SKIPPED (AOB matches=%zu)", cnt);
            (*skipped)++;
        }
    }

    if (g_cfg.fix_on_exception_ticket) {
        size_t exc_off = 0, exc_cnt = 0;
        size_t fail_off = 0, fail_cnt = 0;
        bool exc_ok = netfix_aob_scan_unique(text, text_size, kPatOnException, ARRAY_LEN(kPatOnException), &exc_off, &exc_cnt);
        bool fail_ok = netfix_aob_scan_unique(text, text_size, kPatOnFailPrologue, ARRAY_LEN(kPatOnFailPrologue), &fail_off, &fail_cnt);
        if (exc_ok && fail_ok) {
            size_t tail_off = 0, tail_cnt = 0;
            size_t window = (text_size - fail_off > 0x180U) ? 0x180U : (text_size - fail_off);
            if (netfix_aob_scan_unique(
                    text + fail_off,
                    window,
                    kPatOnFailTicketTail,
                    ARRAY_LEN(kPatOnFailTicketTail),
                    &tail_off,
                    &tail_cnt
                )) {
                uint8_t *tail = text + fail_off + tail_off;
                /* First CALL rel32 is at +14 (5 bytes -> ends at +19), second at +30 (ends at +35). */
                uint8_t *lock_target = resolve_rel32_target(tail + 19U);
                uint8_t *complete_target = resolve_rel32_target(tail + 35U);
                g_fn_lock_ticket_weak = (pfn_lock_ticket_weak)(uintptr_t)lock_target;
                g_fn_complete_ticket = (pfn_complete_ticket)(uintptr_t)complete_target;
                uint8_t *target = text + exc_off;
                if (install_on_exception_hook(target, (const void *)&hook_on_exception, (void **)&g_orig_on_exception)) {
                    netfix_log(
                        "[Fix6] hooked OnException (RVA 0x%zx, lock_weak=0x%zx, complete_ticket=0x%zx)",
                        (size_t)(target - exe_base),
                        (size_t)(lock_target - exe_base),
                        (size_t)(complete_target - exe_base)
                    );
                    (*applied)++;
                } else {
                    netfix_log("[Fix6] FAILED to install OnException hook (RVA 0x%zx)", (size_t)(target - exe_base));
                    (*skipped)++;
                }
            } else {
                netfix_log("[Fix6] SKIPPED (OnFail ticket tail matches=%zu)", tail_cnt);
                (*skipped)++;
            }
        } else {
            netfix_log("[Fix6] SKIPPED (OnException matches=%zu, OnFail matches=%zu)", exc_cnt, fail_cnt);
            (*skipped)++;
        }
    }
}

void netfix_start(HMODULE self_module) {
    InitializeCriticalSection(&g_log_lock);
    g_log_lock_init = true;
    init_log_file(self_module);

    netfix_log("=== tekken8-netfix v1.0.0 starting (PID=%lu) ===", (unsigned long)GetCurrentProcessId());
    load_config(self_module);

    HMODULE exe_mod = GetModuleHandleW(NULL);
    if (exe_mod == NULL) {
        netfix_log("ERROR: GetModuleHandleW(NULL) returned NULL");
        return;
    }

    PeTextInfo pe = {0};
    if (!inspect_pe_text(exe_mod, &pe)) {
        netfix_log("ERROR: could not locate .text section in Polaris-Win64-Shipping.exe");
        return;
    }
    netfix_log(
        "target Polaris-Win64-Shipping.exe TimeDateStamp=0x%08x SizeOfImage=0x%x .text_size=0x%zx",
        pe.timestamp,
        pe.size_of_image,
        pe.text_size
    );

    int applied = 0;
    int skipped = 0;

    /*
     * Install version-independent Fix 1 (WS2_32!getaddrinfo IAT hook) BEFORE
     * waiting on AOB patterns so Kamui's early startup lookup (~2.6s) is caught
     * even on patch day if any AOB pattern needs updating.
     */
    if (g_cfg.block_local_ip_leak) {
        if (install_iat_getaddrinfo_hook(exe_mod)) {
            applied++;
        } else {
            netfix_log("[Fix1] FAILED to hook WS2_32!getaddrinfo IAT");
            skipped++;
        }
    }

    /*
     * Wait up to 10s for SteamStub (.bind) to finish unpacking / verifying so
     * the primary anchor AOB matches cleanly before scanning .text.
     */
    bool ready = false;
    for (int attempt = 0; attempt < 200; attempt++) {
        size_t off = 0, cnt = 0;
        if (netfix_aob_scan_unique(pe.text_base, pe.text_size, kPatP2PConnect, ARRAY_LEN(kPatP2PConnect), &off, &cnt)) {
            ready = true;
            break;
        }
        Sleep(50);
    }
    if (!ready) {
        netfix_log("WARN: primary P2P::Connect anchor did not match uniquely after 10s (game updated?); still checking remaining independent patches");
    }

    apply_aob_patches(exe_mod, pe.text_base, pe.text_size, &applied, &skipped);
    netfix_log("initialization complete: %d applied, %d skipped", applied, skipped);
}
