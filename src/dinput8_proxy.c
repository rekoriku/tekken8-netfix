#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdbool.h>
#include <stddef.h>
#include <wchar.h>

#include "netfix.h"

typedef HRESULT(WINAPI *pfn_DirectInput8Create)(
    HINSTANCE hinst,
    DWORD dwVersion,
    REFIID riidltf,
    LPVOID *ppvOut,
    void *punkOuter
);
typedef HRESULT(WINAPI *pfn_DllCanUnloadNow)(void);
typedef HRESULT(WINAPI *pfn_DllGetClassObject)(REFCLSID rclsid, REFIID riid, LPVOID *ppv);
typedef HRESULT(WINAPI *pfn_DllRegisterServer)(void);
typedef HRESULT(WINAPI *pfn_DllUnregisterServer)(void);

static HMODULE g_self_module = NULL;
static INIT_ONCE g_real_dinput_once = INIT_ONCE_STATIC_INIT;
static HMODULE g_real_dinput = NULL;
static pfn_DirectInput8Create g_DirectInput8Create = NULL;
static pfn_DllCanUnloadNow g_DllCanUnloadNow = NULL;
static pfn_DllGetClassObject g_DllGetClassObject = NULL;
static pfn_DllRegisterServer g_DllRegisterServer = NULL;
static pfn_DllUnregisterServer g_DllUnregisterServer = NULL;

static bool build_dll_sibling_path(
    HMODULE mod,
    const wchar_t *filename,
    wchar_t *out,
    size_t out_cap,
    const wchar_t **out_self_basename
) {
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
    if (out_self_basename != NULL) {
        *out_self_basename = out + dir_len;
    }
    if (filename == NULL) {
        return true;
    }
    size_t name_len = wcslen(filename);
    if (dir_len + name_len + 1U > out_cap) {
        return false;
    }
    wmemcpy(out + dir_len, filename, name_len + 1U);
    return true;
}

static bool is_safe_sibling_filename(const wchar_t *name) {
    if (name == NULL || name[0] == L'\0') {
        return false;
    }
    for (size_t i = 0; name[i] != L'\0'; i++) {
        if (name[i] == L'\\' || name[i] == L'/' || name[i] == L':') {
            return false;
        }
    }
    if (wcsstr(name, L"..") != NULL) {
        return false;
    }
    return true;
}

static HMODULE try_load_chained_dll(void) {
    if (g_self_module == NULL) {
        return NULL;
    }
    wchar_t self_path[MAX_PATH];
    const wchar_t *self_base = NULL;
    if (!build_dll_sibling_path(g_self_module, NULL, self_path, MAX_PATH, &self_base)) {
        return NULL;
    }

    wchar_t ini_path[MAX_PATH];
    if (!build_dll_sibling_path(g_self_module, L"tekken_netfix.ini", ini_path, MAX_PATH, NULL)) {
        return NULL;
    }
    if (GetFileAttributesW(ini_path) == INVALID_FILE_ATTRIBUTES) {
        return NULL;
    }

    wchar_t chain_name[MAX_PATH];
    DWORD got = GetPrivateProfileStringW(L"netfix", L"chain_dll", L"", chain_name, MAX_PATH, ini_path);
    if (got == 0 || !is_safe_sibling_filename(chain_name)) {
        return NULL;
    }
    /* Guard against infinite self-recursion if chain_dll points back to this DLL. */
    if (self_base != NULL && _wcsicmp(chain_name, self_base) == 0) {
        return NULL;
    }

    wchar_t chain_path[MAX_PATH];
    if (!build_dll_sibling_path(g_self_module, chain_name, chain_path, MAX_PATH, NULL)) {
        return NULL;
    }
    return LoadLibraryW(chain_path);
}

static BOOL CALLBACK load_real_dinput8(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;

    g_real_dinput = try_load_chained_dll();
    if (g_real_dinput == NULL) {
        wchar_t sys_dir[MAX_PATH];
        UINT n = GetSystemDirectoryW(sys_dir, MAX_PATH);
        if (n == 0 || n + 14 >= MAX_PATH) {
            return FALSE;
        }

        wchar_t full_path[MAX_PATH];
        wmemcpy(full_path, sys_dir, n);
        if (full_path[n - 1] != L'\\') {
            full_path[n++] = L'\\';
        }
        static const wchar_t kDllName[] = L"dinput8.dll";
        wmemcpy(full_path + n, kDllName, sizeof(kDllName) / sizeof(wchar_t));

        g_real_dinput = LoadLibraryW(full_path);
        if (g_real_dinput == NULL) {
            return FALSE;
        }
    }

    g_DirectInput8Create = (pfn_DirectInput8Create)(void *)GetProcAddress(g_real_dinput, "DirectInput8Create");
    g_DllCanUnloadNow = (pfn_DllCanUnloadNow)(void *)GetProcAddress(g_real_dinput, "DllCanUnloadNow");
    g_DllGetClassObject = (pfn_DllGetClassObject)(void *)GetProcAddress(g_real_dinput, "DllGetClassObject");
    g_DllRegisterServer = (pfn_DllRegisterServer)(void *)GetProcAddress(g_real_dinput, "DllRegisterServer");
    g_DllUnregisterServer = (pfn_DllUnregisterServer)(void *)GetProcAddress(g_real_dinput, "DllUnregisterServer");
    return TRUE;
}

static bool ensure_real_dinput8(void) {
    InitOnceExecuteOnce(&g_real_dinput_once, load_real_dinput8, NULL, NULL);
    return g_real_dinput != NULL;
}

HRESULT WINAPI DirectInput8Create(
    HINSTANCE hinst,
    DWORD dwVersion,
    REFIID riidltf,
    LPVOID *ppvOut,
    void *punkOuter
) {
    if (!ensure_real_dinput8() || g_DirectInput8Create == NULL) {
        return E_FAIL;
    }
    return g_DirectInput8Create(hinst, dwVersion, riidltf, ppvOut, punkOuter);
}

HRESULT WINAPI DllCanUnloadNow(void) {
    if (!ensure_real_dinput8() || g_DllCanUnloadNow == NULL) {
        return S_FALSE;
    }
    return g_DllCanUnloadNow();
}

HRESULT WINAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID *ppv) {
    if (!ensure_real_dinput8() || g_DllGetClassObject == NULL) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    return g_DllGetClassObject(rclsid, riid, ppv);
}

HRESULT WINAPI DllRegisterServer(void) {
    if (!ensure_real_dinput8() || g_DllRegisterServer == NULL) {
        return E_FAIL;
    }
    return g_DllRegisterServer();
}

HRESULT WINAPI DllUnregisterServer(void) {
    if (!ensure_real_dinput8() || g_DllUnregisterServer == NULL) {
        return E_FAIL;
    }
    return g_DllUnregisterServer();
}

static bool is_target_polaris_process(void) {
    wchar_t exe_path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return false;
    }
    const wchar_t *base = exe_path;
    for (DWORD i = 0; i < n; i++) {
        if (exe_path[i] == L'\\' || exe_path[i] == L'/') {
            base = exe_path + i + 1;
        }
    }
    return _wcsicmp(base, L"Polaris-Win64-Shipping.exe") == 0;
}

static DWORD WINAPI netfix_worker_thread(LPVOID param) {
    HMODULE self_module = (HMODULE)param;
    netfix_start(self_module);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self_module = hinst;
        DisableThreadLibraryCalls(hinst);
        if (is_target_polaris_process()) {
            HANDLE th = CreateThread(NULL, 0, netfix_worker_thread, hinst, 0, NULL);
            if (th != NULL) {
                CloseHandle(th);
            }
        }
    }
    /*
     * Intentionally do nothing on DLL_PROCESS_DETACH: never call FreeLibrary
     * or acquire locks under the Windows loader lock. Log lines are flushed
     * eagerly on write and the OS reclaims handles/modules on process exit.
     */
    return TRUE;
}
