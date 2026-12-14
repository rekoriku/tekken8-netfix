#ifndef TEKKEN_NETFIX_H
#define TEKKEN_NETFIX_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initializes logging, loads optional tekken_netfix.ini, installs the
 * version-independent local-IP IAT hook immediately, waits for
 * Polaris-Win64-Shipping.exe's .text AOB anchor, and applies all enabled
 * fail-closed networking fixes.
 */
void netfix_start(HMODULE self_module);

#ifdef __cplusplus
}
#endif

#endif /* TEKKEN_NETFIX_H */
