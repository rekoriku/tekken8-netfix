# tekken8-netfix

A standalone Win64 `dinput8.dll` proxy and runtime patcher for **TEKKEN 8**
(Windows & Linux/Steam Proton) that fixes client-side networking and
matchmaking timeout bugs behind infinite **"Connecting..."** hangs.

No game files are modified on disk. Every runtime fix uses strict, fail-closed
pattern matching: if a future game update changes code at a patch site, only
that individual fix is safely skipped and logged to `tekken_netfix.log`, while
the version-independent local-IP filter keeps running.

---

## Why this exists

TEKKEN 8 matchmaking can hang indefinitely on **"Connecting..."** (waiting on a
match that never starts, or stalling during the handshake until you back out or
restart the game).

Common workarounds—like disabling unused network adapters or turning off
Tailscale/VPNs—only reduce how often *your* client triggers one of the issues.
They cannot prevent the hangs entirely because:

1. **Disabled adapters aren't the root cause.** Active virtual, VPN, loopback,
   and container interfaces are picked up through unfiltered hostname lookups
   and advertised during matchmaking.
2. **Opponents still send unusable addresses to you.** Across 501 captured live
   matches, **149 (~30%)** included opponents advertising non-public addresses
   (RFC 1918 LAN IPs, WSL/Hyper-V virtual NICs, Tailscale/CGNAT `100.64.0.0/10`,
   Hamachi `25.0.0.0/8`, Radmin `26.0.0.0/8`, VPN interfaces, etc.).
3. **Several hangs come from matchmaking error-handling and timeout bugs**
   where failed handshakes never notify the matchmaking state machine to abort
   or fall back cleanly.

---

## What causes the hangs

1. **Unfiltered local address lookups:** The client resolves its own hostname
   via `gethostname()` + `getaddrinfo()` without filtering out non-public
   interfaces. This advertises local, loopback (e.g. `127.0.0.2` on Linux),
   virtual, and VPN IPv4 addresses during matchmaking, caches the first result
   for the entire session, and leaks lookup allocations due to a missing
   `freeaddrinfo()` call.
2. **Swallowed P2P setup failures:** When an opponent's candidate list contains
   a malformed or unusable address, P2P initialization can abort early without
   triggering its failure callback or starting its timeout thread. Because the
   caller drops the error, matchmaking waits indefinitely instead of falling
   back cleanly.
3. **Unhandled timeouts and state mismatches:** Certain session ID mismatches
   silently return success instead of failing, the built-in 20-second handshake
   watchdog emits an unhandled error code (`0`) that the handler ignores, and
   P2P exceptions skip matchmaking ticket cleanup.

---

## What `tekken8-netfix` fixes

| # | Fix | Behavior | Version-independent? |
|---|-----|----------|----------------------|
| **1** | **Local IP leak blocker** | Intercepts self-hostname `getaddrinfo()` lookups (`gethostname()` with `NULL` service), clears the output pointer, and returns `WSAHOST_NOT_FOUND`. Prevents local, loopback, virtual, and VPN IPs from being advertised and avoids the associated lookup memory leak. | **Yes** |
| **2** | **Opponent candidate filter** | Validates incoming opponent address lists before endpoint creation, dropping malformed entries, port `0`, RFC 1918 LAN (unless `allow_lan=1`), CGNAT/Tailscale (`100.64.0.0/10`), loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), multicast/reserved, TEST-NET, Hamachi (`25.0.0.0/8`), and Radmin (`26.0.0.0/8`). | Fail-closed pattern match |
| **3** | **P2P failure recovery** | Triggers the P2P failure callback when setup fails without creating a peer connection (including when no valid public candidates remain), allowing clean relay fallback instead of hanging indefinitely. | Fail-closed pattern match |
| **4** | **Handshake timeout & connection error fix** | Replaces the ignored `0` error code in the 20-second watchdog and UDP connection failure paths with a valid failure code so stalled handshakes actually abort and return to matchmaking. | Fail-closed pattern match |
| **5** | **Session ID mismatch fix** | Changes mismatch early returns from `true` to `false` so callers take their normal error path instead of waiting on a callback that never arrives. | Fail-closed pattern match |
| **6** | **Exception ticket cleanup** | Ensures matchmaking ticket cleanup runs on P2P exceptions just as it does on normal completion or failure. | Fail-closed pattern match |

All hooks only activate inside `Polaris-Win64-Shipping.exe`; any other process
simply forwards straight through to the system `dinput8.dll`.

---

## Install

### Windows

1. Copy `dinput8.dll` (from Releases or built from source) next to
   `Polaris-Win64-Shipping.exe`:

   ```text
   <STEAM_LIBRARY>\steamapps\common\TEKKEN 8\Polaris\Binaries\Win64\dinput8.dll
   ```

2. Launch TEKKEN 8 normally. No Steam launch options are required—Windows loads
   the local proxy automatically and forwards DirectInput calls to
   `C:\Windows\System32\dinput8.dll`.

3. Check `tekken_netfix.log` in `Polaris\Binaries\Win64\` to confirm everything
   loaded cleanly:

   ```text
   initialization complete: 8 applied, 0 skipped
   ```

> **Windows Defender note:** Because `dinput8.dll` is an unsigned DLL that
> patches code in memory, Windows Defender may flag it as a false positive
> unless you add an exclusion or build it yourself from source.

### Linux (Steam / Proton)

1. Copy `dinput8.dll` next to `Polaris-Win64-Shipping.exe`:

   ```bash
   cp dist/dinput8.dll \
     "<STEAM_LIBRARY>/steamapps/common/TEKKEN 8/Polaris/Binaries/Win64/dinput8.dll"
   ```

2. Add the DLL override to your TEKKEN 8 Steam launch options:

   ```text
   WINEDLLOVERRIDES="dinput8=n,b" %command%
   ```

3. Launch the game and verify `Polaris/Binaries/Win64/tekken_netfix.log` shows
   `initialization complete: 8 applied, 0 skipped`.

---

## Logging and privacy (`tekken_netfix.log`)

- **DLL-relative paths:** `tekken_netfix.log`, `tekken_netfix.log.old`,
  `tekken_netfix.ini`, and `chain_dll=` are resolved relative to `dinput8.dll`,
  not the working directory, so Steam, Proton, and mod managers always find the
  right files.
- **Bounded size:** Log writes and rotation are thread-safe and capped at
  **1 MiB**, rotating once to `tekken_netfix.log.old` (max ~2 MiB on disk).
- **Safe to share:** At startup, the log records basic executable build
  metadata (`TimeDateStamp` and `SizeOfImage`) to help diagnose post-update
  changes. **No IP addresses or hostnames are logged by default**
  (`verbose_log=0`): filtered entries show counts and categories only (e.g.
  `rfc1918-192.168/16`). Setting `verbose_log=1` logs dropped non-public
  candidate strings and the local hostname; real public opponent IPs are never
  logged in either mode.

---

## Optional configuration (`tekken_netfix.ini`)

Create `tekken_netfix.ini` in the same folder as `dinput8.dll` to override any
default:

```ini
[netfix]
block_local_ip_leak=1
filter_opponent_candidates=1
block_vpn_virtual_ranges=1
allow_lan=0
fix_p2p_swallowed_error=1
fix_watchdog_error_code=1
fix_exchange_id_mismatch=1
fix_on_exception_ticket=1
verbose_log=0
; Optional: chain another dinput8.dll mod in the same folder (filename only)
; chain_dll=dinput8_other.dll
```

- **`allow_lan=1`**: Permits RFC 1918 (`10/8`, `172.16/12`, `192.168/16`)
  opponent candidates for local/roommate setups behind routers without NAT
  hairpinning, while still blocking loopback, CGNAT/Tailscale, link-local,
  multicast, reserved, and VPN ranges.
- **`chain_dll=<filename.dll>`**: If you use another mod that also provides
  `dinput8.dll`, rename that mod's DLL (e.g. `dinput8_other.dll`) in
  `Polaris\Binaries\Win64\` and point `chain_dll=` to it. Path separators and
  `..` are rejected, self-chaining is blocked, and loading falls back to
  `System32\dinput8.dll` if the chained DLL cannot be loaded.

---

## Build from source

`./build.sh` runs the host C unit tests (`tests/test_netfix.c`) and
cross-compiles `dist/dinput8.dll` with `-std=c11 -Wall -Wextra -Werror -O2`,
embedding `src/version.rc` and stripping unneeded symbols (no packers).

It uses a system `x86_64-w64-mingw32-gcc` if available, or falls back to Nix
(`nixpkgs#pkgsCross.mingw-msvcrt-x86_64`):

```bash
./build.sh
```

The resulting `dist/dinput8.dll` imports only `KERNEL32.dll`, `msvcrt.dll`, and
`WS2_32.dll` (no extra MinGW runtime DLLs) and exports all 5 standard
`dinput8.dll` entry points.

---

## Uninstall

1. Delete `Polaris\Binaries\Win64\dinput8.dll` (along with `tekken_netfix.log`,
   `tekken_netfix.log.old`, and `tekken_netfix.ini` if present).
2. On Linux/Proton, remove `WINEDLLOVERRIDES="dinput8=n,b"` from Steam launch
   options.

---

## Disclaimer

This is an independent community bugfix and is not affiliated with or endorsed
by Bandai Namco Entertainment or Diarkis. It only addresses client-side P2P
address filtering and matchmaking error/timeout handling, and does not alter
gameplay, cosmetics, or paid content. Loading any runtime DLL into an online
game carries non-zero risk if a future update adds integrity checks—use at your
own discretion.
