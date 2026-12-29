// ShieldClean Track B skeleton — WESP client service (C++20, Windows only).
//
// This file intentionally does NOT compile against guessed declarations.
// Build it in the test VM with the Windows SDK that matches the target
// build (espclient.h / esptypes.h), then fill each TODO from those headers.
// Production registration additionally requires MVI membership + Artifact
// Signing WESP profile + CI-policy EKU delivery. See README-WESP.md.
//
// Link: espclient.lib (SDK), /INTEGRITYCHECK on the main executable.

#include <windows.h>
#include <cstdio>

// TODO(sdk): #include <espclient.h>  // EspRegisterClient, EspConnectClient,
// EspCreateEventQueue, EspConnectEventQueueWithCallback, EspCreateRule,
// EspUpdateRules, EspGetEventCapabilities, EspCompleteEventNotification, ...

namespace {

// Our client identity: generate ONE GUID for the product and keep it stable
// across versions (registration persists; altitude must be unique).
// TODO(product): replace with the real product GUID before first registration.
// constexpr GUID kClientId = { /* ... */ };
// constexpr UINT32 kAltitude = 0;  // TODO: choose/confirm with Microsoft docs

bool CheckPlatformPresent() {
    wchar_t windir[MAX_PATH]{};
    if (!GetWindowsDirectoryW(windir, MAX_PATH)) return false;
    wchar_t driver[MAX_PATH]{}, client[MAX_PATH]{};
    swprintf_s(driver, L"%s\\System32\\drivers\\wesp.sys", windir);
    swprintf_s(client, L"%s\\System32\\espclient.dll", windir);
    const bool ok = GetFileAttributesW(driver) != INVALID_FILE_ATTRIBUTES &&
                    GetFileAttributesW(client) != INVALID_FILE_ATTRIBUTES;
    if (!ok) std::printf("WESP binaries absent: need Win11 25H2>=26200.9818 "
                         "or 26H2>=26300.9818 (preview).\n");
    return ok;
}

// Event callback sketch: runs on queue worker thread(s). Keep it fast:
// copy the properties we requested in the rule config, hand off to the
// scanner thread pool, then complete the notification. Never scan a file
// inline here, and never block the queue on UI prompts.
//
// TODO(sdk): match the exact callback signature from espclient.h.
// void OnEvent(ESP_EVENT_NOTIFICATION* n) {
//     // read event type + captured properties (image path, pid, signer...)
//     // enqueue {type, path, pid} for verdict; EspCompleteEventNotification(n)
// }

}  // namespace

int wmain() {
    if (!CheckPlatformPresent()) return 2;

    // TODO(sdk) lifecycle, in order:
    // 1. EspRegisterClient(descriptor)        // install-time only, not per start
    // 2. EspConnectClient -> ESP_CLIENT handle
    // 3. EspGetEventCapabilities per event we plan to use; log which support
    //    BLOCK vs NOTIFY-only on this build/client tier. Never assume.
    // 4. EspCreateEventQueue + EspConnectEventQueueWithCallback(1 worker
    //    thread first; scale only after measuring ordering/perf).
    // 5. Build collections (known-bad paths/hashes) + rules per
    //    native/README-WESP.md rule plan; EspCreateRule + EspUpdateRules.
    //    Persisted lifetime only for confirmed-bad BLOCK rules.
    // 6. Service loop: verdicts -> kill/quarantine/firewall via the same
    //    core the Track A prototype uses; update collections atomically
    //    with EspUpdateCollection.
    // 7. Shutdown: EspDisconnectEventQueue, EspDisconnectClient.
    //    Uninstall only: remove rules + EspUnregisterClient.
    std::printf("Skeleton only: fill TODO(sdk) from the matching Windows SDK "
                "headers in a test-signed VM. See README-WESP.md.\n");
    return 0;
}
