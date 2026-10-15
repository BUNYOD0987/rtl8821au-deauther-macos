// main.swift: entry point for the Dongle Wi-Fi menu bar app.
//
// Normal start: a menu bar item (accessory app, no Dock icon) that talks to the root Wi-Fi service
// over its control socket. The other modes (--selftest, --dump-menu, ...) run without any UI.

import AppKit

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(2)
}

setvbuf(stdout, nil, _IOLBF, 0)

let parsed = AppOptions.parse(CommandLine.arguments, environment: ProcessInfo.processInfo.environment)
guard case .success(let options) = parsed else {
    if case .failure(let error) = parsed { fail("DongleWiFi: \(error.message)\n\n\(AppOptions.usage)") }
    exit(2)
}
Diagnostics.verbose = options.verbose

switch options.mode {
case .help:
    print(AppOptions.usage)
    exit(0)
case .version:
    print("Dongle Wi-Fi \(AppInfo.version) (control protocol 1)")
    exit(0)
case .selftest(let full):
    exit(SelfTest.run(options: options, full: full))
case .dumpMenu(let scenario, let live):
    exit(DumpMenu.run(scenario: scenario, live: live, options: options))
case .dryRunLogin(let enable):
    exit(DumpMenu.dryRunLogin(enable: enable, options: options))
case .renderImages(let directory):
    exit(DumpMenu.renderImages(directory: directory))
case .app:
    break
}

// One instance only. A second copy exits quietly without touching anything.
let lockPath = options.lockFile ?? SingleInstance.defaultLockPath()
guard SingleInstance.acquire(path: lockPath) else { exit(0) }

let application = NSApplication.shared
application.setActivationPolicy(.accessory)
let appDelegate = AppDelegate(options: options)
application.delegate = appDelegate
application.run()
