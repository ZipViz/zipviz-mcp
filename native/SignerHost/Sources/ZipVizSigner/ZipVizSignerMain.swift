import Foundation
import SignerHostCore
import SignerHostMac
import SignerContracts
#if os(macOS)
import AppKit
import Darwin

@MainActor private final class SignerApplication: NSObject, NSApplicationDelegate {
    private let mode: OwnerCommand
    private let signUp: SignUpStartRoute?
    private let signUpEnabled = SignUpStartSwitch.enabled(Bundle.main.infoDictionary)
    private let consent: MacOwnerConsent
    private let approval: AppKitRegistrationPresenter
    private let host: NativeSignerHost
    private let coordinator: NativeOwnerCoordinator
    private let nostrLink: NostrLinkCoordinator
    private let credentials: MacCredentialProvider
    private var manager: OwnerManagerController?
    private var signals: [DispatchSourceSignal] = []
    private var stopping = false
    init(mode: OwnerCommand, signUp: SignUpStartRoute? = nil) throws {
        self.mode = mode; self.signUp = signUp
        let runtime = MacRuntimeGuard()
        _ = try runtime.validate() // Before constructors or any Keychain operation.
        let store = MacProtectedStateStore(runtimeGuard: runtime)
        let signer = MacSeedSigner(runtimeGuard: runtime)
        credentials = MacCredentialProvider(runtimeGuard: runtime, stateStore: store)
        let presenter = AppKitOwnerReviewPresenter()
        consent = MacOwnerConsent(presenter: presenter, authentication: MacOwnerAuthentication(presenter: presenter))
        approval = AppKitRegistrationPresenter()
        let registry = NativeRegistryOwner(signer: signer, approval: approval)
        let hasher = MacCanonicalHasher()
        let clock: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
        host = NativeSignerHost(store: store, owner: consent, registry: registry, signer: signer, hasher: hasher, clock: clock)
        coordinator = NativeOwnerCoordinator(store: store, owner: consent, registry: registry, ownerRegistry: registry,
                                              credentials: credentials, hasher: hasher, clock: clock)
        nostrLink = NostrLinkCoordinator(store: store, owner: consent, identity: registry, registry: NativeNostrLinkRegistry(),
                                         signer: signer, hasher: hasher, clock: clock)
        super.init()
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        for number in [SIGTERM, SIGINT, SIGHUP] {
            Darwin.signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler { [weak self] in Task { @MainActor in await self?.stop() } }
            source.resume(); signals.append(source)
        }
        Darwin.signal(SIGPIPE, SIG_IGN)
        if mode == .manager || mode.agentRoute != nil {
            manager = OwnerManagerController(coordinator: coordinator, credentials: credentials, consent: consent, route: mode.agentRoute,
                signUp: signUp, onClose: { [weak self] in Task { @MainActor in await self?.stop() } })
            manager?.show()
        } else if case .nostrLink(let request) = mode {
            startNostrLink(request)
        } else { startStdio() }
    }
    /// ELU-1247: zipviz-signer://start?hint=... from the website. Ignored unless this
    /// bundle switches sign-up start on and the owner manager is the open window.
    func application(_ application: NSApplication, open urls: [URL]) {
        guard signUpEnabled, let manager, urls.count == 1,
              let data = try? SignUpStartLink.hintBytes(url: urls[0]),
              let route = try? SignUpStartRoute(hint: data, makeLabel: SignerLabel.make) else {
            Self.diagnostic(HostFailure.protocolViolation.rawValue); return
        }
        manager.offer(route)
    }
    /// ELU-1252: one Buzz link or revoke, then exit. Every check runs before the
    /// owner review; stdout carries only the public result line.
    private func startNostrLink(_ request: NostrLinkRequest) {
        let nostrLink = nostrLink
        Task { @MainActor [weak self] in
            do {
                let result = try await nostrLink.run(request)
                try FileHandle.standardOutput.write(contentsOf: result + Data([10]))
                await self?.stop()
            } catch {
                let code = (error as? NostrLinkRefusal)?.rawValue ?? (error as? HostFailure)?.rawValue ?? HostFailure.unavailable.rawValue
                Self.diagnostic(code)
                self?.consent.cancelAll(); self?.approval.closeAll()
                exit(2)
            }
        }
    }
    private func startStdio() {
        let host = host
        let stdout = SerializedOutput()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                try OwnerStdioReader.run(read: { try FileHandle.standardInput.read(upToCount: 65536) },
                    dispatch: { frame, finished in
                        Task {
                            defer { finished() }
                            let reply = await host.handle(frame)
                            do { try stdout.write(reply + Data([10])) }
                            catch { Task { @MainActor in await self?.stop() } }
                        }
                    }, onClose: { Task { @MainActor in await self?.stop() } })
            } catch { Self.diagnostic(HostFailure.protocolViolation.rawValue) }
        }
    }

    func stop() async {
        guard !stopping else { return }; stopping = true
        consent.cancelAll(); approval.closeAll()
        try? await host.closeSession()
        NSApp.terminate(nil)
    }
    nonisolated static func diagnostic(_ code: String) { try? FileHandle.standardError.write(contentsOf: Data((code + "\n").utf8)) }
}
private final class SerializedOutput: @unchecked Sendable {
    private let lock = NSLock()
    func write(_ data: Data) throws { lock.lock(); defer { lock.unlock() }; try FileHandle.standardOutput.write(contentsOf: data) }
}
#endif

@main struct ZipVizSignerMain {
    @MainActor static func main() {
        do {
            let command = try OwnerCommand.parse(Array(CommandLine.arguments.dropFirst()))
            if command == .help {
                try FileHandle.standardOutput.write(contentsOf: Data(OwnerCommand.helpText.utf8)); return
            }
            #if os(macOS)
            if case .ownerStatus(let subject) = command {
                // Exit before AppKit, owner UI, credential/signing providers or session cleanup.
                let runtime = MacRuntimeGuard()
                _ = try runtime.validate()
                let store = MacProtectedStateStore(runtimeGuard: runtime)
                let reply = try OwnerStatusReader(store: store).read(subject: subject)
                try FileHandle.standardOutput.write(contentsOf: reply + Data([10]))
                return
            }
            if case .nostrLink = command {
                // Switched off unless this bundle turns it on. Checked before AppKit or any Keychain work.
                guard NostrLinkSwitch.enabled(Bundle.main.infoDictionary) else { throw HostFailure.protocolViolation }
            }
            var mode = command, signUp: SignUpStartRoute?
            if case .signUpStart(let hint) = command {
                // Switched off unless this bundle turns it on. Checked before AppKit or any Keychain work.
                guard SignUpStartSwitch.enabled(Bundle.main.infoDictionary) else { throw HostFailure.protocolViolation }
                signUp = try SignUpStartRoute(hint: hint, makeLabel: SignerLabel.make); mode = .manager
            }
            let application = NSApplication.shared
            let delegate = try SignerApplication(mode: mode, signUp: signUp)
            application.delegate = delegate
            application.setActivationPolicy(mode == .manager || mode.agentRoute != nil ? .regular : .accessory)
            withExtendedLifetime(delegate) { application.run() }
            #else
            throw HostFailure.unavailable
            #endif
        } catch {
            let code = (error as? HostFailure)?.rawValue ?? HostFailure.unavailable.rawValue
            try? FileHandle.standardError.write(contentsOf: Data((code + "\n").utf8))
            exit(2)
        }
    }
}
