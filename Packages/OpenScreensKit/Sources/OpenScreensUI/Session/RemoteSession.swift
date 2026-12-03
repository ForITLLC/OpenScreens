import CoreGraphics
import Foundation
import Observation
import OpenScreensCore
import QuartzCore
import RFBProtocol
import RFBTransport
import rootshellVNC
#if os(iOS)
import UIKit
#endif

/// One connection to a remote computer.
///
/// `RemoteSession` sits between the interface and the engine. It decides when
/// to ask for credentials, turns a computer's settings into an engine
/// configuration, and is the single place input passes through on its way to
/// the remote computer — which is what lets "observe only" be absolute.
@Observable
public final class RemoteSession: Identifiable {

    public enum Phase: Equatable {
        case idle
        case connecting
        case awaitingCredentials(CredentialPrompt)
        /// A server presented a key or a certificate the user has to vouch
        /// for: the SSH server of a tunnel, or the computer itself.
        case awaitingHostKey(HostKeyPrompt)
        case connected
        case reconnecting(attempt: Int)
        case failed(String)
        case ended
    }

    public struct CredentialPrompt: Equatable {
        public enum Purpose: Equatable, Sendable {
            /// Signing in to the computer's screen sharing.
            case screenSharing
            /// Signing in to the SSH server the connection is tunnelled through.
            case secureTunnel
        }

        public var purpose: Purpose = .screenSharing
        /// Why the user is being asked, when something went wrong.
        public var message: String?
        public var username: String
        public var asksForUsername: Bool
    }

    /// What a server proves its identity with, put to the user before the
    /// connection goes on.
    public struct HostKeyPrompt: Equatable {
        public enum Subject: Equatable, Sendable {
            /// The key of the SSH server a connection is tunnelled through.
            case sshServer
            /// The certificate a computer protects its screen sharing with.
            case certificate
            /// The key a computer's screen sharing signs in with.
            case serverKey
        }

        public var subject: Subject = .sshServer
        public var host: String
        public var port: Int
        /// The key's algorithm, such as `ssh-ed25519`.
        public var keyType: String
        public var fingerprint: String
        /// The fingerprint on record, when the server presented a different
        /// key from the one trusted before. `nil` for a server not seen yet.
        public var expectedFingerprint: String?

        public var keyHasChanged: Bool { expectedFingerprint != nil }
    }

    public let id = UUID()
    public private(set) var computer: Computer
    /// Whether ``computer`` is in the library. Quick connections are not until
    /// the user chooses to keep them.
    public private(set) var isSaved: Bool
    /// Whether settings changed during the session are written back to the
    /// library. False for sessions opened with one-off overrides.
    @ObservationIgnored private let persistsSettings: Bool

    /// The engine session. Canvases read its layers and frames directly.
    public let engine: VNCSession
    public let clipboard: VNCClipboardSynchronizer

    /// Zoom and pan state, shared between the canvas and the toolbar.
    public var viewport = Viewport()

    #if os(iOS)
    /// Connects this session's SwiftUI chrome with its UIKit canvas.
    public let canvasBridge = CanvasBridge()
    #endif

    /// Modifier keys latched from the toolbar, applied to the next key.
    public var latchedModifiers: KeyModifiers = []
    /// Latched modifiers stay down until tapped again instead of releasing
    /// after one key.
    public var modifiersAreLocked = false

    public private(set) var statistics: SessionStatistics?
    public private(set) var connectedAt: Date?

    /// Incremented to ask the canvas to take keyboard focus back, for example
    /// after a sheet that was typing into a local field has closed.
    public private(set) var focusRequests = 0

    public func requestKeyboardFocus() {
        focusRequests += 1
    }

    /// The mode the user asked for, kept so a session that fell back to
    /// Standard can say so.
    public private(set) var requestedQuality: QualityMode

    @ObservationIgnored private let library: LibraryStore
    @ObservationIgnored private let credentials: CredentialStore
    @ObservationIgnored private let appSettings: AppSettings
    @ObservationIgnored private let sshKeys: SSHKeyStore
    @ObservationIgnored private let knownHosts: KnownHostsStore
    @ObservationIgnored private let trustedServers: KnownHostsStore
    @ObservationIgnored private let previews: PreviewStore
    /// Why an attempt ended, when it ended over the computer's certificate
    /// or key and not over a password.
    @ObservationIgnored private var identityFailure: String?
    /// Whether the user was asked about the computer's certificate or key
    /// during the attempt under way, and agreed to it.
    @ObservationIgnored private var identityWasJustTrusted = false
    /// What to sign in with again, when the attempt ended while the user
    /// was still being asked about the computer's certificate or key.
    @ObservationIgnored private var attemptEndedWhileAsking: (username: String?, password: String, remember: Bool)?

    private var credentialPrompt: CredentialPrompt?
    private var hostKeyPrompt: HostKeyPrompt?
    private var failureMessage: String?
    /// Set while a magic packet is on its way and the computer is given time
    /// to wake.
    public private(set) var isWaking = false
    private var hasEnded = false
    private var isStarting = false
    /// Whether ``start()`` has gone ahead once. See ``startIfNeverStarted()``.
    @ObservationIgnored private var wasStarted = false

    @ObservationIgnored private var connectTask: Task<Void, Never>?
    @ObservationIgnored private var connectAttempt = 0
    @ObservationIgnored private var observationTask: Task<Void, Never>?
    @ObservationIgnored private var statisticsTask: Task<Void, Never>?
    @ObservationIgnored private var pendingCredentials: (username: String?, password: String, remember: Bool)?
    /// A quick connection's password belongs only to its live session.
    @ObservationIgnored private var quickCredentials: (username: String?, password: String)?
    /// What the user typed when asked to sign in to the SSH server.
    @ObservationIgnored private var enteredTunnelCredentials: (username: String, password: String, remember: Bool)?
    @ObservationIgnored private var hostKeyAnswer: CheckedContinuation<Bool, Never>?
    @ObservationIgnored private var lastViewSize: CGSize = .zero
    /// Whether two displays are shown beside or above each other. Follows
    /// the shape of the view, and so what size was asked for each.
    private var displayAxis: DisplayArrangement.Axis = .sideBySide
    @ObservationIgnored private var lastDisplayScale: CGFloat = 2
    /// Checks, a while after a desktop size was asked for, that the Mac made
    /// a desktop of that size.
    @ObservationIgnored private var desktopSizeCheck: Task<Void, Never>?
    /// What the check under way, or the last one, was about.
    @ObservationIgnored private var checkedDesktopRequest: DesktopRequest?
    /// The size a VNC server's desktop had when this session first reached
    /// it, to put it back to when the user stops fitting it to the view.
    @ObservationIgnored private var desktopSizeAtConnect: CGSize?
    /// Waits out a fold before asking the remote computer for another
    /// desktop. See ``settleDisplaySizeRequest()``.
    @ObservationIgnored private var displaySizeSettler = ResizeSettler<CGSize>()
    @ObservationIgnored private var displaySizeRequest: Task<Void, Never>?
    /// Whether the remote computer has been told what size to make yet, which
    /// is what makes the first size reported asked for at once.
    @ObservationIgnored private var hasAskedForDisplaySize = false
    /// When the device was last found held a different way: a fold, which
    /// passes the window through a run of sizes. See ``isFolding``.
    @ObservationIgnored private var lastFold: TimeInterval?
    /// How many times the remote computer has been asked for a desktop to
    /// fit the view, and for which size last.
    @ObservationIgnored private(set) var displaySizeRequestCount = 0
    @ObservationIgnored private(set) var lastRequestedViewSize: CGSize?

    private struct DesktopRequest: Equatable {
        var room: CGSize
        var minimum: CGSize
    }
    /// Macs that answered a desktop sized for a small screen with one of
    /// their own choosing. For as long as the app runs they are asked for
    /// the size every Mac gives.
    @ObservationIgnored static var refusesSmallDesktops: Set<Computer.ID> = []
    @ObservationIgnored private var didRunConnectActions = false
    @ObservationIgnored private var lastStatisticsSample: (pictures: [[UInt32: UInt64]], shown: UInt64, date: Date)?
    @ObservationIgnored private lazy var pointerHandler = TouchInputHandler(
        sendPointerEvent: { [weak self] mask, x, y in
            self?.engine.sendPointerEvent(buttonMask: mask, x: x, y: y)
        },
        sendScrollEvent: { [weak self] event in
            self?.engine.sendScrollEvent(event)
        },
        sendGestureEvent: { [weak self] event in
            self?.engine.sendGestureEvent(event)
        })

    public init(
        computer: Computer,
        isSaved: Bool,
        persistsSettings: Bool = true,
        initialPassword: String? = nil,
        library: LibraryStore,
        credentials: CredentialStore,
        settings: AppSettings,
        sshKeys: SSHKeyStore = SSHKeyStore(storage: InMemorySecretStorage()),
        knownHosts: KnownHostsStore = KnownHostsStore(fileURL: nil),
        trustedServers: KnownHostsStore = .screenSharingServers(fileURL: nil),
        previews: PreviewStore = PreviewStore(directory: nil)
    ) {
        self.computer = computer
        self.isSaved = isSaved
        self.persistsSettings = persistsSettings
        self.library = library
        self.credentials = credentials
        self.appSettings = settings
        self.sshKeys = sshKeys
        self.knownHosts = knownHosts
        self.trustedServers = trustedServers
        self.previews = previews
        if let initialPassword, !initialPassword.isEmpty, !isSaved {
            let username = computer.username?.trimmingCharacters(in: .whitespaces) ?? ""
            self.quickCredentials = (username.isEmpty ? nil : username, initialPassword)
        }
        self.requestedQuality = computer.settings.quality
        let engine = VNCSession(configuration: Self.configuration(for: computer))
        self.engine = engine
        self.clipboard = VNCClipboardSynchronizer(session: engine)
        self.viewport.scaling = computer.settings.scaling
        observeEngine()
        #if os(iOS)
        observeApplicationLifecycle()
        #endif
    }

    isolated deinit {
        connectTask?.cancel()
        observationTask?.cancel()
        statisticsTask?.cancel()
        desktopSizeCheck?.cancel()
        #if os(iOS)
        lifecycleTasks.forEach { $0.cancel() }
        #endif
    }

    // MARK: - State

    /// The settings in force, which are the computer's own with whatever the
    /// way the device is being held has to say laid over them.
    public var settings: ConnectionSettings {
        guard let devicePosture else { return computer.settings }
        return computer.settings.overlaid(for: devicePosture)
    }

    public var phase: Phase {
        if let hostKeyPrompt { return .awaitingHostKey(hostKeyPrompt) }
        if let credentialPrompt { return .awaitingCredentials(credentialPrompt) }
        if hasEnded { return .ended }
        switch engine.connectionState {
        case .idle:
            if let failureMessage { return .failed(failureMessage) }
            return isStarting ? .connecting : .idle
        case .connecting:
            return .connecting
        case .connected:
            return .connected
        case .reconnecting(let attempt, _):
            return .reconnecting(attempt: attempt)
        case .disconnecting, .disconnected:
            if let failureMessage { return .failed(failureMessage) }
            if isStarting { return .connecting }
            if engine.endedByRemoteUser {
                // Shown as a failure so the way back in is a deliberate one,
                // with the reason when the computer gave one.
                return .failed(engine.remoteEndReason
                    ?? String(localized: "The session was ended from the other computer."))
            }
            return .ended
        case .failed(let message):
            // The engine still shows how the last attempt ended while the
            // next one is getting under way.
            if isStarting { return .connecting }
            return .failed(failureMessage ?? message)
        }
    }

    public var isConnected: Bool { engine.connectionState.isConnected }

    /// What the connection is doing right now, for the connecting overlay.
    public var progressDescription: String? {
        engine.connectionPhaseDescription
    }

    /// The mode the connection is actually running in.
    public var activeQuality: QualityMode {
        if engine.isHighPerformanceMode { return .highPerformance }
        switch engine.configuration.videoQualityMode {
        case .adaptive:
            // Asked for High Performance but the stream is not up (yet).
            return isConnected ? .standard : .highPerformance
        case .standard: return .standard
        case .fullQuality: return .fullQuality
        }
    }

    /// What the connection is called where its mode is shown: the quality
    /// mode it runs in, or Remote Desktop, which has no modes.
    public var modeTitle: String {
        computer.remoteProtocol == .rdp ? String(localized: "Remote Desktop") : activeQuality.title
    }

    public var modeSymbolName: String {
        computer.remoteProtocol == .rdp ? "pc" : activeQuality.symbolName
    }

    /// Why the session is not running in the mode that was asked for.
    public var fallbackReason: String? {
        if computer.ssh.isEnabled, requestedQuality == .highPerformance {
            // Its picture travels over UDP, which a tunnel does not carry.
            return String(localized: "High Performance is not available through an SSH tunnel.")
        }
        return engine.highPerformanceFallbackReason
    }

    /// Size of the remote screen being shown, in remote pixels.
    public var remoteSize: CGSize {
        engine.presentedFramebufferSize
    }

    /// How the displays being shown are laid out in the picture. One display
    /// is the picture; two virtual ones sit beside each other or, in a tall
    /// view, one above the other.
    public var arrangement: DisplayArrangement {
        let regions = engine.isHighPerformanceMode ? engine.presentedVideoDisplayRegions : []
        guard regions.count >= 2 else { return DisplayArrangement(size: remoteSize) }
        return DisplayArrangement(remote: regions, axis: displayAxis)
    }

    /// Remote pixels to a point of the remote desktop.
    public var remotePixelsPerPoint: CGFloat {
        // A desktop made to fit the view is always 2×. Any other is judged
        // by its width: a Retina-class display has at least this many pixels.
        if engine.isHighPerformanceMode, engine.configuration.displaySizingMode == .matchClient {
            return 2
        }
        return (arrangement.remote.first?.width ?? remoteSize.width) >= 2400 ? 2 : 1
    }

    /// Top-left of the shown screen inside the server's whole desktop.
    public var remoteOrigin: CGPoint {
        engine.presentedFramebufferRegion?.origin ?? .zero
    }

    public var modifierConvention: ModifierConvention {
        if engine.serverUsesAppleModifierConvention {
            return .apple
        }
        return ModifierConvention(
            optionIsMeta: false,
            swapsCommandAndControl: settings.swapCommandAndControl && !computer.kind.isApple)
    }

    public var canSendInput: Bool {
        isConnected && !settings.observeOnly
    }

    /// Whether gestures should be acknowledged with haptic taps.
    public var hapticsEnabled: Bool { appSettings.hapticFeedback }

    // MARK: - How the device is held

    /// How the device running this session is being held. The canvas sets it,
    /// because the canvas is where the hinge is read.
    ///
    /// Nil until a hinge has said, and so for good on a Mac, an iPad, a phone
    /// that does not fold and one whose hinge the system does not report.
    /// The answers for the ways a folding phone is held are never used on
    /// those: a computer's settings go to every device it is synced to, and
    /// a phone that is not folded is not therefore open.
    public private(set) var devicePosture: DevicePosture?

    /// The canvas has found the device held a different way, or no longer
    /// has a hinge to ask.
    ///
    /// This is not an edit to the computer's settings, and nothing here saves
    /// it as one: the baseline stays what it was, and the posture's changes
    /// are read through ``settings`` for as long as it lasts.
    public func devicePostureChanged(to posture: DevicePosture?) {
        guard posture != devicePosture else { return }
        let askedFor = minimumDesktopSize
        if devicePosture != nil, posture != nil {
            // From one way of holding the phone to another: the window is
            // about to pass through the sizes between the two.
            lastFold = CACurrentMediaTime()
        }
        devicePosture = posture
        // Only a posture that wants a desktop of another size has anything to
        // ask the remote computer for again. Touch mode and the deck are
        // answered here and now.
        guard minimumDesktopSize != askedFor else { return }
        guard isFolding else {
            requestDisplaySize()
            return
        }
        // The fold that brought this about is still passing the window
        // through the sizes between the two, so the new desktop is asked for
        // the way anything else that follows a fold is: once the view has
        // come to rest. A wait already under way keeps its deadline, so a
        // hinge going back and forth cannot put the request off for ever.
        settleDisplaySizeRequest()
    }

    /// Whether a fold is under way: the device was found held a different
    /// way no longer ago than a wait for the size to come to rest can last.
    private var isFolding: Bool {
        guard let lastFold else { return false }
        return CACurrentMediaTime() - lastFold < displaySizeSettler.deadline
    }

    // MARK: - Out of sight

    /// Whether the app is in the background, on iPhone and iPad.
    private(set) var isAppInBackground = false
    /// Whether the session's picture is in a Picture in Picture window, or
    /// on its way there.
    private(set) var isInPictureInPicture = false

    /// Whether the session is paused while the app is out of sight: it is,
    /// unless its picture is in a Picture in Picture window.
    ///
    /// The app declares the background mode for audio, which Picture in
    /// Picture needs, and an app with that mode runs on in the background
    /// for as long as it plays. A session paused here plays nothing, lets go
    /// of the audio session and shows nothing, so the app is suspended as it
    /// was before the mode was declared. The connection is left as it is:
    /// coming back, the engine finds it again or connects again, as it
    /// always has.
    var isPausedOutOfSight: Bool {
        isAppInBackground && !isInPictureInPicture
    }

    /// The app went into the background, or came back from it.
    func appMovedToBackground(_ inBackground: Bool) {
        guard isAppInBackground != inBackground else { return }
        isAppInBackground = inBackground
        followSight()
    }

    /// The session's Picture in Picture window came up, or went away.
    func pictureInPictureChanged(isUp: Bool) {
        guard isInPictureInPicture != isUp else { return }
        isInPictureInPicture = isUp
        followSight()
    }

    private func followSight() {
        let paused = isPausedOutOfSight
        engine.suspendsRemoteAudio = paused
        if paused {
            engine.suspendsDisplayPresentation = true
        } else if engine.suspendsDisplayPresentation {
            // With what came meanwhile, which a still screen sends no more of.
            engine.reconcileDisplayPresentation()
        }
    }

    /// The device has been unlocked. While it was locked the engine showed
    /// nothing, as ``VNCPresentationPolicy`` had it, and what changed
    /// meanwhile is shown now: a still screen sends nothing more to show.
    func deviceWasUnlocked() {
        guard !isPausedOutOfSight else { return }
        engine.reconcileDisplayPresentation()
    }

    #if os(iOS)
    @ObservationIgnored private var lifecycleTasks: [Task<Void, Never>] = []

    /// Has the engine draw nothing while the device may be locked, which
    /// with Picture in Picture the app can be running for. A frame drawn
    /// then gets the process killed, as the engine's policy says.
    private static let drawsNothingWhileLocked: Void = {
        VNCPresentationPolicy.isPresentationProhibited = {
            !UIApplication.shared.isProtectedDataAvailable
        }
    }()

    /// Follows the app into the background and out of it, and the device
    /// as it is locked and unlocked.
    private func observeApplicationLifecycle() {
        _ = Self.drawsNothingWhileLocked
        appMovedToBackground(UIApplication.shared.applicationState == .background)
        let center = NotificationCenter.default
        lifecycleTasks = [
            Task { [weak self] in
                for await _ in center.notifications(named: UIApplication.protectedDataDidBecomeAvailableNotification) {
                    guard !Task.isCancelled, let self else { return }
                    deviceWasUnlocked()
                }
            },
            Task { [weak self] in
                for await _ in center.notifications(named: UIApplication.didEnterBackgroundNotification) {
                    guard !Task.isCancelled, let self else { return }
                    appMovedToBackground(true)
                }
            },
            Task { [weak self] in
                for await _ in center.notifications(named: UIApplication.willEnterForegroundNotification) {
                    guard !Task.isCancelled, let self else { return }
                    appMovedToBackground(false)
                }
            },
        ]
    }
    #endif

    // MARK: - Connecting

    /// Starts connecting, asking for credentials first when none are saved.
    public func start() {
        guard !hasEnded, engine.connectionState.canConnect, connectTask == nil else { return }
        wasStarted = true
        failureMessage = nil
        if let quickCredentials, !computer.signsInWithAccount || quickCredentials.username != nil {
            connect(username: quickCredentials.username, password: quickCredentials.password, remember: false)
            return
        }

        let username = computer.username?.trimmingCharacters(in: .whitespaces) ?? ""
        let saved: String?
        do {
            saved = isSaved ? try credentials.readPassword(for: computer.id) : nil
        } catch {
            credentialPrompt = CredentialPrompt(
                message: String(localized: "The saved password could not be read from the keychain. \(error.localizedDescription)"),
                username: username, asksForUsername: computer.signsInWithAccount)
            return
        }

        // A Mac and Windows always sign in with an account, so there is no
        // point dialing without one. Other servers may accept a connection
        // with no password.
        if computer.signsInWithAccount, username.isEmpty || saved == nil {
            credentialPrompt = CredentialPrompt(
                message: nil, username: username, asksForUsername: true)
            return
        }
        connect(username: username.isEmpty ? nil : username, password: saved ?? "", remember: false)
    }

    /// Continues after the user has answered a credential prompt.
    public func submitCredentials(username: String, password: String, remember: Bool) {
        let trimmed = username.trimmingCharacters(in: .whitespaces)
        guard let prompt = credentialPrompt else { return }
        credentialPrompt = nil
        switch prompt.purpose {
        case .screenSharing:
            let effectiveUsername = prompt.asksForUsername ? trimmed : prompt.username
            let user = effectiveUsername.isEmpty ? nil : effectiveUsername
            if !isSaved { quickCredentials = (user, password) }
            connect(username: user, password: password, remember: isSaved && remember)
        case .secureTunnel:
            enteredTunnelCredentials = (trimmed.isEmpty ? prompt.username : trimmed, password, isSaved && remember)
            if let pending = pendingCredentials {
                connect(username: pending.username, password: pending.password, remember: pending.remember)
            } else {
                start()
            }
        }
    }

    /// Starts the session if nothing has started it yet, as the views that
    /// show it do when they appear.
    ///
    /// They appear more than once: a display plugged in or taken out swaps
    /// the phone's view of a session for another. Started again, a session
    /// that had failed would try again by itself, and one waiting for a
    /// password would ask again and lose why it asked.
    public func startIfNeverStarted() {
        guard !wasStarted else { return }
        start()
    }

    public func cancelCredentials() {
        credentialPrompt = nil
        end()
    }

    private func connect(username: String?, password: String, remember: Bool) {
        connectTask?.cancel()
        failureMessage = nil
        identityFailure = nil
        identityWasJustTrusted = false
        attemptEndedWhileAsking = nil
        didRunConnectActions = false
        pendingCredentials = (username, password, remember)

        var configuration = sessionConfiguration()
        let tunnelFailure = TunnelFailure()
        if computer.ssh.isEnabled {
            switch tunnelIdentity(screenSharingUsername: username, screenSharingPassword: password) {
            case .ready(let user, let credential):
                configuration.transportProvider = tunnelProvider(
                    username: user, credential: credential, failure: tunnelFailure)
            case .needsSignIn(let user, let message):
                credentialPrompt = CredentialPrompt(
                    purpose: .secureTunnel, message: message,
                    username: user, asksForUsername: computer.ssh.username.isEmpty)
                return
            case .missingKey:
                failureMessage = String(localized: "The SSH key chosen for this computer is not on this device. Choose another key, or a password, in the computer's settings.")
                return
            case .unreadableKey(let reason):
                failureMessage = String(localized: "The SSH key chosen for this computer could not be read from the keychain. \(reason)")
                return
            }
        }

        isStarting = true
        engine.configuration = configuration
        requestDisplaySize()
        let request = VNCCredentials(
            host: computer.host,
            port: UInt16(clamping: computer.port),
            password: password,
            username: username)

        connectAttempt += 1
        let attempt = connectAttempt
        connectTask = Task { [weak self] in
            guard let self else { return }
            defer {
                // A prompt answered at once starts the next attempt before
                // this one has finished unwinding; leave its state alone.
                if self.connectAttempt == attempt {
                    self.isStarting = false
                    self.connectTask = nil
                }
            }
            do {
                if self.engine.connectionState == .disconnecting {
                    try await Task.sleep(for: .milliseconds(150))
                }
                try await self.engine.connect(credentials: request)
            } catch is CancellationError {
                return
            } catch VNCError.authenticationFailed(let reason) {
                if self.connectsAgainAfterTrusting(username: username, password: password, remember: remember) {
                    return
                }
                self.pendingCredentials = nil
                if let identityFailure = self.identityFailure {
                    // Asking for the password again would not help.
                    self.failureMessage = identityFailure
                } else if reason == VNCProtocolError.serverIdentityMissingReason {
                    self.failureMessage = String(localized: "\(self.computer.host) protected its connections with a certificate or key before, and is not offering to now. Someone may be intercepting the connection, or its VNC server was set up again. If you know why, forget the computer under SSH Keys in Settings and connect again.")
                } else if reason == VNCProtocolError.appleSRPMissingReason {
                    // Asking for the password again would only send it the
                    // same way, so it is not asked for.
                    self.failureMessage = String(localized: "\(self.computer.host) did not offer the protected way to sign in to a Mac (Apple SRP), so OpenScreens did not send your password. Someone may be intercepting the connection. Connect over a network you trust, such as Tailscale, and try again.")
                } else if reason.hasPrefix("TLS handshake failed") {
                    self.failureMessage = String(localized: "A protected connection to the computer could not be set up. \(reason)")
                } else {
                    self.quickCredentials = nil
                    let needsUsername = reason == VNCProtocolError.usernameRequiredReason
                    self.credentialPrompt = CredentialPrompt(
                        message: needsUsername ? nil : Self.authenticationMessage(reason),
                        username: username ?? "",
                        asksForUsername: self.computer.signsInWithAccount || username != nil || needsUsername)
                }
            } catch {
                if let tunnelError = tunnelFailure.take() {
                    self.tunnelFailed(tunnelError)
                } else if self.connectsAgainAfterTrusting(
                    username: username, password: password, remember: remember) {
                    return
                } else {
                    self.pendingCredentials = nil
                    // A certificate that was turned down ends the TLS
                    // handshake, which reports it in its own words.
                    // The engine says that the computer did not answer in
                    // the user's language. What it kept of the error says so
                    // in any.
                    self.failureMessage = self.identityFailure
                        ?? Self.describe(error, timedOut: self.engine.lastError == .timeout)
                }
            }
        }
    }

    // MARK: - Secure tunnel

    private enum TunnelIdentity {
        case ready(username: String, credential: SSHCredential)
        case needsSignIn(username: String, message: String? = nil)
        case missingKey
        /// The key may be there, but the keychain would not give it up.
        case unreadableKey(String)
    }

    /// Who to be on the SSH server.
    ///
    /// A tunnel to the computer itself is, on a Mac, a sign-in to the same
    /// account as screen sharing, so unless the user set SSH up differently
    /// the same name and password are tried before asking again.
    private func tunnelIdentity(
        screenSharingUsername: String?, screenSharingPassword: String
    ) -> TunnelIdentity {
        let ssh = computer.ssh
        let configured = ssh.username.trimmingCharacters(in: .whitespaces)
        let username = enteredTunnelCredentials?.username
            ?? (configured.isEmpty ? screenSharingUsername ?? "" : configured)

        switch ssh.authentication {
        case .key:
            guard let keyID = ssh.keyID else { return .missingKey }
            let key: SSHPrivateKey?
            do {
                key = try sshKeys.privateKey(for: keyID)
            } catch {
                return .unreadableKey(error.localizedDescription)
            }
            guard let key else { return .missingKey }
            return username.isEmpty ? .needsSignIn(username: "") : .ready(username: username, credential: .key(key))
        case .password:
            let tunnelsToItself = ssh.host.trimmingCharacters(in: .whitespaces).isEmpty
            let password: String?
            do {
                password = try enteredTunnelCredentials?.password
                    ?? (isSaved ? credentials.readPassword(for: computer.id, kind: .ssh) : nil)
                    ?? (tunnelsToItself && !screenSharingPassword.isEmpty ? screenSharingPassword : nil)
            } catch {
                return .needsSignIn(
                    username: username,
                    message: String(localized: "The saved SSH password could not be read from the keychain. \(error.localizedDescription)"))
            }
            guard let password, !username.isEmpty else {
                return .needsSignIn(username: username)
            }
            return .ready(username: username, credential: .password(password))
        }
    }

    private func tunnelProvider(
        username: String, credential: SSHCredential, failure: TunnelFailure
    ) -> VNCTransportProvider {
        let factory = SSHTunnelFactory(
            sshHost: computer.ssh.host.trimmingCharacters(in: .whitespaces),
            sshPort: computer.ssh.port,
            username: username,
            credential: credential,
            knownHosts: knownHosts,
            hostKeyPolicy: { [weak self] challenge in
                await self?.decide(challenge) ?? false
            })
        return { host, port in
            do {
                return try await factory.makeConnection(toHost: host, port: port)
            } catch {
                // The engine reports any transport failure the same way;
                // keep the SSH error so the session can respond to it.
                failure.record(error)
                throw error
            }
        }
    }

    // MARK: - The computer's own certificate or key

    /// The engine's configuration for this computer, with the questions the
    /// engine has for the user routed to this session.
    private func sessionConfiguration() -> VNCConfiguration {
        var configuration = Self.configuration(for: computer)
        configuration.certificateValidationHandler = { [weak self] request in
            guard let self, let certificate = request.certificateChainDER.first else { return .reject }
            return await self.decide(
                identity: ServerIdentity.certificate(der: certificate), subject: .certificate,
                host: request.host, port: Int(request.port))
        }
        configuration.serverKeyValidationHandler = { [weak self] request in
            guard let self else { return .reject }
            return await self.decide(
                identity: ServerIdentity.serverKey(signature: request.signature, sha256: request.sha256),
                subject: .serverKey, host: request.host, port: Int(request.port))
        }
        // A computer known by a certificate or key has to go on presenting
        // one. If what answers in its place offers a sign-in without, the
        // password stays here. Inside an SSH tunnel it is the SSH server's
        // key that says who is at the other end.
        configuration.requiresServerIdentity = !computer.ssh.isEnabled && isKnownByItsIdentity
        // What the way the device is held asks for, which the computer's
        // settings alone do not know.
        configuration.matchClientMinimumPointSize = minimumDesktopSize
        return configuration
    }

    /// Whether a certificate or key is on record for this computer.
    private var isKnownByItsIdentity: Bool {
        let nothing = SSHHostKey(type: "", fingerprint: "")
        if case .mismatch = trustedServers.check(host: computer.host, port: computer.port, key: nothing) {
            return true
        }
        return false
    }

    /// Decides about a certificate or a key that nobody has signed: one on
    /// record goes through, and anything else is the user's to judge.
    private func decide(
        identity: SSHHostKey, subject: HostKeyPrompt.Subject, host: String, port: Int
    ) async -> VNCCertificateValidationResult {
        let challenge = ServerIdentity.challenge(
            host: host, port: port, identity: identity, in: trustedServers)
        if case .storeUnreadable(let reason) = challenge.verdict {
            identityFailure = Self.sentences(reason, Self.trustedComputersAdvice)
            return .reject
        }
        guard await decide(challenge, subject: subject) else {
            identityFailure = subject == .certificate
                ? String(localized: "The connection was stopped because the computer's certificate was not trusted.")
                : String(localized: "The connection was stopped because the computer's key was not trusted.")
            if attemptEndedWhileAsking != nil {
                // Nothing is left of the attempt to say so.
                attemptEndedWhileAsking = nil
                pendingCredentials = nil
                failureMessage = identityFailure
            }
            return .reject
        }
        if challenge.verdict != .trusted {
            identityWasJustTrusted = true
        }
        if !computer.ssh.isEnabled {
            // From now on, and so in this session too: a reconnection the
            // engine makes by itself is held to the same.
            engine.configuration.requiresServerIdentity = true
        }
        if let ended = attemptEndedWhileAsking {
            // The server had stopped waiting before the answer came. The
            // answer is on record, so this attempt has nothing to ask.
            connect(username: ended.username, password: ended.password, remember: ended.remember)
        }
        return .acceptAndStore
    }

    /// Keeps an attempt that failed over the time a fingerprint takes to
    /// check from being reported as a failure.
    ///
    /// A server only waits so long for a sign-in to go on (x11vnc gives a
    /// TLS handshake twenty seconds) and checking a fingerprint against
    /// the one on the other computer can take longer. If the user has
    /// agreed by now, the answer is on record and the attempt is made
    /// again, with nothing left to ask. If they are still looking, it is
    /// made again when they agree. Either way it is made once: an attempt
    /// that asked nothing and failed has failed for a reason of its own.
    private func connectsAgainAfterTrusting(username: String?, password: String, remember: Bool) -> Bool {
        guard !hasEnded else { return false }
        if let hostKeyPrompt, hostKeyPrompt.subject != .sshServer {
            attemptEndedWhileAsking = (username, password, remember)
            return true
        }
        guard identityWasJustTrusted else { return false }
        connect(username: username, password: password, remember: remember)
        return true
    }

    /// Asks the user about a host key that is not simply the one on record.
    private func decide(
        _ challenge: SSHHostKeyChallenge, subject: HostKeyPrompt.Subject = .sshServer
    ) async -> Bool {
        let expected: String?
        switch challenge.verdict {
        case .trusted:
            return true
        case .unknown:
            expected = nil
        case .mismatch(let onRecord, _):
            expected = onRecord
        case .storeUnreadable:
            // Without the record there is no telling a server met for the
            // first time from one whose key has changed, and the user would
            // be asked the wrong question. The attempt ends, saying why.
            return false
        }
        guard !hasEnded else { return false }
        let prompt = HostKeyPrompt(
            subject: subject,
            host: challenge.host, port: challenge.port,
            keyType: challenge.keyType, fingerprint: challenge.fingerprint,
            expectedFingerprint: expected)
        let accepted = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                hostKeyAnswer?.resume(returning: false)
                hostKeyAnswer = continuation
                hostKeyPrompt = prompt
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.answerHostKey(trust: false)
            }
        }
        guard accepted else { return false }
        do {
            // The key goes on record, in place of an old one if the user was
            // shown one, unless the record has changed since they were
            // asked. What they agreed to is then no longer the question.
            return try challenge.trust() == .trusted
        } catch {
            // It could not be saved. The answer stands for this connection,
            // and the user is asked again at the next.
            return true
        }
    }

    /// What can be done when the list of trusted servers cannot be read.
    /// Shown after the reason, here and in the file browser.
    static let trustedServersAdvice = String(localized: "You can start a new list under SSH Keys in Settings.")
    /// The same for the list of computers trusted by a certificate or key.
    static let trustedComputersAdvice = String(localized: "You can start a new list of trusted computers under SSH Keys in Settings.")

    /// One sentence after another. English puts a space between two, and a
    /// language that puts nothing there, as Chinese does, says so in its
    /// translation of this.
    static func sentences(_ first: String, _ second: String) -> String {
        String(localized: "\(first) \(second)", comment: "Two sentences, one after the other.")
    }

    /// Continues, or stops, after the user has looked at a host key.
    public func answerHostKey(trust: Bool) {
        hostKeyPrompt = nil
        hostKeyAnswer?.resume(returning: trust)
        hostKeyAnswer = nil
    }

    private func tunnelFailed(_ error: any Error) {
        guard let error = error as? SSHError else {
            pendingCredentials = nil
            failureMessage = error.localizedDescription
            return
        }
        switch error {
        case .authenticationFailed where computer.ssh.authentication == .password:
            let previous = enteredTunnelCredentials?.username
                ?? computer.ssh.username.trimmingCharacters(in: .whitespaces)
            enteredTunnelCredentials = nil
            credentialPrompt = CredentialPrompt(
                purpose: .secureTunnel,
                message: String(localized: "The SSH server did not accept that user name and password."),
                username: previous.isEmpty ? pendingCredentials?.username ?? "" : previous,
                asksForUsername: true)
        case .hostKeyRejected:
            pendingCredentials = nil
            failureMessage = String(localized: "The connection was stopped because the SSH server's key was not trusted.")
        case .knownHostsUnreadable:
            pendingCredentials = nil
            failureMessage = Self.sentences(error.localizedDescription, Self.trustedServersAdvice)
        default:
            pendingCredentials = nil
            failureMessage = error.localizedDescription
        }
    }

    // MARK: - Waking

    /// The address to wake the computer at, when one is saved and valid.
    private var wakeAddress: MACAddress? {
        computer.macAddress.flatMap { MACAddress($0) }
    }

    /// Waking needs a broadcast on the local network, which iOS only allows
    /// an app that Apple has granted the multicast entitlement.
    public var canWake: Bool {
        #if os(macOS)
        wakeAddress != nil
        #else
        false
        #endif
    }

    /// Sends the computer a Wake-on-LAN packet, gives it a moment to come
    /// up, and tries the connection again.
    public func wakeAndRetry() {
        guard let address = wakeAddress, !isWaking, !hasEnded else { return }
        isWaking = true
        Task { [weak self] in
            do {
                try await WakeOnLAN.wake(address)
                // A sleeping Mac answers within a few seconds of the packet.
                try await Task.sleep(for: .seconds(6))
            } catch {
                self?.failureMessage = String(localized: "The wake signal could not be sent: \(error.localizedDescription)")
                self?.isWaking = false
                return
            }
            guard let self else { return }
            self.isWaking = false
            self.retry()
        }
    }

    /// Tries again after a failure, reusing the last credentials.
    public func retry() {
        guard !hasEnded else { return }
        failureMessage = nil
        if engine.connectionState.canConnect, connectTask == nil {
            if case .failed = engine.connectionState, pendingCredentials == nil, quickCredentials == nil {
                engine.retryConnection()
            } else {
                start()
            }
        }
    }

    /// Closes the connection. The session cannot be reused afterwards.
    public func end() {
        guard !hasEnded else { return }
        for id in Array(scopedFiles.keys) {
            releaseSentFiles(of: id)
        }
        var lock: (press: [KeyTransition], release: [KeyTransition])?
        if isConnected {
            savePreviewIfWanted()
            // Nothing may stay held on the other side.
            releaseHardwareKeys()
            if settings.lockOnDisconnect, canSendInput, computer.kind.isApple {
                lock = combination(keysym: Keysym.character("q"), modifiers: [.control, .command])
            }
        }
        hasEnded = true
        quickCredentials = nil
        pendingCredentials = nil
        enteredTunnelCredentials = nil
        attemptEndedWhileAsking = nil
        answerHostKey(trust: false)
        connectTask?.cancel()
        statisticsTask?.cancel()
        statisticsTask = nil
        clipboard.invalidate()

        guard let lock else {
            engine.disconnect()
            return
        }
        // Control-Command-Q locks a Mac. The keys are queued behind whatever
        // else is on its way out, so the connection is kept just long enough
        // for the Mac to see the shortcut pressed and let go.
        emit(lock.press)
        Task {
            try? await Task.sleep(for: .milliseconds(120))
            self.emit(lock.release)
            try? await Task.sleep(for: .milliseconds(350))
            self.engine.disconnect()
        }
    }

    private func observeEngine() {
        observationTask = Task { [weak self] in
            guard let engine = self?.engine else { return }
            for await state in Observations({ engine.connectionState }) {
                guard let self else { return }
                self.engineStateChanged(state)
            }
        }
    }

    private func engineStateChanged(_ state: VNCConnectionState) {
        switch state {
        case .connected:
            guard !didRunConnectActions else { return }
            didRunConnectActions = true
            didConnect()
        case .failed, .disconnected:
            lastStatisticsSample = nil
            statistics = nil
        default:
            break
        }
    }

    private func didConnect() {
        connectedAt = .now
        if desktopSizeAtConnect == nil, remoteSize.width > 0 {
            desktopSizeAtConnect = remoteSize
        }
        if let pending = pendingCredentials {
            pendingCredentials = nil
            if pending.username != computer.username {
                computer.username = pending.username
                if isSaved { library.update(computer.id) { $0.username = pending.username } }
            }
            if pending.remember, isSaved {
                try? credentials.setPassword(pending.password, for: computer.id)
            }
        }
        if let entered = enteredTunnelCredentials, entered.remember, isSaved {
            try? credentials.setPassword(entered.password, for: computer.id, kind: .ssh)
            if computer.ssh.username != entered.username, entered.username != computer.username {
                computer.ssh.username = entered.username
                library.update(computer.id) { $0.ssh.username = entered.username }
            }
        }
        if isSaved {
            library.markConnected(computer.id)
        }
        clipboard.sharedClipboardEnabled = settings.sharedClipboard && !settings.observeOnly
        if settings.curtainOnConnect {
            Task { [weak self] in
                // Curtain support is announced a moment after the handshake.
                for _ in 0..<20 {
                    guard let self, self.isConnected else { return }
                    if self.engine.supportsCurtainMode {
                        self.engine.setCurtainMode(true, message: self.settings.curtainMessage)
                        return
                    }
                    try? await Task.sleep(for: .milliseconds(250))
                }
            }
        }
    }

    // MARK: - Settings that change a live connection

    /// Applies edited settings. Changes that alter the handshake reconnect
    /// the session; everything else takes effect immediately.
    public func apply(_ newSettings: ConnectionSettings) {
        let old = computer.settings
        guard newSettings != old else { return }
        let wasInForce = settings
        computer.settings = newSettings
        if isSaved, persistsSettings {
            library.update(computer.id) { $0.settings = newSettings }
        }
        viewport.scaling = newSettings.scaling
        requestedQuality = newSettings.quality
        clipboard.sharedClipboardEnabled = newSettings.sharedClipboard && !newSettings.observeOnly
        if newSettings.observeOnly, !old.observeOnly, isConnected {
            // Nothing may stay held on the other side once input stops.
            releaseHardwareKeys()
        }
        engine.videoBandRenderer.setBrightnessGain(newSettings.brightnessBoost)
        engine.secondaryVideoBandRenderer.setBrightnessGain(newSettings.brightnessBoost)

        // A Mac makes its client-sized display as part of the handshake. A
        // VNC server is simply asked for another size.
        let resizesInPlace = !computer.kind.isApple
        let needsReconnect = newSettings.quality != old.quality
            // The Remote Desktop driver is told how keys go when it starts.
            || (computer.remoteProtocol == .rdp && newSettings.keyboardInput != old.keyboardInput)
            || (newSettings.resolution != old.resolution && !resizesInPlace)
            || newSettings.displays != old.displays
            || newSettings.colorDepth != old.colorDepth
            || newSettings.cursor != old.cursor
            || newSettings.remoteAudio != old.remoteAudio
            || newSettings.syncVideoToAudio != old.syncVideoToAudio
            || newSettings.frameRate != old.frameRate
        if needsReconnect, isConnected {
            var configuration = sessionConfiguration()
            // The tunnel, if there is one, carries the new connection too.
            configuration.transportProvider = engine.configuration.transportProvider
            engine.reconnect(with: configuration)
            requestDisplaySize()
        } else {
            engine.configuration.promptForLoginPasswordAtLoginWindow =
                newSettings.offerPasswordAtLoginWindow
            if settings.moreSpace != wasInForce.moreSpace {
                // The same connection, with a desktop of another size.
                requestDisplaySize()
            }
            if resizesInPlace, newSettings.resolution != old.resolution {
                if newSettings.resolution == .matchWindow {
                    requestDisplaySize()
                } else if let size = desktopSizeAtConnect {
                    // Back to what the desktop was before it was fitted.
                    engine.requestStandardDesktopSize(size)
                }
            }
        }
    }

    /// Changes the settings in force, as a session's own controls do, and
    /// keeps each change where the setting came from: a folding phone's
    /// answer for the way it is held, or the computer's own setting.
    public func update(_ edit: (inout ConnectionSettings) -> Void) {
        var inForce = settings
        edit(&inForce)
        apply(computer.settings.keeping(inForce, madeWhileHeld: devicePosture))
    }

    /// Adds a quick connection to the library.
    ///
    /// The password it was opened with is saved along with it, as it was
    /// when a quick connection kept its password in the keychain from the
    /// start: saving the computer is when it is wanted there.
    public func saveToLibrary() {
        guard !isSaved else { return }
        computer = library.add(computer)
        isSaved = true
        library.markConnected(computer.id)
        if let quickCredentials {
            try? credentials.setPassword(quickCredentials.password, for: computer.id)
        }
    }

    /// Tells the remote computer how much room there is, so a desktop that
    /// follows the window can be resized to fit.
    public func viewDidResize(to size: CGSize, displayScale: CGFloat) {
        guard size.width > 1, size.height > 1 else { return }
        let changed = size != lastViewSize || displayScale != lastDisplayScale
        lastViewSize = size
        lastDisplayScale = displayScale
        // Only a fold is waited out. A window being resized, a phone being
        // turned or a keyboard coming up is asked for straight away, as it
        // always was: the engine's own short wait looks after a window being
        // dragged through many sizes. The first size a session reports is
        // what the desktop is made to fit, and is not held back either.
        guard isFolding, hasAskedForDisplaySize else {
            requestDisplaySize()
            return
        }
        // The canvas reports its size at every layout, most of them of a size
        // it has already reported.
        if changed {
            settleDisplaySizeRequest()
        }
    }

    /// Asks for the current size once it has stopped changing.
    ///
    /// While the wait is on, the picture is still refitted locally at every
    /// layout, so what is on the screen is the last desktop the Mac made,
    /// scaled to the window as it is now — not a black frame.
    private func settleDisplaySizeRequest() {
        guard let delay = displaySizeSettler.delay(for: lastViewSize, at: CACurrentMediaTime())
        else { return }
        displaySizeRequest?.cancel()
        displaySizeRequest = Task { [weak self] in
            if delay > 0 {
                try? await Task.sleep(for: .seconds(delay))
            }
            guard let self, !Task.isCancelled else { return }
            self.displaySizeSettler.stopWaiting()
            self.sendDisplaySizeRequest()
        }
    }

    /// The size every Mac makes a desktop of, however small the view.
    private static let roomyDesktopSize = ConnectionSettings(moreSpace: true).minimumDesktopSize

    /// The smallest desktop to ask a Mac for: what `settings` say, unless the
    /// computer has turned a desktop of that size down before.
    private static func minimumDesktopSize(
        for computer: Computer, settings: ConnectionSettings
    ) -> CGSize {
        refusesSmallDesktops.contains(computer.id) ? roomyDesktopSize : settings.minimumDesktopSize
    }

    /// The smallest desktop to ask a Mac for, from the settings in force.
    private var minimumDesktopSize: CGSize {
        Self.minimumDesktopSize(for: computer, settings: settings)
    }

    /// Asks now, and calls off a wait on the size coming to rest. Someone who
    /// changed the settings, or a connection being made, is not a fold going
    /// past.
    private func requestDisplaySize() {
        displaySizeRequest?.cancel()
        displaySizeRequest = nil
        displaySizeSettler.stopWaiting()
        sendDisplaySizeRequest()
    }

    /// Asks for displays that fit the view, once its size is known.
    private func sendDisplaySizeRequest() {
        guard lastViewSize.width > 1, lastViewSize.height > 1 else { return }
        hasAskedForDisplaySize = true
        displaySizeRequestCount += 1
        lastRequestedViewSize = lastViewSize
        let axis = settings.displays.axis(in: lastViewSize)
        if displayAxis != axis {
            displayAxis = axis
        }
        let minimum = minimumDesktopSize
        if engine.configuration.matchClientMinimumPointSize != minimum {
            engine.configuration.matchClientMinimumPointSize = minimum
        }
        let room = settings.displays.room(forOneDisplayIn: lastViewSize)
        engine.updateRemoteDisplaySize(viewSize: room, displayScale: lastDisplayScale)
        checkDesktopSize(for: room, minimum: minimum)
        requestStandardDesktopSize()
    }

    /// Asks a VNC server that is not a Mac for a desktop that fits the view.
    /// The engine sends the request only to a server that has said it lets
    /// a client resize its desktop, and never to a Mac.
    private func requestStandardDesktopSize() {
        guard !computer.kind.isApple, settings.resolution == .matchWindow,
              let size = StandardDesktop.size(
                fitting: lastViewSize, minimum: settings.minimumDesktopSize) else { return }
        engine.requestStandardDesktopSize(size)
    }

    /// Finds out whether the Mac made the desktop it was asked for.
    ///
    /// A Mac that will not make a display as small as it is asked for does
    /// not say so: it makes one of its own choosing, of another shape, which
    /// is then shown with bars beside it. macOS 27 makes them down to about
    /// 540 points a side, and what earlier versions do is not known. So a
    /// desktop smaller than the size every Mac gives is checked on, and a
    /// Mac that did not make it is asked for that size instead.
    private func checkDesktopSize(for room: CGSize, minimum: CGSize) {
        // The canvas reports its size at every layout, most of them of a
        // size already reported: a check under way for the same size is
        // left to finish.
        let asked = DesktopRequest(room: room, minimum: minimum)
        if desktopSizeCheck != nil, checkedDesktopRequest == asked { return }
        checkedDesktopRequest = asked
        desktopSizeCheck?.cancel()
        desktopSizeCheck = nil
        guard minimum != Self.roomyDesktopSize, settings.displays == .single,
              settings.resolution == .matchWindow,
              let expected = VNCSession.matchedDisplayPixelSize(viewSize: room, minimumPointSize: minimum),
              expected != VNCSession.matchedDisplayPixelSize(
                viewSize: room, minimumPointSize: Self.roomyDesktopSize)
        else { return }
        desktopSizeCheck = Task { [weak self] in
            // The Mac has answered once it has made its displays over and
            // the picture has stayed one size for a while. A connection
            // that never gets that far is not waited on for ever.
            var settledFor = 0
            var wasRefused = false
            for _ in 0..<240 {
                try? await Task.sleep(for: .milliseconds(500))
                guard let self, !Task.isCancelled else { return }
                guard self.isConnected, self.engine.isHighPerformanceMode,
                      self.engine.isRemoteDisplayResizeSettled else {
                    settledFor = 0
                    continue
                }
                let made = CGSize(
                    width: self.engine.framebufferWidth, height: self.engine.framebufferHeight)
                if made == expected { return }
                settledFor += 1
                if settledFor >= 12 {
                    wasRefused = true
                    break
                }
            }
            guard let self, !Task.isCancelled else { return }
            guard wasRefused else {
                // The connection never came to rest, and nothing was learned:
                // the next time this size is asked for, it is checked again.
                self.desktopSizeCheck = nil
                return
            }
            guard self.isConnected, self.engine.isHighPerformanceMode,
                  self.engine.configuration.displaySizingMode == .matchClient else { return }
            Self.refusesSmallDesktops.insert(self.computer.id)
            self.requestDisplaySize()
        }
    }

    // MARK: - Pointer

    /// A point of the picture as the server counts it: in the display it is
    /// in, then from the corner of the server's whole desktop.
    private func wirePoint(_ point: CGPoint) -> (x: UInt16, y: UInt16) {
        let remote = arrangement.remotePoint(for: point)
        let origin = remoteOrigin
        return (
            UInt16(clamping: Int((remote.x + origin.x).rounded(.down))),
            UInt16(clamping: Int((remote.y + origin.y).rounded(.down))))
    }

    /// Sends the pointer position and which buttons are down.
    /// - Parameter point: Position in the picture, in remote pixels.
    public func pointer(buttons: PointerButtons, at point: CGPoint) {
        guard canSendInput else { return }
        if !buttons.isEmpty, pointerButtonsDown.isEmpty {
            emit(keyboard.pointerButtonWillPress())
        }
        pointerButtonsDown = buttons
        let wire = wirePoint(point)
        engine.sendPointerEvent(buttonMask: buttons.rawValue, x: wire.x, y: wire.y)
    }

    public func click(_ button: PointerButtons = .left, at point: CGPoint, count: Int = 1) {
        guard canSendInput else { return }
        pointer(buttons: [], at: point)
        for _ in 0..<max(1, count) {
            pointer(buttons: button, at: point)
            pointer(buttons: [], at: point)
        }
    }

    /// Sends one sample of a continuous scroll.
    /// - Parameters:
    ///   - delta: Scroll distance in points; positive values move content
    ///     right and down, as trackpads report it.
    public func scroll(
        by delta: CGSize,
        at point: CGPoint,
        phase: AppleScrollEvent.Phase = .none,
        momentum: AppleScrollEvent.MomentumPhase = .none
    ) {
        guard canSendInput else { return }
        let wire = wirePoint(point)
        let speed = settings.scrollSpeed
        let direction: CGFloat = settings.naturalScrolling ? 1 : -1
        let scaled = scrollRemainder.consume(
            deltaX: delta.width * speed * direction,
            deltaY: delta.height * speed * direction)
        if phase == .ended || phase == .cancelled || momentum == .ended {
            scrollRemainder = FractionAccumulator()
        }
        guard scaled.x != 0 || scaled.y != 0 || phase != .none || momentum != .none else { return }
        pointerHandler.handleScroll(
            x: wire.x,
            y: wire.y,
            pointDeltaX: scaled.x,
            pointDeltaY: scaled.y,
            scrollPhase: phase,
            momentumPhase: momentum)
    }

    /// Sends one event of a notched mouse wheel in the three units a Mac's
    /// own wheel event carries: whole lines, 16.16 fixed-point lines and
    /// points. Positive values scroll up and left.
    ///
    /// A Mac replays the event as a wheel of its own, acceleration included;
    /// it reads an RFB wheel-button click as a one-point scroll. Other
    /// servers get one wheel click per line from the engine's fallback, and
    /// no more than eight for one event.
    public func scrollWheel(
        lines: (x: Int, y: Int),
        fixed: (x: Int, y: Int),
        points: (x: Int, y: Int),
        at point: CGPoint
    ) {
        guard canSendInput else { return }
        let replays = engine.serverCapabilities?.supportsServerCommand(
            AppleServerCapabilities.preciseScrollCommand) == true
        guard let event = Self.wheelEvent(
            lines: lines, fixed: fixed, points: points,
            natural: settings.naturalScrolling,
            replayedAsAWheel: replays,
            at: wirePoint(point)) else { return }
        engine.sendScrollEvent(event)
    }

    /// The message one event of a mouse wheel is sent as, or nil when the
    /// wheel did not turn.
    ///
    /// - Parameter replayedAsAWheel: Whether the server takes a Mac's scroll
    ///   message and makes a wheel event of its own from it. One that does
    ///   not is sent wheel clicks, a click for each line up or down and, as
    ///   it always was, no more than eight for one event and none sideways:
    ///   more than that has not been tried against such a server.
    static func wheelEvent(
        lines: (x: Int, y: Int),
        fixed: (x: Int, y: Int),
        points: (x: Int, y: Int),
        natural: Bool,
        replayedAsAWheel: Bool,
        at wire: (x: UInt16, y: UInt16)
    ) -> AppleScrollEvent? {
        var lines = lines, fixed = fixed, points = points
        if !replayedAsAWheel {
            let clicks = max(-8, min(8, lines.y))
            lines = (0, clicks)
            fixed = (0, clicks << 16)
            points = (0, clicks * 10)
        }
        guard lines != (0, 0) || fixed != (0, 0) || points != (0, 0) else { return nil }
        let sign = natural ? 1 : -1
        return AppleScrollEvent(
            deltaX: Int16(clamping: lines.x * sign),
            deltaY: Int16(clamping: lines.y * sign),
            fixedDeltaX: Int32(clamping: fixed.x * sign),
            fixedDeltaY: Int32(clamping: fixed.y * sign),
            pointDeltaX: Int32(clamping: points.x * sign),
            pointDeltaY: Int32(clamping: points.y * sign),
            x: wire.x,
            y: wire.y)
    }

    /// Marks the start or end of a trackpad gesture, which lets a Mac lock
    /// the scroll to whatever is under the pointer.
    public func gesture(_ kind: AppleGestureEvent.Kind, at point: CGPoint) {
        guard canSendInput else { return }
        let wire = wirePoint(point)
        pointerHandler.handleGesture(kind: kind, x: wire.x, y: wire.y)
    }

    @ObservationIgnored private var scrollRemainder = FractionAccumulator()
    @ObservationIgnored private var pointerButtonsDown: PointerButtons = []

    // MARK: - Keyboard

    /// What a physical keyboard is doing, turned into key events for the
    /// remote computer.
    @ObservationIgnored private var keyboard = HardwareKeyboard(
        configuration: HardwareKeyboard.Configuration(remoteIsMac: false, convention: .standard))

    /// Whether the remote computer is a Mac running Apple's server, which
    /// types the character it is asked for whatever modifiers are held.
    private var remoteIsMac: Bool {
        engine.serverUsesAppleModifierConvention
    }

    /// How modifiers are named when a key is named for the remote system — a
    /// toolbar shortcut, the key bar — rather than pressed on a keyboard.
    /// Those say exactly which remote modifier they mean, so ⌘ and ⌃ are
    /// never swapped here.
    private var literalModifierConvention: ModifierConvention {
        remoteIsMac ? .apple : .standard
    }

    private func emit(_ transitions: [KeyTransition]) {
        for transition in transitions {
            if let keyCode = transition.keyCode {
                engine.sendKeyEvent(
                    downFlag: transition.isDown, key: transition.keysym, keyCode: keyCode)
            } else if transition.keysym != 0 {
                engine.sendKeyEvent(downFlag: transition.isDown, key: transition.keysym)
            }
        }
    }

    /// Brings the keyboard up to date with the connection and its settings.
    /// Returns false, having let go of everything, when input is not allowed.
    private func prepareKeyboard() -> Bool {
        guard canSendInput else {
            _ = keyboard.releaseAll()
            return false
        }
        // QEMU's console is a keyboard plugged into the virtual machine: it
        // takes keys and not characters, so every key goes by its place and
        // the machine's own keyboard layout decides what it types.
        let takesScanCodes = engine.serverTakesScanCodes
        let configuration = HardwareKeyboard.Configuration(
            remoteIsMac: remoteIsMac,
            // Remote Desktop takes keys by their place as readily as a Mac,
            // and wants the place of every key a shortcut is made with.
            takesKeyCodes: engine.serverTakesKeyCodes || computer.remoteProtocol == .rdp || takesScanCodes,
            attachesKeyCodes: computer.remoteProtocol == .rdp,
            mode: takesScanCodes ? .keystrokes : settings.keyboardInput,
            convention: modifierConvention)
        if keyboard.configuration != configuration {
            emit(keyboard.releaseAll())
            keyboard.configuration = configuration
        }
        return true
    }

    /// A modifier key on a physical keyboard went down or up.
    public func hardwareModifier(_ key: ModifierKey, down: Bool) {
        guard prepareKeyboard() else { return }
        emit(keyboard.modifierChanged(key, isDown: down))
    }

    /// A key on a physical keyboard went down, or is repeating.
    public func hardwareKeyDown(_ stroke: KeyStroke) {
        guard prepareKeyboard() else { return }
        emit(keyboard.keyDown(stroke))
    }

    /// The key that `hardwareKeyDown` reported was released.
    public func hardwareKeyUp(key: Int) {
        guard prepareKeyboard() else { return }
        emit(keyboard.keyUp(key: key))
    }

    /// Caps Lock on a physical keyboard turned on or off.
    public func hardwareCapsLock(isOn: Bool) {
        guard prepareKeyboard() else { return }
        emit(keyboard.capsLockChanged(isOn: isOn))
    }

    /// Lets go of the keys held on a physical keyboard, so nothing stays
    /// stuck when the keyboard stops being ours. Modifiers are kept when the
    /// keyboard is still in use and only the keys need releasing.
    public func releaseHardwareKeys(includingModifiers: Bool = true) {
        guard isConnected else {
            _ = keyboard.releaseAll()
            return
        }
        emit(includingModifiers ? keyboard.releaseAll() : keyboard.releaseKeys())
    }

    /// Presses and releases a key, wrapped in the given and latched modifiers.
    public func tap(_ key: RemoteKey, modifiers: KeyModifiers = []) {
        tap(keysym: key.keysym, modifiers: modifiers)
    }

    public func tap(keysym: UInt32, modifiers: KeyModifiers = []) {
        guard canSendInput, keysym != 0 else { return }
        let combination = combination(keysym: keysym, modifiers: modifiers.union(latchedModifiers))
        emit(combination.press)
        emit(combination.release)
        consumeLatchedModifiers()
    }

    /// Sends a shortcut, holding it briefly so the remote system registers
    /// the combination rather than a burst of unrelated keys.
    public func send(_ shortcut: RemoteShortcut) {
        guard canSendInput else { return }
        let keysym = shortcut.key.keysym
        guard keysym != 0 else { return }
        let combination = combination(keysym: keysym, modifiers: shortcut.modifiers)
        emit(combination.press)
        Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(75))
            self?.emit(combination.release)
        }
    }

    private func combination(
        keysym: UInt32, modifiers: KeyModifiers
    ) -> (press: [KeyTransition], release: [KeyTransition]) {
        SyntheticKeys.combination(
            keysym: keysym,
            modifiers: modifiers,
            remoteIsMac: remoteIsMac,
            takesKeyCodes: engine.serverTakesKeyCodes,
            convention: literalModifierConvention)
    }

    /// Types text as a sequence of characters.
    public func type(_ text: String) {
        guard canSendInput else { return }
        let text = text.replacingOccurrences(of: "\r\n", with: "\n")
        var previous: UInt32?
        for keysym in Keysym.keysyms(for: text) {
            // Some servers mistype keys that arrive all at once.
            if let previous {
                engine.pauseBetweenTypedKeys(after: previous, before: keysym)
            }
            previous = keysym
            if latchedModifiers.isEmpty {
                emit([
                    KeyTransition(keysym: keysym, isDown: true),
                    KeyTransition(keysym: keysym, isDown: false),
                ])
            } else {
                tap(keysym: keysym)
            }
        }
    }

    public func toggleLatched(_ modifier: KeyModifiers) {
        if latchedModifiers.contains(modifier) {
            latchedModifiers.remove(modifier)
        } else {
            latchedModifiers.insert(modifier)
        }
        if latchedModifiers.isEmpty {
            modifiersAreLocked = false
        }
    }

    private func consumeLatchedModifiers() {
        guard !modifiersAreLocked, !latchedModifiers.isEmpty else { return }
        latchedModifiers = []
    }

    // MARK: - Remote actions

    public var canTypePassword: Bool { engine.canSendLoginPassword && canSendInput }

    /// Types the saved account password followed by Return.
    public func typePassword() {
        guard canTypePassword else { return }
        engine.sendLoginPassword()
    }

    public var supportsCurtain: Bool { engine.supportsCurtainMode }
    public var isCurtained: Bool { engine.isCurtained }

    public func setCurtain(_ enabled: Bool, message: String? = nil) {
        engine.setCurtainMode(enabled, message: message ?? settings.curtainMessage)
    }

    /// The remote screen as an image.
    public func screenshot() -> CGImage? {
        engine.snapshotImage()
    }

    private func savePreviewIfWanted() {
        guard isSaved, appSettings.savesSessionPreviews, let image = screenshot() else { return }
        previews.save(image, for: computer.id)
    }

    // MARK: - Statistics

    /// Starts or stops sampling connection statistics. Sampling only runs
    /// while something is showing the numbers.
    public func setStatisticsActive(_ active: Bool) {
        if !active {
            statisticsTask?.cancel()
            statisticsTask = nil
            statistics = nil
            lastStatisticsSample = nil
            return
        }
        guard statisticsTask == nil else { return }
        statisticsTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.sampleStatistics()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    /// Takes one sample. The numbers that are rates are counted from the
    /// sample before, so the first one has none.
    func sampleStatistics() async {
        guard isConnected, let raw = await engine.currentStatistics() else {
            statistics = nil
            return
        }
        let now = Date.now
        // The decoder's own total counts tiles, of which a picture can have
        // four: it reads as 240 frames a second on a desktop doing 60.
        let pictures = engine.videoSourceFrames.snapshot()
        // The updates a server sends are not pictures either. A Mac sends
        // one change of its screen as a dozen of them, and counted by those
        // a desktop doing 50 frames a second read as 550. What was put on
        // the screen is what the engine's layer was given.
        let shown = engine.framebufferPresenter.presentedFrameCount
        var framesPerSecond: Double?
        if let last = lastStatisticsSample {
            let interval = now.timeIntervalSince(last.date)
            if interval > 0.2 {
                let frames: UInt64
                if raw.transport.isHighPerformanceMode {
                    // With two displays, the rate is that of the busier one.
                    frames = VideoSourceFrameCounter.frames(from: last.pictures, to: pictures).max() ?? 0
                } else {
                    frames = shown &- last.shown
                }
                framesPerSecond = Double(frames) / interval
            }
        }
        lastStatisticsSample = (pictures, shown, now)
        statistics = SessionStatistics(
            quality: activeQuality,
            remoteSize: remoteSize,
            framesPerSecond: framesPerSecond,
            bitrateKbps: raw.transport.recentBitrateKbps,
            packetLossPercent: raw.transport.recentPacketLossPercent,
            queueDelayMilliseconds: raw.transport.queueDelayMilliseconds,
            bandwidthEstimateKbps: raw.transport.bandwidthEstimateKbps,
            uptime: raw.transport.connectionUptime,
            encryption: computer.ssh.isEnabled
                ? String(localized: "SSH tunnel")
                : Self.describe(engine.negotiatedContentEncryption),
            usesHardwareDecoder: raw.usesHardwareVideoDecoder)
    }

    // MARK: - Files dragged to and from a Mac

    /// Uploads and downloads made by dragging, with their progress.
    public var fileTransfers: VNCFileTransferController { engine.fileTransfers }

    /// Whether files dropped on the picture can be sent: the Mac has to take
    /// them, and a session that only watches sends nothing at all.
    public var canDropFiles: Bool {
        canSendInput && engine.fileTransfers.canUpload
    }

    /// Whether files dragged on the Mac's screen can be brought back.
    public var canFetchFiles: Bool {
        canSendInput && engine.fileTransfers.canDownload
    }

    /// A drag of files has come over the picture. The Mac starts a drag of
    /// its own under the pointer, so what it would drop on lights up there.
    /// - Returns: Whether the Mac will take the drag.
    public func beginFileDrag(names: [String], at point: CGPoint) -> Bool {
        guard canDropFiles else { return false }
        // A button of ours still down would become part of the Mac's drag.
        pointerButtonsDown = []
        let wire = wirePoint(point)
        return engine.fileTransfers.beginUploadDrag(names: names, x: wire.x, y: wire.y)
    }

    public func moveFileDrag(to point: CGPoint) {
        let wire = wirePoint(point)
        engine.fileTransfers.moveUploadDrag(x: wire.x, y: wire.y)
    }

    /// The drag left the picture, or ended somewhere else.
    public func cancelFileDrag() {
        engine.fileTransfers.cancelUploadDrag()
    }

    /// The drag was dropped: the files go into whatever the Mac has under
    /// the pointer there, a folder or its desktop.
    public func dropFiles(_ urls: [URL], at point: CGPoint) {
        let wire = wirePoint(point)
        engine.fileTransfers.dropUpload(fileURLs: urls, x: wire.x, y: wire.y)
    }

    /// The same for a drop that carries its files as item providers, which
    /// is how iPhone and iPad hand them over.
    public func dropFiles(_ providers: [NSItemProvider], at point: CGPoint) {
        let wire = wirePoint(point)
        engine.fileTransfers.dropUpload(itemProviders: providers, x: wire.x, y: wire.y)
    }

    /// Copies files to the Mac without a drag, into its Downloads folder:
    /// the way to send something from an iPhone, where there is nowhere to
    /// drag it from. The Mac gives a file a new name rather than replace one
    /// that is already there.
    public func sendFiles(_ urls: [URL]) {
        guard canDropFiles, !urls.isEmpty else { return }
        // Files picked through the system's browser are only readable
        // between these two calls, and the copy outlasts this one.
        let scoped = urls.filter { $0.startAccessingSecurityScopedResource() }
        let known = Set(engine.fileTransfers.transfers.map(\.id))
        engine.fileTransfers.upload(urls, toRemoteFolder: Self.remoteDownloadsFolder)
        if let id = engine.fileTransfers.transfers.last(where: { !known.contains($0.id) })?.id {
            scopedFiles[id] = scoped
        } else {
            scoped.forEach { $0.stopAccessingSecurityScopedResource() }
        }
    }

    /// Where ``sendFiles(_:)`` puts things. The Mac works out whose home.
    static let remoteDownloadsFolder = "~/Downloads"

    /// Gives back the access taken for a transfer's files, once it is over.
    public func releaseSentFiles(of id: UUID) {
        scopedFiles.removeValue(forKey: id)?.forEach { $0.stopAccessingSecurityScopedResource() }
    }

    /// Says where in the view the place to drag files for copying back is
    /// showing, or that it is not. The Mac is told which part of its own
    /// screen lies under it, so that letting go there fetches the files.
    public func setFileTarget(viewRect: CGRect?) {
        guard let viewRect,
              let topLeft = viewport.remotePoint(for: viewRect.origin, clamped: true),
              let bottomRight = viewport.remotePoint(
                for: CGPoint(x: viewRect.maxX, y: viewRect.maxY), clamped: true),
              let remote = arrangement.remoteRect(for: CGRect(
                x: topLeft.x, y: topLeft.y,
                width: bottomRight.x - topLeft.x, height: bottomRight.y - topLeft.y))
        else {
            engine.fileTransfers.dragOutTarget = nil
            return
        }
        engine.fileTransfers.dragOutTarget = remote.offsetBy(dx: remoteOrigin.x, dy: remoteOrigin.y)
    }

    /// Where the files of finished downloads were put, by transfer.
    public private(set) var fetchedFiles: [UUID: [URL]] = [:]
    /// Files being sent that the system lent access to, by transfer.
    @ObservationIgnored private var scopedFiles: [UUID: [URL]] = [:]

    /// Puts files copied back from a Mac where the user will look for them:
    /// the Downloads folder on a Mac. On iPhone and iPad they wait where
    /// they arrived until the user says where to.
    ///
    /// Done once for a transfer; asking again gives the same places.
    @discardableResult
    public func keepFetchedFiles(of transfer: VNCFileTransfer) -> [URL] {
        if let kept = fetchedFiles[transfer.id] { return kept }
        guard transfer.direction == .download, !transfer.localURLs.isEmpty else { return [] }
        var kept = transfer.localURLs
        #if os(macOS)
        if let downloads = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first {
            kept = transfer.localURLs.map { source in
                let destination = FileBrowser.unusedURL(for: source.lastPathComponent, in: downloads)
                do {
                    try FileManager.default.moveItem(at: source, to: destination)
                    return destination
                } catch {
                    return source
                }
            }
        }
        #endif
        fetchedFiles[transfer.id] = kept
        return kept
    }

    /// Forgets where a transfer's files went, once it is off the list.
    public func forgetFetchedFiles(of id: UUID) {
        fetchedFiles[id] = nil
    }

    // MARK: - Engine configuration

    static func configuration(for computer: Computer) -> VNCConfiguration {
        let settings = computer.settings
        let quality: VNCConfiguration.VideoQualityMode = switch settings.quality {
        case .highPerformance: .adaptive
        case .standard: .standard
        case .fullQuality: .fullQuality
        }
        let displayMode: VNCConfiguration.DisplayMode = switch settings.displays {
        case .single: .oneDisplay
        case .allCombined: .allDisplaysCombined
        case .twoVirtual: .twoVirtualDisplays
        }
        var configuration = VNCConfiguration(
            preferredPixelFormat: settings.colorDepth == .thousands ? .rgb555 : nil,
            videoQualityMode: quality,
            displaySizingMode: settings.resolution == .matchWindow ? .matchClient : .remoteDisplay,
            displayMode: displayMode,
            enableRemoteAudio: settings.remoteAudio,
            syncVideoToRemoteAudio: settings.syncVideoToAudio,
            promptForLoginPasswordAtLoginWindow: settings.offerPasswordAtLoginWindow,
            // The canvases host the engine's own layer for the framebuffer,
            // so a change to the screen copies what changed and no more.
            framebufferPresentation: .layer,
            cursorRendering: settings.cursor == .local ? .client : .server,
            remoteSystem: .automatic,
            targetFrameRate: settings.frameRate,
            reconnectionPolicy: VNCReconnectionPolicy(isEnabled: settings.reconnectAutomatically))
        // What the remote Mac lists the displays it creates as.
        configuration.virtualDisplayName = "OpenScreens Display"
        configuration.matchClientMinimumPointSize = minimumDesktopSize(
            for: computer, settings: computer.settings)
        if computer.remoteProtocol == .rdp {
            // The session runs over Remote Desktop. A desktop that follows
            // the window is asked for the way a VNC server's is, and the
            // picture and pointer come as they are: there is nothing to
            // choose about either.
            configuration.displaySizingMode = .remoteDisplay
            configuration.enableRemoteAudio = false
            configuration.cursorRendering = .client
            configuration.foreignSession = RDPSessionDriver.factory(options: RDPSessionOptions(
                clientName: RDPClientIdentity.name,
                keyboardLayout: RDPClientIdentity.keyboardLayout,
                keysByPosition: settings.keyboardInput == .keystrokes,
                clipboard: true))
        }
        return configuration
    }

    private static func authenticationMessage(_ reason: String) -> String {
        let trimmed = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        // The engine's own wording for a plain rejection carries a result
        // code and nothing a person can act on.
        if trimmed.isEmpty || trimmed.hasPrefix("Authentication failed") {
            return String(localized: "The user name or password was not accepted.")
        }
        return trimmed
    }

    /// - Parameter timedOut: Whether the engine gave up waiting for the
    ///   computer, which its own words for it say in the user's language
    ///   and so cannot be looked for in them.
    private static func describe(_ error: any Error, timedOut: Bool) -> String {
        if let error = error as? VNCError {
            switch error {
            case .connectionFailed(let detail):
                if detail.localizedCaseInsensitiveContains("refused") {
                    return String(localized: "The computer refused the connection. Check that Screen Sharing or its VNC server is turned on, and that the port is right.")
                }
                if timedOut || detail.localizedCaseInsensitiveContains("timed out") {
                    return String(localized: "The computer did not answer. Check that it is awake and reachable from this network.")
                }
                return detail
            case .unsupportedFeature(let detail):
                return detail
            default:
                break
            }
        }
        let description = error.localizedDescription
        // What a TLS library says about a handshake is not for reading.
        if description.contains("handshakeFailed") || description.contains("SSL routines") {
            return String(localized: "A protected connection to the computer could not be set up.")
        }
        return description
    }

    private static func describe(_ encryption: VNCContentEncryption?) -> String? {
        switch encryption {
        case .tlsX509: "TLS"
        case .rsaAES(let keyBits): "AES-\(keyBits)"
        case .appleComCryption(_, let keyLength, let mediaSRTP):
            "AES" + (keyLength.map { "-\($0)" } ?? "") + (mediaSRTP ? " + SRTP" : "")
        // Signing in and typing are protected even then; the picture is not.
        case .some(.none): String(localized: "Screen not encrypted")
        case nil: nil
        }
    }
}

extension RemoteSession.Phase {
    /// Whether a Picture in Picture window that is up stays up: while the
    /// session is connected or on its way back, and not once it needs the
    /// person to answer something or has ended, which they have to come
    /// back to the app for.
    var keepsPictureInPicture: Bool {
        switch self {
        case .connected, .connecting, .reconnecting: true
        case .idle, .awaitingCredentials, .awaitingHostKey, .failed, .ended: false
        }
    }
}

/// Mouse buttons, in RFB's bit layout.
public struct PointerButtons: OptionSet, Sendable, Hashable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let left = PointerButtons(rawValue: 0x01)
    public static let middle = PointerButtons(rawValue: 0x02)
    public static let right = PointerButtons(rawValue: 0x04)
}

/// A snapshot of how a connection is performing.
public struct SessionStatistics: Equatable, Sendable {
    public var quality: QualityMode
    public var remoteSize: CGSize
    public var framesPerSecond: Double?
    public var bitrateKbps: Double?
    public var packetLossPercent: Double?
    public var queueDelayMilliseconds: Double?
    public var bandwidthEstimateKbps: Double?
    public var uptime: TimeInterval?
    public var encryption: String?
    /// Whether this device decodes the video in hardware; nil when there is
    /// no video stream or that is not known.
    public var usesHardwareDecoder: Bool?
}

/// Carries fractional scroll distance from one sample to the next so slow
/// scrolling is not rounded away.
struct FractionAccumulator {
    private var remainderX: CGFloat = 0
    private var remainderY: CGFloat = 0

    mutating func consume(deltaX: CGFloat, deltaY: CGFloat) -> (x: Int32, y: Int32) {
        guard deltaX.isFinite, deltaY.isFinite else { return (0, 0) }
        remainderX += deltaX
        remainderY += deltaY
        let x = remainderX.rounded(.towardZero)
        let y = remainderY.rounded(.towardZero)
        remainderX -= x
        remainderY -= y
        return (Int32(clamping: Int(x)), Int32(clamping: Int(y)))
    }
}


/// Carries the error behind a failed tunnel out of the engine's transport
/// provider, which runs off the main actor.
private nonisolated final class TunnelFailure: @unchecked Sendable {
    private let lock = NSLock()
    private var error: (any Error)?

    func record(_ error: any Error) {
        lock.withLock { self.error = error }
    }

    func take() -> (any Error)? {
        lock.withLock {
            defer { error = nil }
            return error
        }
    }
}
