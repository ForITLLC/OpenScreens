import Foundation

/// A pure, synchronous state machine for the RFB connection lifecycle.
///
/// Given the current state and an event, `handle(event:)` returns a list
/// of actions the transport layer should perform and transitions the
/// internal state accordingly.
///
/// This type has no I/O dependencies and is safe to use from any context.
public struct ConnectionStateMachine: Sendable {

    // MARK: - State

    /// The current connection state.
    public private(set) var state: ConnectionState = .idle

    /// The negotiated protocol version (set after version exchange).
    public private(set) var negotiatedVersion: ProtocolVersion?

    /// The version the server reported, before client selection.
    public private(set) var serverReportedVersion: ProtocolVersion?

    /// The security type selected during handshake.
    public private(set) var selectedSecurityType: SecurityType?

    /// Security types the server offered. On the RFB 3.3 server-selected
    /// path this holds just the server's choice.
    public private(set) var offeredSecurityTypes: [SecurityType] = []

    /// The server's initialization info (set after ServerInit).
    public private(set) var serverInit: ServerInit?

    /// Current framebuffer geometry. Unlike `serverInit`, these values track
    /// successful DesktopSize changes for all later update requests.
    public private(set) var framebufferWidth: UInt16 = 0
    public private(set) var framebufferHeight: UInt16 = 0

    /// The preferred pixel format to request from the server.
    public var preferredPixelFormat: PixelFormat

    /// The preferred encoding list to request from the server.
    public var preferredEncodings: [Encoding]

    public var securityPolicy: VNCSecurityPolicy
    public var hasUsername: Bool
    /// Whether the byte stream under the session can be upgraded to TLS,
    /// which VeNCrypt needs. A tunnel usually cannot.
    public var transportSupportsTLS = true
    /// Whether only a security type in which the server presents a
    /// certificate or a key will do. A host sets this for a server it knows
    /// by one: such a server offering to sign in without it is either set
    /// up anew or not the server.
    public var requiresServerIdentity = false

    public static let defaultPreferredEncodings: [Encoding] = [
        // Prefer copyRect (cheap) then raw (simple, reliable).
        // ZRLE/Zlib are available through the renderer but left to higher-level
        // configuration so tests and callers can choose their own risk profile.
        .copyRect, .raw,
        // Pseudo-encodings (informational, server-initiated).
        .cursor, .xCursor, .desktopSize, .extendedDesktopSize,
        .encryptionInfo, .serverDisplayInfo,
        .mediaStreamOffer, .mediaStreamAnswer,
    ]

    // MARK: - Init

    public init(
        preferredPixelFormat: PixelFormat = .bgra8888,
        preferredEncodings: [Encoding] = ConnectionStateMachine.defaultPreferredEncodings,
        securityPolicy: VNCSecurityPolicy = .automatic,
        hasUsername: Bool = false
    ) {
        self.preferredPixelFormat = preferredPixelFormat
        self.preferredEncodings = preferredEncodings
        self.securityPolicy = securityPolicy
        self.hasUsername = hasUsername
    }

    // MARK: - Event handling

    /// Process an event and return the actions the transport layer should perform.
    public mutating func handle(event: ConnectionEvent) -> [ConnectionAction] {
        switch (state, event) {

        // MARK: idle / connecting → waitingForProtocolVersion

        case (.idle, .connected):
            state = .waitingForProtocolVersion
            return []

        case (.connecting, .connected):
            state = .waitingForProtocolVersion
            return []

        // MARK: waitingForProtocolVersion → waitingForSecurityTypes

        case (.waitingForProtocolVersion, .receivedProtocolVersion(let serverVersion)):
            serverReportedVersion = serverVersion
            let ourVersion: ProtocolVersion
            if serverVersion.isApple {
                // Apple ARD: echo back their version to activate Apple extensions.
                ourVersion = serverVersion
            } else if serverVersion.isAtLeast(.v3_8) {
                ourVersion = .v3_8
            } else if serverVersion.isAtLeast(.v3_7) {
                ourVersion = .v3_7
            } else if serverVersion.isAtLeast(.v3_3) {
                ourVersion = .v3_3
            } else {
                state = .failed(.unsupportedVersion)
                return [.reportError(.unsupportedVersion)]
            }

            negotiatedVersion = ourVersion
            state = .waitingForSecurityTypes
            return [.sendProtocolVersion(ourVersion)]

        // MARK: waitingForSecurityTypes → authenticating / waitingForAuthResult

        case (.waitingForSecurityTypes, .receivedSecurityTypes(let types)):
            offeredSecurityTypes = types
            guard !types.isEmpty else {
                let error = VNCProtocolError.authenticationFailed("Server offered no security types")
                state = .failed(error)
                return [.reportError(error)]
            }

            guard let selected = selectBestSecurityType(from: types) else {
                let error = VNCProtocolError.authenticationFailed(
                    requiresUsername(types)
                        ? VNCProtocolError.usernameRequiredReason
                        : requiresAppleSRP
                        ? VNCProtocolError.appleSRPMissingReason
                        : requiresServerIdentity && securityPolicy == .automatic
                            ? VNCProtocolError.serverIdentityMissingReason
                            : "The server does not offer the requested security method")
                state = .failed(error)
                return [.reportError(error)]
            }
            selectedSecurityType = selected

            switch selected {
            case .none:
                // No authentication needed.
                // For 3.8+ the server still sends a SecurityResult.
                // For 3.3/3.7 it may go straight to ServerInit.
                if let v = negotiatedVersion, v.isAtLeast(.v3_8) {
                    state = .waitingForAuthResult
                    return [.sendSecurityType(selected)]
                } else {
                    state = .waitingForServerInit
                    return [.sendSecurityType(selected), .requestServerInit]
                }

            default:
                state = .authenticating(selected)
                return [.sendSecurityType(selected)]
            }

        case (.waitingForSecurityTypes, .receivedServerSelectedSecurityType(let selected)):
            offeredSecurityTypes = [selected]
            guard securityTypeIsAllowed(selected) else {
                let error = VNCProtocolError.authenticationFailed(
                    "The server selected a security method that violates the configured policy")
                state = .failed(error)
                return [.reportError(error)]
            }
            selectedSecurityType = selected
            switch selected {
            case .none:
                state = .waitingForServerInit
                return [.requestServerInit]
            default:
                state = .authenticating(selected)
                return []
            }

        // MARK: authenticating

        case (.authenticating(let secType), .receivedAuthChallenge(let challenge)):
            return [.performAuthentication(secType, challenge)]

        case (.authenticating, .authenticationSucceeded):
            state = .waitingForServerInit
            return [.requestServerInit]

        case (.authenticating, .authenticationFailed(let reason)):
            let error = VNCProtocolError.authenticationFailed(reason)
            state = .failed(error)
            return [.reportError(error)]

        // MARK: waitingForAuthResult

        case (.waitingForAuthResult, .authenticationSucceeded):
            state = .waitingForServerInit
            return [.requestServerInit]

        case (.waitingForAuthResult, .authenticationFailed(let reason)):
            let error = VNCProtocolError.authenticationFailed(reason)
            state = .failed(error)
            return [.reportError(error)]

        // MARK: waitingForServerInit → operational

        case (.waitingForServerInit, .receivedServerInit(let si)):
            serverInit = si
            framebufferWidth = si.framebufferWidth
            framebufferHeight = si.framebufferHeight
            state = .operational

            var encodings = preferredEncodings
            // QEMU names its desktop "QEMU" or "QEMU (<machine>)". It takes
            // keys by their place when the client offers to send them so,
            // and nothing else is offered it, so no other server is changed.
            if si.name == "QEMU" || si.name.hasPrefix("QEMU ("),
               !encodings.contains(.qemuExtendedKeyEvent) {
                encodings.append(.qemuExtendedKeyEvent)
            }
            return [
                .sendSetPixelFormat(preferredPixelFormat),
                .sendSetEncodings(encodings),
                .sendFramebufferUpdateRequest(
                    incremental: false,
                    width: si.framebufferWidth,
                    height: si.framebufferHeight
                ),
            ]

        // MARK: operational

        case (.operational, .receivedFramebufferUpdate(let rects)):
            if let resize = rects.last(where: \.isSuccessfulDesktopResize) {
                framebufferWidth = resize.width
                framebufferHeight = resize.height
            }
            var actions: [ConnectionAction] = [.updateFramebuffer(rects)]
            if framebufferWidth > 0, framebufferHeight > 0 {
                actions.append(.sendFramebufferUpdateRequest(
                    incremental: true,
                    width: framebufferWidth,
                    height: framebufferHeight
                ))
            }
            return actions

        case (.operational, .receivedBell):
            return [.notifyBell]

        case (.operational, .receivedServerCutText(let text)):
            return [.notifyClipboard(text)]

        case (.operational, .receivedEncryptionInfo):
            return [.sendEncryptionResponse]

        case (.operational, .receivedAppleDisplayInfo):
            // Display info is informational; no response action needed.
            return []

        case (.operational, .receivedMediaStreamOffer(let offer)):
            let answer = AppleMediaStreamAnswer(streamID: offer.streamID, accepted: true)
            return [.sendMediaStreamAnswer(answer)]

        // MARK: disconnect (from any state)

        case (_, .userRequestedDisconnect):
            state = .disconnecting
            return [.disconnect]

        case (_, .connectionLost(let error)):
            state = .failed(error)
            return [.reportError(error)]

        // MARK: unexpected events

        default:
            return [.reportError(.unexpectedMessage)]
        }
    }

    // MARK: - Helpers

    /// Transition from idle to connecting (for callers that track
    /// the TCP establishment separately).
    public mutating func beginConnecting() {
        state = .connecting
    }

    // MARK: - Security type selection

    private func selectBestSecurityType(from types: [SecurityType]) -> SecurityType? {
        // A diagnostic override must never downgrade an explicitly encrypted
        // session. Handle this policy before consulting process state.
        if securityPolicy == .requireEncryption {
            return encryptedSecurityType(from: types)
        }

        if let forced = ProcessInfo.processInfo.environment["ROOTSHELL_VNC_SECURITY_TYPE"] {
            let selected: SecurityType? = {
                switch forced.lowercased() {
                case "none": return SecurityType.none
                case "vnc", "vncAuthentication".lowercased(): return .vncAuthentication
                case "apple30", "dh": return .apple30
                case "mac", "macAuthentication".lowercased(), "type33": return .macAuthentication
                case "applesrp", "type36": return .appleSRP
                default:
                    if let raw = UInt8(forced) {
                        return SecurityType(rawValue: raw)
                    }
                    return nil
                }
            }()
            if let selected, types.contains(selected) {
                return selected
            }
        }

        switch securityPolicy {
        case .none:
            return types.contains(.none) ? SecurityType.none : nil
        case .vncAuthentication:
            return types.contains(.vncAuthentication) ? .vncAuthentication : nil
        case .apple30:
            return types.contains(.apple30) ? .apple30 : nil
        case .macAuthentication:
            return types.contains(.macAuthentication) ? .macAuthentication : nil
        case .appleSRP:
            return types.contains(.appleSRP) ? .appleSRP : nil
        case .requireEncryption:
            // Handled before diagnostic overrides above.
            return encryptedSecurityType(from: types)
        case .automatic:
            if requiresAppleSRP {
                // An account sign-in to an Apple server goes by Apple SRP
                // and nothing else. Type 33 takes the server's RSA key
                // without checking it and type 30 is anonymous
                // Diffie-Hellman, so either one hands the password to
                // whoever sits on the path. Without SRP on offer the
                // sign-in fails rather than falling back to them or to
                // anything weaker.
                return types.contains(.appleSRP) ? .appleSRP : nil
            }
            if requiresServerIdentity {
                return identifyingSecurityType(from: types)
            }
            // What encrypts the whole session comes first. RSA-AES is taken
            // ahead of VeNCrypt where a server offers both (wayvnc does): it
            // runs over any byte stream, a tunnel included, so the server is
            // known by the same key whichever way it is reached.
            if let encrypted = SecurityType.rsaAES.first(where: {
                $0.encryptsSession && types.contains($0)
            }) {
                return encrypted
            }
            // TigerVNC commonly offers anonymous TLSVnc alongside VncAuth.
            // NIOSSL cannot negotiate anonymous cipher suites, and what is
            // inside VeNCrypt is only known once it has been chosen, so the
            // interoperable choice is taken when both outer types are
            // present. Servers that offer VeNCrypt alone still get it.
            let offersVNCAuthentication = types.contains(.vncAuthentication)
            if transportSupportsTLS, types.contains(.vencrypt), !offersVNCAuthentication {
                return .vencrypt
            }
            // A sign-in that is encrypted, before one that is not.
            if let protected = SecurityType.rsaAES.first(where: types.contains) {
                return protected
            }
            if offersVNCAuthentication { return .vncAuthentication }
            if types.contains(.vencrypt) { return .vencrypt }
            if types.contains(.none) { return SecurityType.none }
            return nil
        }
    }

    /// The type to use when the server has to present a certificate or key:
    /// RSA-AES in any of its forms, or VeNCrypt, which is then held to TLS.
    private func identifyingSecurityType(from types: [SecurityType]) -> SecurityType? {
        if let encrypted = SecurityType.rsaAES.first(where: {
            $0.encryptsSession && types.contains($0)
        }) {
            return encrypted
        }
        if transportSupportsTLS, types.contains(.vencrypt) { return .vencrypt }
        return SecurityType.rsaAES.first(where: types.contains)
    }

    /// The type to use when nothing unencrypted will do.
    private func encryptedSecurityType(from types: [SecurityType]) -> SecurityType? {
        if let encrypted = SecurityType.rsaAES.first(where: {
            $0.encryptsSession && types.contains($0)
        }) {
            return encrypted
        }
        return types.contains(.vencrypt) ? .vencrypt : nil
    }

    /// Automatic selection skipped Apple types only because no username was set.
    private func requiresUsername(_ types: [SecurityType]) -> Bool {
        securityPolicy == .automatic
            && negotiatedVersion?.isApple == true
            && !hasUsername
            && types.contains { [.apple30, .macAuthentication, .appleSRP].contains($0) }
    }

    /// Automatic selection signs in to an Apple server with an account by
    /// Apple SRP only.
    private var requiresAppleSRP: Bool {
        securityPolicy == .automatic
            && negotiatedVersion?.isApple == true
            && hasUsername
    }

    /// RFB 3.3 does not let the client choose a type, but a server-selected
    /// type still has to satisfy the user's policy before any authentication
    /// or ClientInit bytes are sent.
    private func securityTypeIsAllowed(_ type: SecurityType) -> Bool {
        switch securityPolicy {
        case .requireEncryption:
            return type == .vencrypt || type.encryptsSession
        case .none:
            return type == .none
        case .vncAuthentication:
            return type == .vncAuthentication
        case .apple30:
            return type == .apple30
        case .macAuthentication:
            return type == .macAuthentication
        case .appleSRP:
            return type == .appleSRP
        case .automatic:
            if requiresServerIdentity {
                return type == .vencrypt || SecurityType.rsaAES.contains(type)
            }
            // Automatic selection never takes type 30 or 33 (see
            // selectBestSecurityType), so a server may not impose them
            // either: an RFB 3.3 greeting is no way around SRP-only.
            switch type {
            case .none, .vncAuthentication, .vencrypt, .appleSRP,
                 .ra2, .ra2ne, .ra2_256, .ra2ne_256:
                return true
            default:
                return false
            }
        }
    }

    /// Commit usable framebuffer bounds supplied by a negotiated extension.
    /// Package-scoped so transport implementations can keep request geometry
    /// coherent without adding an extension-specific public event case.
    package mutating func acceptFramebufferGeometry(
        width: UInt16,
        height: UInt16
    ) {
        guard state == .operational, width > 0, height > 0 else { return }
        framebufferWidth = width
        framebufferHeight = height
    }
}
