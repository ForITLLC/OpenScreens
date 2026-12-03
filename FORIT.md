# ForIT's OpenScreens branch

`forit/testflight` is ForIT's build of OpenScreens for the iPhone and iPad (ForIT item 702). It starts from upstream v1.5.2 (`a394dcb5b34cdb6a8dee5ad4f5c7e2958dcf67cc`), which ForIT reviewed before signing anything. `main` and the tags stay exactly as upstream has them. The branch name dates from an earlier TestFlight plan. The build is now ad hoc, and for-Jamf installs it on ForIT's own devices.

## What this branch changes

- **Apple SRP only for account sign-in (review finding F1).** In v1.5.2, when the security setting is automatic and a user name is set, the app chose type 33 (an RSA key accepted without a check) and then type 30 (anonymous Diffie-Hellman) ahead of Apple SRP. Either one gives the Mac password to an active attacker on the path. Here an account sign-in to an Apple server uses SRP or stops with an error that says why, without asking for the password again. Automatic mode also refuses type 30 and 33 when an RFB 3.3 server imposes them. A computer set to one of those types by hand still gets it. Tests: `ConnectionStateMachineTests` in `Vendor/rootshell-vnc/Tests/RFBProtocolTests`.
- **Signing.** `Config/Signing.xcconfig` is committed, though upstream ignores it. It holds team `UUSSWWML2A`, bundle identifier `io.forit.openscreens`, and manual signing with the profile "OpenScreens ForIT Ad Hoc" for Release device builds. The name, icon, display name and LICENSE are upstream's.
- **Package pins (finding F2).** `OpenScreens.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved` is OpenScreensKit's resolved file. The build archives with `-onlyUsePackageVersionsFromResolvedFile`, so it uses exactly these versions or fails.
- **Export compliance.** `ITSAppUsesNonExemptEncryption` is `true`. The app uses standard encryption beyond what iOS provides: TLS through BoringSSL (swift-nio-ssl) for VeNCrypt and RDP, SSH (swift-nio-ssh) for tunnels, RSA-AES, and ChaCha20-Poly1305 for Apple sessions. All of it protects the user's own remote-desktop and SSH connections, and none of it is proprietary. Ad hoc distribution never goes through App Store Connect, so Apple never asks the question. If this build is ever uploaded, ForIT's answer is: yes, it uses encryption; only standard algorithms; no proprietary encryption.
- **Build.** `scripts/forit-adhoc.sh <build number>` runs the engine's protocol tests, then archives, exports ad hoc (`release-testing`) and checks the IPA. It writes `build/forit-adhoc/OpenScreens.ipa`, `OpenScreens.ipa.sha256` and `receipt.json`. It registers nothing, changes no credentials and uploads nothing. The bundle identifier, the iCloud capability, the devices and the profile are prepared beforehand by their owner. Build-Server runs the script on the Mac mini (apps.json route "OpenScreens", `ios`).

## Known limits

- SRP-only applies when the server identifies itself as Apple's. If someone on the path claims to be a non-Apple VNC server, they can still offer plain VNC authentication. That sends a DES challenge response for the first eight characters of the password, which can be cracked offline. ForIT reaches its Macs over Tailscale only, and the Mac refuses anonymous Diffie-Hellman (Jamf). Those two layers cover this case.
- The engine's `ROOTSHELL_VNC_SECURITY_TYPE` diagnostic variable can still force a type. iOS apps cannot have it set outside Xcode.

## Moving to a new upstream tag

1. `git fetch https://github.com/burakgon/OpenScreens.git --tags`, then review the new tag the same way v1.5.2 was reviewed. Record the review on item 702 or its successor.
2. `git rebase --onto <new tag> a394dcb5b34cdb6a8dee5ad4f5c7e2958dcf67cc forit/testflight` on a new branch, and open a PR into a `forit/testflight` that has been reset to the tag.
3. Copy `Packages/OpenScreensKit/Package.resolved` to the Xcode project's `Package.resolved` again, and check that upstream did not reorder security type selection again (the F1 tests fail if it did).
4. Update the base commit above, then hand the new head to for-Support for its security receipt and to Build-Server for the route pin.
