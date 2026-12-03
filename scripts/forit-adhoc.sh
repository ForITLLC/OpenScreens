#!/bin/bash
# Usage: scripts/forit-adhoc.sh <build number>
#
# ForIT's ad hoc build of the iPhone and iPad app (item 702, FORIT.md): engine
# tests, archive, ad hoc export and checks, for the devices in the profile the
# team prepared. It runs on the Mac mini under Build-Server's Apple launcher
# (route "OpenScreens" ios) and is modelled on ForITLLC/OpenGlasses'
# Scripts/mini-testflight.sh. for-Jamf installs the IPA it leaves; nothing here
# uploads anything.
#
# It registers nothing and changes no credential: no bundle identifier,
# capability, device or profile is made or changed, and nothing is sent to
# App Store Connect. Those are prepared beforehand by their owner (for-iCommon's
# asc_provision.py, profile --type IOS_APP_ADHOC). What it uses:
#   - the profile "OpenScreens ForIT Ad Hoc" for io.forit.openscreens: the file
#     FORIT_ADHOC_PROFILE names, else the one installed copy with that name. It
#     stops unless the profile is ad hoc, for team UUSSWWML2A and this bundle
#     identifier, unexpired, carries the iCloud key-value entitlement, names
#     devices and is bound to the certificate below;
#   - the team's Apple Distribution identity, $CERT_DIR/distribution.{key,der}
#     (default ~/AppleCerts), imported into a throwaway keychain with a random
#     password, first in the search list for the run and deleted on exit, the
#     way mini-testflight.sh signs. The login keychain is not touched.
#
# Steps, each printing "step <name> rc=<rc> <seconds>s" with its log in
# build/forit-adhoc/logs/<name>.log:
#   1. tests:   the engine's protocol tests (swift test, RFBProtocolTests, with
#               the app's package pins), which pin Apple SRP-only account
#               sign-in. A red test stops the run before anything is signed.
#   2. archive: "OpenScreens iOS", Release, generic/platform=iOS, packages
#               resolved only from the committed Package.resolved
#               (-onlyUsePackageVersionsFromResolvedFile), build number
#               <build number>.
#   3. export:  method release-testing (ad hoc), manual signing, the profile above.
#   4. verify:  the IPA's signature, bundle identifier, version, build, embedded
#               profile and entitlements.
#
# Output (all in build/forit-adhoc/):
#   OpenScreens.ipa          the signed ad hoc IPA
#   OpenScreens.ipa.sha256   "<sha256>  OpenScreens.ipa"
#   receipt.json             version, build, bundle id, team, profile UUID and
#                            expiry, device count, certificate SHA-1, source
#                            commit, Xcode version, IPA SHA-256
# Device identifiers, profile bytes and key material are never printed or
# written to the receipt.
#
# Env: CERT_DIR (default ~/AppleCerts), FORIT_ADHOC_PROFILE (a profile file).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export PATH=/opt/homebrew/bin:$PATH:/usr/bin

USAGE="usage: scripts/forit-adhoc.sh <build number>"
[ $# -eq 1 ] || { echo "$USAGE" >&2; exit 2; }
case "$1" in -h | --help) echo "$USAGE"; exit 0 ;; esac
BUILD=$1
[[ $BUILD =~ ^[1-9][0-9]{0,8}$ ]] || { echo "the build number must be a whole number above 0, not '$BUILD'" >&2; exit 2; }

TEAM=UUSSWWML2A
BUNDLE=io.forit.openscreens
PROFILE_NAME="OpenScreens ForIT Ad Hoc"
KVSTORE=com.apple.developer.ubiquity-kvstore-identifier
CERT_DIR=${CERT_DIR:-$HOME/AppleCerts}
PROFILES_DIRS=("$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
  "$HOME/Library/MobileDevice/Provisioning Profiles")
OUT=build/forit-adhoc
LOGS=$OUT/logs
WORK=$OUT/work
ARCHIVE=$WORK/OpenScreens.xcarchive
PINS=OpenScreens.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved
KC=$PWD/build/forit-adhoc-signing-$$.keychain-db
KCPW="" KC_MADE=""

# The build must be of committed source: the receipt names the commit.
SOURCE_COMMIT=$(git rev-parse HEAD 2> /dev/null) || { echo "not a git checkout" >&2; exit 1; }
if [ -n "$(git status --porcelain --untracked-files=no 2> /dev/null)" ]; then
  echo "the checkout has uncommitted changes to tracked files; build from a clean commit" >&2
  git status --short --untracked-files=no >&2
  exit 1
fi

rm -rf "$OUT" && mkdir -p "$LOGS" "$WORK" || exit 1
echo "OpenScreens ad hoc build $BUILD from $SOURCE_COMMIT, logs in $LOGS"

step() {  # step <name> <cmd...>: prints "step <name> rc=<rc> <seconds>s", log in $LOGS
  local name=$1 start rc
  shift
  start=$(date +%s)
  "$@" > "$LOGS/$name.log" 2>&1
  rc=$?
  echo "step $name rc=$rc $(( $(date +%s) - start ))s"
  [ $rc -eq 0 ] || { tail -25 "$LOGS/$name.log"; exit $rc; }
}

keychain_first() {  # unlock $KC and put it first in the user search list; other jobs on the Mini rewrite that list
  local rest
  security unlock-keychain -p "$KCPW" "$KC" || return 1
  rest=$(security list-keychains -d user | tr -d '"' | grep -v -F "$KC")
  # shellcheck disable=SC2086
  security list-keychains -d user -s "$KC" $rest
}

cleanup() {
  local rest
  if [ -n "$KC_MADE" ]; then
    rest=$(security list-keychains -d user | tr -d '"' | grep -v -F "$KC")
    # shellcheck disable=SC2086
    security list-keychains -d user -s $rest
    security delete-keychain "$KC" 2> /dev/null
  fi
  rm -rf "$WORK/verify"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# signing_retry <cmd...>: $KC first in the search list before each try. -exportArchive has no keychain option and
# another job can reorder the list mid-run, so only errSecInternalComponent is retried, up to 3 tries.
signing_retry() {
  local try rc=1 log
  log=$(mktemp)
  for try in 1 2 3; do
    keychain_first
    "$@" > "$log" 2>&1
    rc=$?
    cat "$log"
    if [ $rc -eq 0 ] || ! grep -q errSecInternalComponent "$log"; then break; fi
    echo "signing try $try of 3: errSecInternalComponent"
  done
  rm -f "$log"
  return $rc
}

profile_plist() {  # profile_plist <file>: the profile's decoded plist on stdout
  security cms -D -i "$1" 2> /dev/null
}

# check_profile <file>: prints "<uuid> <expiry> <device count>" when the file is the ad hoc profile this build needs,
# bound to certificate $CERT; otherwise prints why not to stderr and fails.
check_profile() {
  profile_plist "$1" | python3 -I -c '
import datetime, hashlib, plistlib, sys
team, bundle, name, cert, kvstore = sys.argv[1:6]
try:
    p = plistlib.loads(sys.stdin.buffer.read())
except Exception as e:
    sys.exit(f"not a readable provisioning profile ({e})")
ent = p.get("Entitlements", {})
why = []
got_name, app_id = p.get("Name"), ent.get("application-identifier")
if got_name != name: why.append("its name is %r" % (got_name,))
if team not in p.get("TeamIdentifier", []): why.append("it is not for team " + team)
if app_id != team + "." + bundle:
    why.append("it is for %r, not %s.%s" % (app_id, team, bundle))
if ent.get("get-task-allow"): why.append("it is a development profile (get-task-allow)")
if p.get("ProvisionsAllDevices"): why.append("it is an enterprise profile, not ad hoc")
devices = p.get("ProvisionedDevices") or []
if not devices: why.append("it names no devices, so it is not ad hoc")
if kvstore not in ent: why.append("it lacks the iCloud key-value entitlement " + kvstore)
exp = p.get("ExpirationDate")
now = datetime.datetime.now(datetime.timezone.utc)
if not exp or exp.replace(tzinfo=datetime.timezone.utc) <= now + datetime.timedelta(days=1):
    why.append("it expires %s" % (exp,))
certs = [hashlib.sha1(c).hexdigest().upper() for c in p.get("DeveloperCertificates", [])]
if cert not in certs: why.append("it is not bound to the distribution certificate in CERT_DIR")
if why:
    sys.exit("; ".join(why))
print(p["UUID"], exp.strftime("%Y-%m-%dT%H:%M:%SZ"), len(devices))
' "$TEAM" "$BUNDLE" "$PROFILE_NAME" "$CERT" "$KVSTORE"
}

# --- before anything runs: what the run needs is here -------------------------------------------------------------
for f in "$CERT_DIR/distribution.der" "$CERT_DIR/distribution.key"; do
  [ -r "$f" ] || { echo "missing $f, the team's Apple Distribution identity" >&2; exit 1; }
done
for tool in xcodebuild swift security codesign plutil ditto shasum python3 openssl; do
  command -v "$tool" > /dev/null || { echo "no $tool on PATH" >&2; exit 1; }
done
CERT=$(openssl x509 -inform der -in "$CERT_DIR/distribution.der" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
[ -n "$CERT" ] || { echo "could not read $CERT_DIR/distribution.der" >&2; exit 1; }
[ -r "$PINS" ] || { echo "no $PINS: the archive resolves packages only from it" >&2; exit 1; }
PINS_SHA256=$(shasum -a 256 "$PINS" | cut -d' ' -f1)
echo "certificate $CERT"

# The profile: the file named, else the one installed copy with that name. Nothing is made or fetched here.
PROFILE_FILE=""
if [ -n "${FORIT_ADHOC_PROFILE:-}" ]; then
  [ -r "$FORIT_ADHOC_PROFILE" ] || { echo "FORIT_ADHOC_PROFILE names no readable file" >&2; exit 1; }
  PROFILE_FILE=$FORIT_ADHOC_PROFILE
else
  for dir in "${PROFILES_DIRS[@]}"; do
    for f in "$dir"/*.mobileprovision; do
      [ -e "$f" ] || continue
      [ "$(profile_plist "$f" | plutil -extract Name raw -o - - 2> /dev/null)" = "$PROFILE_NAME" ] || continue
      if check_profile "$f" > /dev/null 2>&1; then
        [ -z "$PROFILE_FILE" ] || [ "$(basename "$f")" = "$(basename "$PROFILE_FILE")" ] ||
          { echo "more than one usable '$PROFILE_NAME' is installed ($PROFILE_FILE, $f); keep one" >&2; exit 1; }
        PROFILE_FILE=$f
      fi
    done
  done
  [ -n "$PROFILE_FILE" ] || {
    echo "no usable '$PROFILE_NAME' profile is installed and FORIT_ADHOC_PROFILE is not set." >&2
    echo "The profile is prepared by its owner (for-iCommon's asc_provision.py profile --type IOS_APP_ADHOC); this script makes none." >&2
    exit 1
  }
fi
PROFILE_INFO=$(check_profile "$PROFILE_FILE") || { echo "'$PROFILE_FILE' cannot sign this build: see above" >&2; exit 1; }
read -r PROFILE_UUID PROFILE_EXPIRES DEVICE_COUNT <<< "$PROFILE_INFO"
echo "profile $PROFILE_UUID ($PROFILE_NAME), $DEVICE_COUNT devices, expires $PROFILE_EXPIRES"

# Xcode finds the profile by the name Config/Signing.xcconfig gives, among the installed ones. Every installed copy
# with that name has to be this one, or the archive might take another; none is removed here.
grep -q -F "PROVISIONING_PROFILE_SPECIFIER[config=Release][sdk=iphoneos*] = $PROFILE_NAME" Config/Signing.xcconfig ||
  { echo "Config/Signing.xcconfig does not name '$PROFILE_NAME'" >&2; exit 1; }
INSTALLED=""
for dir in "${PROFILES_DIRS[@]}"; do
  for f in "$dir"/*.mobileprovision; do
    [ -e "$f" ] || continue
    [ "$(profile_plist "$f" | plutil -extract Name raw -o - - 2> /dev/null)" = "$PROFILE_NAME" ] || continue
    uuid=$(profile_plist "$f" | plutil -extract UUID raw -o - - 2> /dev/null)
    [ "$uuid" = "$PROFILE_UUID" ] ||
      { echo "another '$PROFILE_NAME' ($uuid) is installed at $f; remove it or install only $PROFILE_UUID" >&2; exit 1; }
    INSTALLED=1
  done
done
if [ -z "$INSTALLED" ]; then
  mkdir -p "${PROFILES_DIRS[0]}" && cp "$PROFILE_FILE" "${PROFILES_DIRS[0]}/$PROFILE_UUID.mobileprovision" || exit 1
  echo "installed $PROFILE_UUID for Xcode"
fi

# --- 1. tests (a red test stops the run before anything is signed) -------------------------------------------------
# The engine's packages are held to the app's pins as well (Vendor/*/Package.resolved is git-ignored local state).
cp "$PINS" Vendor/rootshell-vnc/Package.resolved || exit 1
step tests swift test --package-path Vendor/rootshell-vnc --scratch-path "$WORK/engine-tests" \
  --force-resolved-versions --filter RFBProtocolTests
grep -E 'Executed [0-9]+ test|Test run with' "$LOGS/tests.log" | tail -2 | sed 's/^/  /'

# --- 2. keychain and archive ---------------------------------------------------------------------------------------
make_keychain() {
  KCPW=$(openssl rand -hex 24)
  security create-keychain -p "$KCPW" "$KC" || return 1
  KC_MADE=1
  security set-keychain-settings -lut 3600 "$KC" &&
    security unlock-keychain -p "$KCPW" "$KC" &&
    security import "$CERT_DIR/distribution.key" -k "$KC" -t priv -T /usr/bin/codesign -T /usr/bin/security &&
    security import "$CERT_DIR/distribution.der" -k "$KC" -t cert &&
    security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KCPW" "$KC" > /dev/null &&
    keychain_first &&
    security find-identity -v -p codesigning "$KC" | grep -F "$CERT"
}
step keychain make_keychain

archive() {
  rm -rf "$ARCHIVE"
  nice -n 10 xcodebuild -project OpenScreens.xcodeproj -scheme "OpenScreens iOS" -configuration Release \
    -sdk iphoneos -destination generic/platform=iOS -derivedDataPath "$WORK/dd-iphoneos" \
    -clonedSourcePackagesDirPath "$WORK/spm" -onlyUsePackageVersionsFromResolvedFile -scmProvider system \
    -archivePath "$ARCHIVE" \
    DEVELOPMENT_TEAM=$TEAM CURRENT_PROJECT_VERSION="$BUILD" \
    CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="$CERT" OTHER_CODE_SIGN_FLAGS="--keychain $KC" \
    archive
}
step archive signing_retry archive

# --- 3. ad hoc export ----------------------------------------------------------------------------------------------
cat > "$WORK/ExportOptions.plist" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key><string>release-testing</string>
  <key>destination</key><string>export</string>
  <key>teamID</key><string>$TEAM</string>
  <key>signingStyle</key><string>manual</string>
  <key>signingCertificate</key><string>$CERT</string>
  <key>provisioningProfiles</key>
  <dict>
    <key>$BUNDLE</key><string>$PROFILE_UUID</string>
  </dict>
  <key>thinning</key><string>&lt;none&gt;</string>
  <key>stripSwiftSymbols</key><true/>
</dict>
</plist>
PLIST
step export signing_retry xcodebuild -exportArchive -archivePath "$ARCHIVE" \
  -exportOptionsPlist "$WORK/ExportOptions.plist" -exportPath "$WORK/export"

# --- 4. checks, then the artefacts ---------------------------------------------------------------------------------
VERSION=""
verify_ipa() {
  local ipa="" f app got ent root=$WORK/verify
  for f in "$WORK"/export/*.ipa; do [ -f "$f" ] && { [ -z "$ipa" ] || { echo "FAIL more than one IPA"; return 1; }; ipa=$f; }; done
  [ -n "$ipa" ] || { echo "FAIL no .ipa in $WORK/export"; return 1; }
  rm -rf "$root" && ditto -x -k "$ipa" "$root" || return 1
  app=$root/Payload/OpenScreens.app
  [ -d "$app" ] || { echo "FAIL no OpenScreens.app in $ipa"; return 1; }
  codesign --verify --deep --strict --verbose=2 "$app" || return 1
  got=$(plutil -extract CFBundleIdentifier raw -o - "$app/Info.plist")
  [ "$got" = "$BUNDLE" ] || { echo "FAIL the bundle identifier is $got, not $BUNDLE"; return 1; }
  got=$(plutil -extract CFBundleDisplayName raw -o - "$app/Info.plist")
  [ "$got" = "OpenScreens" ] || { echo "FAIL the display name is $got, not OpenScreens"; return 1; }
  got=$(plutil -extract CFBundleVersion raw -o - "$app/Info.plist")
  [ "$got" = "$BUILD" ] || { echo "FAIL CFBundleVersion is $got, not $BUILD"; return 1; }
  VERSION=$(plutil -extract CFBundleShortVersionString raw -o - "$app/Info.plist")
  [ -n "$VERSION" ] || { echo "FAIL no CFBundleShortVersionString"; return 1; }
  got=$(profile_plist "$app/embedded.mobileprovision" | plutil -extract UUID raw -o - - 2> /dev/null)
  [ "$got" = "$PROFILE_UUID" ] || { echo "FAIL the app embeds profile ${got:-none}, not $PROFILE_UUID"; return 1; }
  ent=$(codesign -d --entitlements - --xml "$app" 2> /dev/null)
  got=$(plutil -extract application-identifier raw -o - - <<< "$ent" 2> /dev/null)
  [ "$got" = "$TEAM.$BUNDLE" ] || { echo "FAIL application-identifier is ${got:-missing}"; return 1; }
  got=$(plutil -extract get-task-allow raw -o - - <<< "$ent" 2> /dev/null)
  [ "$got" != true ] || { echo "FAIL the app is signed with get-task-allow (a development signature)"; return 1; }
  got=$(plutil -extract "$KVSTORE" raw -o - - <<< "$ent" 2> /dev/null)
  [ "$got" = "$TEAM.$BUNDLE" ] || { echo "FAIL $KVSTORE is ${got:-missing}, not $TEAM.$BUNDLE"; return 1; }
  got=$(codesign -dvv "$app" 2>&1 | sed -n 's/^Authority=//p' | head -1)
  case "$got" in "Apple Distribution:"*) ;; *) echo "FAIL signed by '$got', not an Apple Distribution identity"; return 1 ;; esac
  cp "$ipa" "$OUT/OpenScreens.ipa" || return 1
  echo "ok $BUNDLE $VERSION ($BUILD) profile $PROFILE_UUID"
}
step verify verify_ipa
grep -E '^ok ' "$LOGS/verify.log" | sed 's/^/  /'
VERSION=$(sed -n 's/^ok [^ ]* \([^ ]*\) (.*/\1/p' "$LOGS/verify.log" | tail -1)

(cd "$OUT" && shasum -a 256 OpenScreens.ipa > OpenScreens.ipa.sha256) || exit 1
IPA_SHA256=$(cut -d' ' -f1 "$OUT/OpenScreens.ipa.sha256")
XCODE=$(xcodebuild -version | tr '\n' ' ' | sed 's/ *$//')
python3 -I - "$OUT/receipt.json" << PY || exit 1
import json, sys
receipt = {
    "app": "OpenScreens",
    "bundle_id": "$BUNDLE",
    "version": "$VERSION",
    "build": "$BUILD",
    "team": "$TEAM",
    "distribution": "ad hoc (release-testing)",
    "profile_name": "$PROFILE_NAME",
    "profile_uuid": "$PROFILE_UUID",
    "profile_expires": "$PROFILE_EXPIRES",
    "profile_device_count": $DEVICE_COUNT,
    "certificate_sha1": "$CERT",
    "source_repo": "ForITLLC/OpenScreens",
    "source_commit": "$SOURCE_COMMIT",
    "packages": "$PINS (-onlyUsePackageVersionsFromResolvedFile)",
    "packages_sha256": "$PINS_SHA256",
    "xcode": "$XCODE",
    "ipa": "OpenScreens.ipa",
    "ipa_sha256": "$IPA_SHA256",
    "uploaded": False,
}
with open(sys.argv[1], "w") as f:
    json.dump(receipt, f, indent=2)
    f.write("\n")
PY
rm -rf "$WORK"
echo "done OpenScreens $VERSION ($BUILD): $OUT/OpenScreens.ipa sha256 $IPA_SHA256"
