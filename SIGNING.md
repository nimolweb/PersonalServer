# Installer signing preparation — not executed

Credentials are not available or authorized. Do not commit private keys, certificate passwords, API keys or signing profiles. Do not submit builds to signing/notary services in this phase.

## Windows

Obtain an authorized trusted Authenticode signing certificate/service and timestamp endpoint. In a controlled Windows SDK environment, sign the application's executable before building portable ZIP and Inno Setup; preserve third-party vendor signatures. Sign the final Setup.exe after compilation. Example placeholders (replace with authorized certificate thumbprint and timestamp URL):

    signtool sign /sha1 CERT_THUMBPRINT /fd SHA256 /tr TIMESTAMP_URL /td SHA256 PersonalServer.exe
    signtool sign /sha1 CERT_THUMBPRINT /fd SHA256 /tr TIMESTAMP_URL /td SHA256 PersonalServer-v1.0.0-Windows-x64-Setup.exe
    signtool verify /pa /v PersonalServer.exe
    signtool verify /pa /v PersonalServer-v1.0.0-Windows-x64-Setup.exe

Verify certificate chain, timestamp, publisher and normal-user install/uninstall. Consult https://learn.microsoft.com/en-us/windows/win32/seccrypto/using-signtool-to-sign-a-file .

## macOS

Obtain an authorized Developer ID Application identity, Apple Developer team and securely configured notarytool keychain profile. Sign nested code inside-out using the correct identity, hardened runtime and only necessary reviewed entitlements; use PyInstaller's supported signing integration. Verify the .app with codesign --verify --deep --strict --verbose=2; create the DMG; sign it with the Developer ID identity where applicable. After separate authorization submit the final DMG using xcrun notarytool submit PATH_TO_DMG --keychain-profile PROFILE --wait. Inspect the result and log; only on Accepted run xcrun stapler staple PATH_TO_DMG and xcrun stapler validate PATH_TO_DMG. Verify the app with spctl --assess --type execute --verbose=4 PATH_TO_APP on a normal Mac. Do not disable Gatekeeper. See https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution and https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac/ .

## Final gate

Rebuild archive(s) after signing, recalculate all hashes, regenerate manifests and independently verify signed artifacts. Execute acceptance tests on the final signed files. Linux detached package signing requires a separately approved trusted key and distribution policy. No publication until owner approval.
