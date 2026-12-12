# Supply-chain review

## Version selection

The three *.lock.txt files pin Python runtime, platform-specific and build/test/audit dependencies from the successful RC1 job logs (48936141970, 48936141975, 48936141973). Where Linux/Windows inherited older platformdirs or tool versions, the common pinned versions follow the RC1 macOS or clean CI environment; this is a deliberate version alignment, requiring fresh tests. Keep the original range requirements as intent, not the build install inputs.

GitHub Actions now use the immutable commit SHAs observed in the successful RC1 logs. These revisions still need periodic upstream review; old action runner warnings are not proof of a security issue. Source ZIP creation fixes timestamps, order and modes and checks repeatability on the same Python/zlib checkout. Native binaries are not claimed bit-reproducible: PyInstaller, CPython patch releases, runner images, toolchains, OS libraries, Homebrew OpenSSL, source build isolation and installer timestamps still vary. Exact wheel/sdist hashes and isolated build dependency locks are not yet established.

## Evidence and audit

packaging/inventory.py checks active lock versions against installed metadata, verifies active dependency relationships, emits CycloneDX 1.6 JSON, license declarations, available notice files and an exact audit input. CI runs pip-audit against that list, not just loose direct ranges. Evidence artifacts are separate from installer packages. Runtime and tool scope are marked. Linux dpkg inventory records the OS environment. Missing license evidence is flagged rather than guessed. This is a Python build-environment SBOM, not a complete analysis of bundled native components. Inspect the final frozen package and reconcile the Python SBOM with actual bundled packages, OpenSSL, CPython, GTK/WebKit, WebView2, pyobjc, Inno Setup and their notices; record upstream source/build identifiers and applicable redistribution terms. No legal clearance is claimed.

Do not assign the application a public distribution license without the owner's decision. There is no standalone project license. Do not publish. Third-party licenses remain applicable independently. Before release, review missing/dual/copyleft/exception notices, inclusion in installers and any redistribution obligations, sign off the exact artifacts, and retain evidence outside the temporary 14-day CI artifact window.

The inventory gate identified pip as a transitive requirement of pip-api. It is now pinned to 26.3 (observed in the RC1 logs); the CacheControl filecache extra is explicit. These checks deliberately fail on unpinned active dependencies rather than silently excluding them.
