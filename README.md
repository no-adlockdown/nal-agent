# nal-agent v0.3.0

The agent verifies signed policy envelopes, deploys Windows execution policy, reconciles managed NTFS grants and forwards broker approvals and telemetry over mTLS. `nal-recover.exe` can apply the signed emergency policy while both NAL services are stopped.

## Build

Install the pinned Rust toolchain, protoc, cargo-xwin and the x64 MSVC SDK.

```sh
cargo test --locked
export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS='-C target-feature=+crt-static'
cargo xwin build --release --locked --target x86_64-pc-windows-msvc
llvm-readobj --coff-imports target/x86_64-pc-windows-msvc/release/{nal-agent,nal-recover}.exe
```

## Lab installation

Install both executables and nal-broker.exe under `C:\Program Files\NAL`. Provision an installer-controlled parent `C:\ProgramData\NAL`, the gateway CA PEM, and the raw 32-byte Ed25519 trust root. Install NalBroker with its enrolled host ID, group and generation. From a LocalSystem shell, enroll a fresh agent with a short-lived bootstrap token in `NAL_BOOTSTRAP_TOKEN`. Keep the existing state directory when upgrading.

```powershell
$agent = 'C:\Program Files\NAL\nal-agent.exe'
$recover = 'C:\Program Files\NAL\nal-recover.exe'
& $agent enroll --server https://192.0.2.11:8443 --ca C:\ProgramData\NAL\ca.pem --root C:\ProgramData\NAL\root.pub
Remove-Item Env:\NAL_BOOTSTRAP_TOKEN
& $agent configure-v2 --generation 1 --build-profile $env:NAL_BUILD_PROFILE
New-Service -Name NalAgent -BinaryPathName ('"{0}" service' -f $agent) -StartupType Automatic
Start-Service NalAgent
```

Set `NAL_BUILD_PROFILE` to the exact profile in the publisher's inventory for this Windows build. On a dedicated machine where NAL already owns the local AppLocker collections, add `--adopt-local-gpo` to `configure-v2` to inventory those rules before the first v2 transition. Review the rules before transferring ownership. A local/effective GPO mismatch blocks adoption. Keep AppIDSvc enabled. The Windows 10 file fallback uses a provisioned Microsoft RefreshPolicy.exe in the protected state directory.

The default state directory is `C:\ProgramData\NAL\state`. Place the original signed recovery-manifest envelope, blob-referenced XML and normal/emergency compiled .cip files under `state\artifacts\<lowercase-sha256>`. Use the digest of each file's exact bytes as its filename, without an extension. If supplied, the emergency source XML is also verified. A manifestless Audit publication uses the server's signed 32-byte zero digest and compiles the signed normal XML with ConfigCI. The v2 verifier requires a 32-byte digest. A v1 agent remains compatible with the small legacy audit bundle before the durable v2 transition.

SCM starts NalAgent with recovery delays of 5, 15 and 30 seconds. The service checks NalBroker and queues restart outcomes for telemetry. Service startup registers and checks the 15-minute SYSTEM task `\NAL\BootHealthGuard`. Its health action starts stopped services. Under a custom installation pass the same absolute `--state` value when configuring, running and recovering.

## Managed roots

Before publishing ACL grants, register each fixed-volume NTFS root as SYSTEM with the agent stopped. The root ID, path, volume and file ID must agree with the signed inventory. Registration records the original security descriptor, adds the permanent inheritable OWNER RIGHTS baseline and records the creation time. The directory must already use automatic DACL inheritance.

```powershell
& $agent register-root --root-id team --path 'D:\Team' --controlled
```

`--controlled` attests that other security writers are excluded and that untrusted users cannot move objects across the registered boundary or create external links. Set `--strict` only for roots meeting strict coverage. Trees where users create children use managed-only coverage. Protected descendants and unresolved identities are reported separately. Journal recovery compares the current pinned object's identity and DACL against the prepared old and desired images. Expiration recomposes the remaining grants. An interactive logon token for the trustee permits fresh access probes and a held-handle read across revocation. The status counts describe those observations. Missing sessions are counted as unobserved.

Signed local Administrators enforcement requires a prior Audit inventory and a current retained member listed among the recovery principals. Membership readback reports the resulting group and marks new logon as pending.

## Independent recovery

Run from a LocalSystem console with SYSTEM explicitly authorized by the signed recovery manifest. Target the enrolled protected state directory. The executable checks the normal bundle floor, the signed manifest, both compiled binary digests and the build profile. A bundle armed by v0.2.2 can expire before its recovery manifest. Recovery requires the manifest, the protected arm record, valid signing certificates, and the hash-addressed normal and emergency XML and CIP files for the host profile. After upgrading a host with a pre-v0.2.2 kit, publish and synchronize a newly signed kit with an arm nonce before relying on offline recovery.

The recovery executable restores Audit AppLocker through the native local GPO adapter, installs the emergency policies, checks readback and records the recovery version in SQLite.

```powershell
Stop-Service NalAgent,NalBroker
& $recover
# Offline media can supply --manifest X:\kit\manifest.bin --artifacts-dir X:\kit\artifacts
# After reboot, stop both services before running this independent readback.
& $recover --verify
```

The published replacement after recovery must exceed the reserved emergency version. Preserve the database and kit through reboot. Verify effective policy, standard-user logon and application launches on each lab OS.
