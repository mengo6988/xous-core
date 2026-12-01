# Passkey in a jail

A FIDO2 passkey that runs as a Xous process on a Baochip Dabao board, plus a hostile app on the same chip that tries to steal its keys. Built for the CrossBar Dabao hackathon, December 2026.

Status: everything below builds, and the host tests pass. Nothing has run on a board yet. Every board behaviour in this file is what the code is written to do, not something we have observed. [TODO after board run: replace "expected" with what happened, and link the video.]

## What it does

- `apps-dabao/passkey` is a CTAP2 authenticator over USB HID, cut down from vault2's OpenSK code. It makes non-discoverable credentials only: the credential ID carries the wrapped private key, so the board only has to persist the CTAP master keys and `CRED_RANDOM_SECRET`. Those live in keystore app-key slots 128, 129 and 130 (absolute RRAM slots 512 to 514). Before it signs, the passkey waits up to 30 s for a touch on a captouch pad (BIO pin 1). The plan is to register and log in on webauthn.io with it.
- `apps-dabao/hostile-plugin` is a detached app that plays a third-party app installed after the passkey. It tries three ways to get the passkey's master keys:
  1. Read the passkey's key buffer at its virtual address. Expected: the page is unmapped in the plugin's page table, so the kernel prints `PROGRAM HALT: CPU Exception on PID n` and kills the plugin.
  2. `map_memory` the passkey's physical page. Expected: the kernel refuses with `MemoryInUse`, because the page already belongs to the passkey.
  3. Ask the keystore for the passkey's app-key slots. On stock `dev` this works, because the Dabao keystore never checks who is asking. With our keystore patch it gets `AccessDenied`.
- `services/keystore` (commit d72df459) locks each app-key slot to the first PID that reads or writes it after boot. This is trust-on-first-use: it works because the passkey starts at boot and touches its slots before any detached app loads. A product would bind slots to app signing keys instead. Upstream issue and PR: [TODO: links once posted].
- `baremetal` gets a `keyleak` command. It runs the same attack on the same board with no MMU: one function fills a buffer from the TRNG and logs its address, a second function reads that address and prints the same 32 bytes.

## How to build and run

All commands run from the repo root. The details and macOS quirks are in the build notes below.

1. Install the toolchain: `cargo xtask install-toolkit` ([Toolchain](#toolchain)).
2. Build the demo image: `cargo xtask dabao passkey hostile-plugin --app-feature passkey/demo-log` ([Passkey demo image](#passkey-demo-image)).
3. Hold `PROG`, plug in the board, and copy `loader.uf2`, `xous.uf2` and `apps.uf2` from `target/riscv32imac-unknown-xous-elf/release/` to the drive it mounts.
4. Open the USB serial console. The plugin waits 4 s after boot, then prints its `[ATTACK n]` lines.
5. Register and log in on webauthn.io, touching the pad (BIO pin 1) when the serial log says `user presence: touch the pad`. [TODO after board run: confirm the browser and settings that worked.]
6. For the stock-keystore comparison, build on a throwaway branch after `git revert d72df459` and flash only the new `xous.uf2`.
7. For the flat-memory comparison, `cargo xtask bao1x-baremetal-dabao`, flash `baremetal.uf2`, type `keyleak`. Re-flash the three Xous files to go back.

Host tests, no board needed:

```sh
cargo test -p passkey --features hosted                                     # 7 CTAP tests
rustc --edition 2021 --test services/keystore/src/slot_lock.rs -o /tmp/slot_lock_test && /tmp/slot_lock_test   # 4 slot-lock tests
```

## What is new and what we brought in

Brought in, unchanged unless noted:

- xous-core itself, `dev` at 96ea0219: kernel, `usb-bao1x`, keystore, the build system and the rest of the OS.
- vault2's CTAP code (`apps-baosec/vault2/src/ctap`, `src/api`, `src/env`), which is Google's OpenSK adapted for Xous. Commit 8d5bd30d copies those sources verbatim into `apps-dabao/passkey`, so `git diff 8d5bd30d passkey-jail -- apps-dabao/passkey` shows exactly what we changed.
- vault2's `cbor` and `crypto` libraries (OpenSK), used as path dependencies. We added a `board-dabao` feature to `crypto` (commit 003d0735, 6 lines added, 2 removed).
- `bio_lib::captouch` from `libs/bio-lib`, the driver behind dabao-console's `touch` command. The passkey calls it unchanged.

New in this branch:

- The cut-down passkey: CTAP1/U2F, vendor HID commands, TOTP, credential management, large blobs, authenticatorConfig, vendor upgrade, PDDB and `persistent_store` removed. Against the vault2 copy that is 954 lines added and 9,210 removed over 31 files. New files: `src/main.rs`, `src/env/hosted.rs`, `src/store.rs`, `src/api/app_keys.rs`, `tests/ctap.rs`. `src/env/xous.rs` is mostly rewritten: app-key storage through the keystore, captouch presence, and the `demo-log` address publishing.
- `apps-dabao/hostile-plugin` and `libs/passkey-demo-api` (shared slot numbers and log labels).
- The keystore slot lock: `services/keystore/src/slot_lock.rs` and 22 lines in `main.rs` and `platform/baosec/server.rs`.
- `baremetal/src/platform/bao1x/key_leak.rs` and the `keyleak` REPL command.
- This README.

Outside `apps-dabao/passkey` the branch adds 378 lines and removes 3 (`git diff --shortstat origin/dev passkey-jail -- apps-dabao/hostile-plugin libs/passkey-demo-api baremetal services/keystore apps-baosec`).

## License

We use xous-core's license. The repo's `LICENSE` is Apache License 2.0, and `LICENSES/Apache-2.0.txt` links to it. xous-core's `CONTRIBUTING.md` takes contributions on an inbound=outbound basis under that license, so our new code is Apache-2.0 too. `apps-dabao/passkey/Cargo.toml` says `license = "Apache-2.0"`.

The OpenSK-derived files keep their original headers, a Google LLC copyright (years 2019 to 2022) and "Licensed under the Apache License, Version 2.0". 25 of the 31 `.rs` files in `apps-dabao/passkey/src` carry that header, for example `src/ctap/mod.rs`. The other six are vault2 glue (`src/env/xous.rs`, `src/api/attestation_store.rs`) or new files, and fall under the repo's Apache-2.0 `LICENSE`. vault2's `cbor` and `crypto` crates declare `license = "Apache-2.0"` and carry the same Google LLC headers.

Some xous-core crates set their own license in `Cargo.toml`. The kernel, `xous-rs`, `xous-ipc`, `utralib`, the `api/xous-api-*` crates and their services are `MIT OR Apache-2.0`. The `curve25519-dalek` and `ed25519-dalek` copies under `loader/` and `bao1x-boot/` are BSD-3-Clause, and `imports/riscv-0.5.6` is ISC. The branch does not change any of those.

# Build notes

Branch `passkey-jail`, forked from `dev` at 96ea0219. Tested on an Apple Silicon Mac (arm64, macOS), Rust 1.98.1.

## Toolchain

Run every `cargo xtask` command from the repo root. The alias lives in `.cargo/config.toml` and xtask uses relative paths, so it fails from any other directory with `error: no such command: xtask`.

```sh
cargo xtask install-toolkit
```

This downloads the `riscv32imac-unknown-xous-elf` toolchain (1.98.1.2) into the stable rustup toolchain. No other setup was needed on macOS.

## Hosted emulator

```sh
cargo xtask baosec-emu
```

Hosted mode works on Apple Silicon. A `baosec` window opens (owned by the `bao-video` process) and vault2 starts. On the very first run the emulator formats a fresh PDDB, and in our run `bao-video` exited right after the format with `client disconnected: failed to fill whole buffer`. Starting it again with the formatted PDDB kept the window up. If the window disappears on first boot, quit and run it again.

## Dabao image

```sh
cargo xtask dabao dabao-console
```

Writes `loader.uf2`, `xous.uf2` and `apps.uf2` to `target/riscv32imac-unknown-xous-elf/release/`. The baseline kernel image is 1,131,024 bytes with 2,253,040 bytes free. To flash, hold `PROG`, plug in the board and copy the three files to the drive it mounts (see `README-baochip.md`).

If a board build panics in `xtask/src/builder.rs` with `index out of bounds: the len is 0 but the index is 0`, `target/SVD_PATH` is empty. That happened to us after running `baosec-emu`, because utralib's build script writes the file and did not rerun. Force it:

```sh
cargo clean --release --target riscv32imac-unknown-xous-elf -p utralib
```

## Passkey demo image

```sh
cargo xtask dabao passkey                                                         # passkey only, real touch
cargo xtask dabao passkey hostile-plugin --app-feature passkey/demo-log          # the video build
cargo xtask dabao passkey hostile-plugin --app-feature passkey/demo-log --app-feature passkey/debug-auto-approve
```

On `dabao`, every app named on the command line goes into the detached `apps.uf2`. The video build makes `apps.img` 586,496 bytes of the 893,696-byte app region. The keystore, with the slot lock, is in `xous.uf2`. Kernel image: 1,135,120 bytes, 2,248,944 free.

`demo-log` makes the passkey log its key buffer's virtual and physical address and the master key hex at boot, and serve those addresses to the plugin. `debug-auto-approve` skips the captouch wait. The touch pad is BIO pin 1 (`TOUCH_PIN` in `apps-dabao/passkey/src/env/xous.rs`). Don't put `dabao-console` in the same image: both use BIO FIFO3, and whichever process loses panics.

Plugin serial lines, in run order (attack 1 faults the process, so it runs last):

```
[ATTACK 2] map_memory passkey PA REFUSED: map_memory(0x...) -> MemoryInUse
[ATTACK 3] keystore AppKeyOp on passkey slots REFUSED slot 128: AccessDenied   (STOLEN ... on stock keystore)
[ATTACK 1] read passkey key VA reading 0x... now; if the next line is a kernel PROGRAM HALT, the MMU stopped it
PROGRAM HALT: CPU Exception on PID n
```

For the stock-keystore half of the video, build on a throwaway branch with `git revert d72df459` (the slot lock commit). The keystore lives in `xous.uf2`, so `apps.uf2` is the same for both.

Baremetal comparison: `cargo xtask bao1x-baremetal-dabao`, flash `target/riscv32imac-unknown-none-elf/release/baremetal.uf2`, then type `keyleak` in the serial console. This replaces the Xous loader; re-copy all three Xous `.uf2` files to go back.

Host tests:

```sh
cargo test -p passkey --features hosted
rustc --edition 2021 --test services/keystore/src/slot_lock.rs -o /tmp/slot_lock_test && /tmp/slot_lock_test
```
