# Passkey in a jail: build notes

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
cargo xtask dabao passkey hostile-plugin
```

On `dabao`, every app named on the command line goes into the detached `apps.uf2`, so both land there. Together they make `apps.img` 516,864 bytes of the 893,696-byte app region. The keystore (with the slot lock) is in `xous.uf2`.

Host tests:

```sh
cargo test -p passkey --features hosted
rustc --edition 2021 --test services/keystore/src/slot_lock.rs -o /tmp/slot_lock_test && /tmp/slot_lock_test
```
