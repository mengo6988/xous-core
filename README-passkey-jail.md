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
