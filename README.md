# static_binary_tools
static_binary_tools build


https://github.com/util-linux/util-linux
hexdump

## tmux

Source:
- https://github.com/tmux/tmux
- https://github.com/libevent/libevent
- https://ftp.gnu.org/gnu/ncurses/

Build entrypoints:
- `build/tmux/build.sh`
- `.github/workflows/build_tmux.yml`

Build mode:
- build from source with a musl cross toolchain
  (`cross-tools/musl-cross`), so no QEMU or Docker buildx is required
- `libevent` and `ncursesw` are built as static libraries and linked into
  `tmux`, the release tarball contains only `bin/tmux` and the man page
- the build script rejects binaries that still contain `PT_INTERP` or `NEEDED`

Architectures:
- `x86_64` -> `x86_64-unknown-linux-musl`
- `aarch64` -> `aarch64-unknown-linux-musl`
- `armhf` -> `armv7-unknown-linux-musleabihf`
- `armel` -> `arm-unknown-linux-musleabi`
- `riscv64` -> `riscv64-unknown-linux-musl`

Local build:
```bash
TARGET_TRIPLE=x86_64-unknown-linux-musl OUTPUT_ARCH=x86_64 ./build/tmux/build.sh
```

Overridable versions:
`TMUX_VERSION` (3.8a), `LIBEVENT_VERSION` (2.1.13-stable),
`NCURSES_VERSION` (6.6), `MUSL_CROSS_VERSION` (20261001).

Runtime notes:
- terminfo entries are not bundled; the target must provide terminfo
  (`/etc/terminfo`, `/lib/terminfo` or `/usr/share/terminfo`)
- use a UTF-8 locale, for example `LANG=C.UTF-8`, if the target has no
  locale data for `en_US.UTF-8`

Validation:
- latest verified successful workflow run: `50456624006`
- all five released `tmux` binaries were re-checked after download: statically
  linked, no `PT_INTERP`, no `NEEDED`
- the `x86_64` binary was smoke tested in Alpine and BusyBox containers
  (`tmux -V`, `new-session -d`, `ls`)

## wstunnel

Source:
https://github.com/erebe/wstunnel

Build entrypoints:
- `build/wstunnel/build.sh`
- `.github/workflows/build_wstunnel.yml`

Build mode:
- build from source in GitHub Actions
- release binary is required to be fully static
- the build script rejects binaries that still contain `PT_INTERP` or `NEEDED`

Architectures:
- `x86_64` -> `x86_64-unknown-linux-musl`
- `aarch64` -> `aarch64-unknown-linux-musl`
- `armhf` -> `armv7-unknown-linux-musleabihf`
- `armel` -> `armv5te-unknown-linux-musleabi`
- `riscv64` -> `riscv64gc-unknown-linux-musl`

Toolchain notes:
- `x86_64` / `aarch64` / `armhf` / `riscv64` use `zig` + `cargo-zigbuild`
- `armel` uses a separate `musl-cross` toolchain because the shared `zig` musl path was not reliable for `armv5te`
- TLS backend uses upstream default `aws-lc-rs`; `ring` was not kept for `armel`

Validation:
- latest verified successful workflow run: `30080903548`
- all 5 released `wstunnel` binaries were re-checked after download and are statically linked
