# Firmware

The RTL8821AU needs a firmware image, and it is not stored in this repository. Realtek's licence allows binary
redistribution only together with its notice and forbids reverse engineering, so the file stays out of git.

Fetch it, verified against known checksums, with:

```sh
tools/fetch_firmware.sh
```

That puts `rtwn-rtl8821aufw.bin` and `LICENSE.realtek` in this directory. Both are ignored by git (see `.gitignore`).
