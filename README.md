# seckey_grab

Read-only collector for Android libraries related to vivo SecKey
(`libcp_log`, `libvivoseckey`, `libvcipher`, `libIqooSecureCrypto`, ...).
It copies candidate ELF files, lists process mappings, and parses enough ELF
metadata to identify exported symbols and build versions.

The tool **does not load or call target libraries** and does not modify any
target files. It is built for AArch64 Android via GitHub Actions using the
Android NDK.

## Download

- Binary (raw, no login required):
  <https://raw.githubusercontent.com/inforcqb-self/tmpbuild/main/dist/seckey_grab>
- SHA-256 file:
  <https://raw.githubusercontent.com/inforcqb-self/tmpbuild/main/dist/seckey_grab.sha256>
- The latest CI artifact `seckey_grab-arm64` is also available from the
  repository's GitHub Actions runs.

The `dist/` copy is built by CI from commit `a0e8313` (Actions run
`51808542736`) with the NDK cross compiler (AArch64, Android API 24).

## Usage

```sh
adb push seckey_grab /data/local/tmp/
adb shell chmod 755 /data/local/tmp/seckey_grab

# Basic collection (no root normally required for reading /system libs)
adb shell /data/local/tmp/seckey_grab --out /data/local/tmp/seckey_grab_out

# Also dump readable mappings of matching loaded libraries.
# This usually requires root / ptrace permission.
adb shell su -c '/data/local/tmp/seckey_grab --mem --out /data/local/tmp/seckey_grab_out'

adb pull /data/local/tmp/seckey_grab_out
```

If the program is run by an app or a non-adb shell, choose a writable output
directory with `--out`:

```sh
seckey_grab --out /sdcard/Download/seckey_grab_out
```

### Options

```
--out DIR          output directory
--dir DIR          additional directory to scan (repeatable)
--name SUBSTR      additional case-insensitive filename substring (repeatable)
--no-files         do not copy files from disk
--mem              dump readable mappings of matching loaded libraries
--pid PID[,PID..]  restrict map scan / --mem to these PIDs
--max-mem-mb N     total memory dump cap (default 128)
--grep-symbol      search non-matching *.so files for the literal
                   "seckey_aes_decrypt_by_fixed"
--help
```

Default candidate name substrings: `cp_log`, `seckey`, `vcipher`,
`iqoosecure`, `seckeysdk`, `sdkcipher`.

## Output

```
<out>/manifest.txt
<out>/files/<absolute source path>       copied ELF files
<out>/mem/<pid>_<name>_<start>-<end>.bin  only with --mem
```

`manifest.txt` records:

- device properties, UID, SELinux context, capabilities;
- every copied file;
- process mappings (PID, process name, library path, range, permissions,
  file offset, offset-0 load base);
- ELF reports: build ID, SONAME, DT_NEEDED, dynamic symbol count and exported
  symbols containing `seckey` / `decrypt_by_fixed`;
- the target symbol `seckey_aes_decrypt_by_fixed` and its `st_value`;
- for `*cp_log*` libraries, the 64 bytes at ELF VMA `0x3235c`, used to check the
  hard-coded init offset in a separate probe;
- optional memory dump files.

If `--mem` is used without `--pid`, all readable `/proc/<pid>/maps` entries are
visited. Process-map access and `/proc/<pid>/mem` access are subject to the
kernel, SELinux policy, and the caller's credentials.

## Notes

- The tool only looks at the current process namespace. Libraries that are
  installed but never mapped and live outside the scanned directories will not
  be found; pass their directory with `--dir`.
- `--mem` allocates output space equal to the readable mapped segments; keep
  an eye on free storage.
- No files are executed or dlopen()ed by this tool.

## Build

The workflow uses the NDK installed on GitHub-hosted Ubuntu runners and falls
back to installing NDK `27.2.12479018` via `sdkmanager`.
