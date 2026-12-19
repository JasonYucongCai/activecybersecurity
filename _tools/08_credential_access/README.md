# Credential Access

Kali menu: **08 - Credential Access**

Credential dumping, hash identification, password profiling and wordlists, brute force, password cracking, keyloggers and Kerberoasting.

This folder represents the **08_credential_access** category in the Kali Windows core.
Tools are installed in the Kali Linux WSL distribution and discovered live by
the C++ bridge (`_subsystem/kali_win_core/cpp/kali_bridge.cpp`) through the
Python core (`_subsystem/kali_win_core/python/kali_core.py`). The PySide6 UI
in `_representations/ui` displays the available tools from the running core.

## Kali menu categories mapped here

- `kali-credential-access`
- `kali-os-credential-dumping`
- `kali-hash-identification`
- `kali-password-profiling-wordlists`
- `kali-brute-force`
- `kali-password-cracking`
- `kali-unsecured-credentials`
- `kali-wifi-credential-access`
- `kali-keylogger`
- `kali-voip-credential-access`
- `kali-nfc`
- `kali-kerberoasting`

## Related Kali metapackages

- `kali-tools-passwords`

The full tool set is installed with `kali-linux-everything`; see the project
README for install and verification commands.
