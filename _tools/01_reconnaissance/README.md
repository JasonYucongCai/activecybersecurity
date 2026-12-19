# Reconnaissance

Kali menu: **01 - Reconnaissance**

Host, identity, network and DNS information gathering; web and vulnerability scanning; Bluetooth, WiFi and radio-frequency reconnaissance.

This folder represents the **01_reconnaissance** category in the Kali Windows core.
Tools are installed in the Kali Linux WSL distribution and discovered live by
the C++ bridge (`_subsystem/kali_win_core/cpp/kali_bridge.cpp`) through the
Python core (`_subsystem/kali_win_core/python/kali_core.py`). The PySide6 UI
in `_representations/ui` displays the available tools from the running core.

## Kali menu categories mapped here

- `kali-reconnaissance`
- `kali-host-information`
- `kali-identity-information`
- `kali-network-information`
- `kali-network-information-dns`
- `kali-web-scanning`
- `kali-vulnerability-scanning`
- `kali-web-vulnerability-scanning`
- `kali-bluetooth`
- `kali-wifi`
- `kali-radio-frequency`

## Related Kali metapackages

- `kali-tools-information-gathering`
- `kali-tools-identify`
- `kali-tools-802-11`
- `kali-tools-bluetooth`

The full tool set is installed with `kali-linux-everything`; see the project
README for install and verification commands.
