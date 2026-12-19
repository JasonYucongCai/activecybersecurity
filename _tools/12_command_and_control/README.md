# Command and Control

Kali menu: **12 - Command and Control**

C2 frameworks, application-layer and non-application-layer protocols, and protocol tunneling.

This folder represents the **12_command_and_control** category in the Kali Windows core.
Tools are installed in the Kali Linux WSL distribution and discovered live by
the C++ bridge (`_subsystem/kali_win_core/cpp/kali_bridge.cpp`) through the
Python core (`_subsystem/kali_win_core/python/kali_core.py`). The PySide6 UI
in `_representations/ui` displays the available tools from the running core.

## Kali menu categories mapped here

- `kali-command-and-control`
- `kali-application-layer-protocol`
- `kali-non-application-layer-protocol`
- `kali-protocol-tunneling`

## Related Kali metapackages

- `kali-tools-voip`
- `kali-tools-windows-resources`

The full tool set is installed with `kali-linux-everything`; see the project
README for install and verification commands.
