# Lateral Movement

Kali menu: **10 - Lateral Movement**

Pass-the-hash and remote movement tooling.

This folder represents the **10_lateral_movement** category in the Kali Windows core.
Tools are installed in the Kali Linux WSL distribution and discovered live by
the C++ bridge (`_subsystem/kali_win_core/cpp/kali_bridge.cpp`) through the
Python core (`_subsystem/kali_win_core/python/kali_core.py`). The PySide6 UI
in `_representations/ui` displays the available tools from the running core.

## Kali menu categories mapped here

- `kali-lateral-movement`
- `kali-pass-the-hash`

## Related Kali metapackages

- `kali-tools-post-exploitation`

The full tool set is installed with `kali-linux-everything`; see the project
README for install and verification commands.
