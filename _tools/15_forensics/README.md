# Forensics

Kali menu: **15 - Forensics**

Digital forensics, forensic carving, forensic imaging, PDF forensics and the Sleuth Kit suite.

This folder represents the **15_forensics** category in the Kali Windows core.
Tools are installed in the Kali Linux WSL distribution and discovered live by
the C++ bridge (`_subsystem/kali_win_core/cpp/kali_bridge.cpp`) through the
Python core (`_subsystem/kali_win_core/python/kali_core.py`). The PySide6 UI
in `_representations/ui` displays the available tools from the running core.

## Kali menu categories mapped here

- `kali-forensics`
- `kali-digital-forensics`
- `kali-forensic-carving-tools`
- `kali-forensic-imaging-tools`
- `kali-pdf-forensics-tools`
- `kali-sleuth-kit-suite`

## Related Kali metapackages

- `kali-tools-forensics`
- `kali-tools-recover`

The full tool set is installed with `kali-linux-everything`; see the project
README for install and verification commands.
