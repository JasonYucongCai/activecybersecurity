# Execution

Kali menu: **04 - Execution**

Local and remote execution, payload delivery and command-running tools.

This folder represents the **04_execution** category in the Kali Windows core.
Tools are installed in the Kali Linux WSL distribution and discovered live by
the C++ bridge (`_subsystem/kali_win_core/cpp/kali_bridge.cpp`) through the
Python core (`_subsystem/kali_win_core/python/kali_core.py`). The PySide6 UI
in `_representations/ui` displays the available tools from the running core.

## Kali menu categories mapped here

- `kali-execution`

## Related Kali metapackages

- `kali-tools-exploitation`

The full tool set is installed with `kali-linux-everything`; see the project
README for install and verification commands.
