# Discovery

Kali menu: **09 - Discovery**

Network service, SSL/TLS, SNMP, sniffing, remote system, account, share, process, configuration, database, SMTP, Cisco, Active Directory and VoIP discovery.

This folder represents the **09_discovery** category in the Kali Windows core.
Tools are installed in the Kali Linux WSL distribution and discovered live by
the C++ bridge (`_subsystem/kali_win_core/cpp/kali_bridge.cpp`) through the
Python core (`_subsystem/kali_win_core/python/kali_core.py`). The PySide6 UI
in `_representations/ui` displays the available tools from the running core.

## Kali menu categories mapped here

- `kali-discovery`
- `kali-network-service-discovery`
- `kali-ssl-tls`
- `kali-snmp`
- `kali-network-sniffing`
- `kali-remote-system-discovery`
- `kali-account-discovery`
- `kali-network-share-discovery`
- `kali-process-discovery`
- `kali-system-network-configuration-discovery`
- `kali-network-security-appliances`
- `kali-databases`
- `kali-smtp`
- `kali-cisco-tools`
- `kali-active-directory`
- `kali-voip`

## Related Kali metapackages

- `kali-tools-database`
- `kali-tools-sniffing-spoofing`

The full tool set is installed with `kali-linux-everything`; see the project
README for install and verification commands.
