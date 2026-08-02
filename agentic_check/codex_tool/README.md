# Codex Tools — 19-Tool Suite

All AI agent tools: definitions, implementations, and dispatch table.

## Tools Inventory

| # | Tool | Category |
|---|------|----------|
| 1 | read_file | File I/O |
| 2 | write_file | File I/O |
| 3 | list_directory | File I/O |
| 4 | apply_patch | File I/O |
| 5 | search_files | Search |
| 6 | grep_search | Search |
| 7 | shell_command | System |
| 8 | view_image | Media |
| 9 | current_time | Utility |
| 10 | plan | Planning |
| 11 | request_user_input | Interaction |
| 12-15 | spawn/wait/list/cancel agent | Multi-Agent |
| 16 | send_notification | Push |
| 17-18 | memory_read/memory_write | Memory |
| 19 | web_search | Web |

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 0.1.0 | Initial 19-tool suite |
| 2026-07-29 | 0.1.1 | Integrated into ActiveCyberDefense agentic tier |
| 2026-08-02 | 0.2.0 | Read-only guard (write/apply_patch disabled); ps_recon + ps_history added; tier/db tools |
