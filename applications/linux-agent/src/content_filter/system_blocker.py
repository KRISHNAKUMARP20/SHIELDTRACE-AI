"""
SHIELDTRACE AI - System-Wide 18+ / Adult Domain Blocker
Manages /etc/hosts sinkholing (0.0.0.0) so blocked domains are inaccessible
across all browsers and search engines on the device.
Requires root/sudo to modify /etc/hosts.
"""

import os
from typing import Dict, Any
from content_filter.engine import ADULT_DOMAIN_SINKHOLE

HOSTS_PATH = "/etc/hosts"
MARKER_START = "# >>> SHIELDTRACE-AI 18+ BLOCKLIST START >>>"
MARKER_END = "# <<< SHIELDTRACE-AI 18+ BLOCKLIST END <<<"


class SystemBlocker:
    @staticmethod
    def is_enabled() -> bool:
        if not os.path.exists(HOSTS_PATH):
            return False
        try:
            with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                return MARKER_START in f.read()
        except OSError:
            return False

    @staticmethod
    def enable() -> Dict[str, Any]:
        """Writes the 18+ domain sinkhole block into /etc/hosts."""
        if SystemBlocker.is_enabled():
            return {"enabled": True, "message": "System-wide 18+ blocklist is already active."}

        lines = [MARKER_START]
        for dom in sorted(ADULT_DOMAIN_SINKHOLE):
            lines.append(f"0.0.0.0 {dom}")
            lines.append(f"0.0.0.0 www.{dom}")
        lines.append(MARKER_END)
        block_text = "\n" + "\n".join(lines) + "\n"

        try:
            with open(HOSTS_PATH, "a", encoding="utf-8") as f:
                f.write(block_text)
            return {
                "enabled": True,
                "blocked_domains_count": len(ADULT_DOMAIN_SINKHOLE) * 2,
                "message": "System-wide 18+ blocking enabled in /etc/hosts."
            }
        except PermissionError:
            return {
                "enabled": False,
                "requires_sudo": True,
                "error": "Root permission required to modify /etc/hosts. Run the agent with sudo to enable system-wide blocking."
            }
        except OSError as e:
            return {"enabled": False, "error": str(e)}
