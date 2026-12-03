# =============================================================
# ficium-auth — log line shape for Railway
#
# Railway shows a JSON log line's "message" field and nothing else in the list
# view. structlog writes the event name under "event", so error lines showed as
# blank (e.g. institution_invite_email_failed, Dec 3 2026) and the reason was
# only visible by opening each line. This processor names the line "message"
# and, for warnings and errors, appends the "error" field, so the reason is
# readable at a glance. Every other field stays a separate attribute.
# Never put secrets in log fields: everything here is shown.
# =============================================================

from __future__ import annotations

from collections.abc import MutableMapping
from typing import Any

_LOUD = frozenset({"warning", "error", "critical", "exception"})
_MAX = 500


def railway_message(
    _logger: Any, method: str, event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    event = str(event_dict.pop("event", ""))
    level = str(event_dict.get("level") or method).lower()
    err = event_dict.get("error")
    message = f"{event}: {err}" if level in _LOUD and err not in (None, "") else event
    event_dict["message"] = message[:_MAX]
    event_dict["event"] = event
    return event_dict
