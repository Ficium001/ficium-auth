"""Log lines carry a readable "message" (Railway shows only that field)."""

from src.core.logging import railway_message


def test_errors_show_the_reason_in_the_message() -> None:
    out = railway_message(None, "error", {"event": "institution_invite_email_failed", "level": "error",
                                          "error": "The ficium.net domain is not verified"})
    assert out["message"] == "institution_invite_email_failed: The ficium.net domain is not verified"
    assert out["event"] == "institution_invite_email_failed"
    assert out["error"] == "The ficium.net domain is not verified"


def test_info_lines_are_just_the_event() -> None:
    out = railway_message(None, "info", {"event": "ficium_auth_ready", "level": "info", "error": "x"})
    assert out["message"] == "ficium_auth_ready"


def test_long_reasons_are_cut() -> None:
    out = railway_message(None, "error", {"event": "e", "level": "error", "error": "x" * 2000})
    assert len(out["message"]) == 500
