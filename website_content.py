"""Time-aware website publishing and safe Learning Center formatting."""
from datetime import UTC, datetime
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import bleach


EASTERN = ZoneInfo("America/New_York")
ANNOUNCEMENT_THEMES = {
    "none": "No border",
    "standard": "Testa Roofing",
    "snow": "Winter / Snowflakes",
    "easter": "Easter",
    "memorial": "Memorial Day",
    "july4": "Independence Day",
    "labor": "Labor Day",
    "fall": "Thanksgiving / Fall",
    "rain": "Rain",
    "storm": "Thunderstorms",
    "wind": "Wind",
    "hail": "Hail",
    "heat": "Heat / Sunshine",
}

# Scheduled articles are stored separately from published articles so a
# rollback to older code cannot expose future content prematurely.
PUBLIC_ARTICLE_SQL = (
    "({prefix}status = 'published' OR "
    "({prefix}status = 'scheduled' AND "
    "julianday({prefix}publish_at_utc) <= julianday('now')))"
)
SCHEDULED_ARTICLE_SQL = (
    "{prefix}status = 'scheduled' AND "
    "julianday({prefix}publish_at_utc) > julianday('now')"
)


def public_article_sql(alias=""):
    return PUBLIC_ARTICLE_SQL.format(prefix=f"{alias}." if alias else "")


def scheduled_article_sql(alias=""):
    return SCHEDULED_ARTICLE_SQL.format(prefix=f"{alias}." if alias else "")


def utc_now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def eastern_input_to_utc(value, label):
    """Convert a datetime-local input, rejecting DST gaps and ambiguous times."""
    if not value:
        return None
    try:
        naive = datetime.strptime(value, "%Y-%m-%dT%H:%M")
    except ValueError:
        raise ValueError(f"{label} must be a valid Eastern date and time.") from None
    candidates = {
        aware.astimezone(UTC)
        for fold in (0, 1)
        if (aware := naive.replace(tzinfo=EASTERN, fold=fold))
        .astimezone(UTC).astimezone(EASTERN).replace(tzinfo=None) == naive
    }
    if len(candidates) != 1:
        raise ValueError(f"{label} falls in a daylight-saving clock change. Choose another time.")
    return candidates.pop().isoformat(timespec="seconds")


def eastern_input(value):
    if not value:
        return ""
    return datetime.fromisoformat(value).astimezone(EASTERN).strftime("%Y-%m-%dT%H:%M")


def eastern_display(value):
    if not value:
        return ""
    return datetime.fromisoformat(value).astimezone(EASTERN).strftime("%b %d, %Y · %I:%M %p %Z")


def article_publication(mode, scheduled_input, old_article=None):
    """Return persisted status, legacy display timestamp, and UTC gate."""
    if mode == "draft" and not scheduled_input:
        return "draft", None, None
    if mode in ("draft", "scheduled"):
        # Drafts with a publication time are scheduled automatically.
        # Keep accepting the previous explicit scheduled status for compatibility.
        gate = eastern_input_to_utc(scheduled_input, "Publication time")
        if not gate or gate <= utc_now():
            raise ValueError("Choose a publication date and time in the future.")
        return "scheduled", eastern_input(gate).replace("T", " ") + ":00", gate
    if mode != "published":
        raise ValueError("Choose a valid publication status.")
    now = datetime.now(EASTERN).strftime("%Y-%m-%d %H:%M:%S")
    if old_article and article_display_status(old_article) == "published":
        return "published", old_article["published_at"] or now, old_article["publish_at_utc"]
    return "published", now, None


def article_display_status(article):
    if article["status"] == "scheduled" and article["publish_at_utc"]:
        if article["publish_at_utc"] <= utc_now():
            return "published"
    return article["status"]


def safe_link(value):
    """Accept only HTTP(S) or a same-site absolute path."""
    if not value or any(ch.isspace() or ord(ch) < 32 or ch == "\\" for ch in value):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return bool(
        (parsed.scheme in ("http", "https") and parsed.netloc)
        or (value.startswith("/") and not value.startswith("//") and not parsed.netloc)
    )


def sanitize_article_html(value):
    return bleach.clean(
        value or "",
        tags={"p", "div", "br", "h2", "h3", "h4", "strong", "b", "em", "i",
              "u", "ul", "ol", "li", "blockquote", "a", "hr"},
        attributes=lambda tag, name, val: tag == "a" and name == "href" and safe_link(val),
        protocols={"http", "https"},
        strip=True,
        strip_comments=True,
    )


def announcement_status(announcement):
    now = utc_now()
    if not announcement["is_enabled"]:
        return "Inactive"
    if announcement["ends_at_utc"] and announcement["ends_at_utc"] <= now:
        return "Expired"
    if announcement["starts_at_utc"] and announcement["starts_at_utc"] > now:
        return "Scheduled"
    return "Active"
