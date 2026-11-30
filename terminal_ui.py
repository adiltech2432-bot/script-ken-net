"""Small ANSI terminal components used by the Ken-net menu."""

from __future__ import annotations

import shutil
import base64
import textwrap
from datetime import date, datetime, timezone
import math

CYAN = "\033[96m"
BLUE = "\033[94m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
YELLOW_BG = "\033[48;2;245;197;91m"
INK = "\033[38;2;13;17;23m"
MAGENTA = "\033[95m"
RESET = "\033[0m"
SETTINGS_CARD_BG = "\033[48;2;19;28;46m"
SETTINGS_TEXT = "\033[38;2;226;232;240m"
SETTINGS_MUTED = "\033[38;2;148;163;184m"


def clear_screen() -> None:
    """Clear an interactive terminal before drawing the current menu view."""
    import sys
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def heading(title: str, color: str = CYAN) -> None:
    width = max(36, min(shutil.get_terminal_size((80, 24)).columns, 80))
    print(f"{color}╭{'─' * (width - 2)}╮")
    visible_title = title if len(title) <= width - 4 else title[:width - 7] + "..."
    print(f"│ {visible_title.center(width - 4)} │")
    print(f"╰{'─' * (width - 2)}╯{RESET}")


def option_cards(title: str, options: list[tuple[str, str]], *, columns: int = 2,
                 color: str = BLUE, clear: bool = True, compact: bool = False,
                 colorful: bool = False, fill: str | None = None,
                 text_color: str = "\033[30m",
                 card_styles: dict[str, tuple[str, str]] | None = None) -> None:
    if clear:
        clear_screen()
    heading(title, color)
    terminal_width = max(36, min(shutil.get_terminal_size((80, 24)).columns, 80))
    gap = "  "
    columns = max(1, min(columns, max(1, (terminal_width + len(gap)) // 25)))
    cell_width = max(24, (terminal_width - len(gap) * (columns - 1)) // columns)
    inner_width = cell_width - 4
    groups = [options[index:index + columns] for index in range(0, len(options), columns)]
    palette = (CYAN, GREEN, BLUE, MAGENTA, YELLOW)
    for group_index, group in enumerate(groups):
        group_colors = [palette[(group_index * columns + index) % len(palette)] if colorful else color
                        for index in range(len(group))]
        group_card_styles = [(card_styles or {}).get(key) for key, _label in group]
        if compact:
            parts = []
            for (key, label), item_color, card_style in zip(group, group_colors, group_card_styles):
                content = f" [{key}] {label} "
                available = cell_width - 2
                if len(content) > available:
                    content = content[:available - 1] + " "
                if card_style:
                    background, foreground = card_style
                    parts.append(background + foreground + " " + content +
                                 " " * (available - len(content)) + " " + RESET)
                elif fill:
                    parts.append(fill + text_color + " " + content + " " * (available - len(content)) + " " + RESET)
                else:
                    parts.append(item_color + "╭" + content + "─" * (available - len(content)) + "╮" + RESET)
            print(gap.join(parts))


            continue
        cards: list[list[str]] = []
        for key, label in group:
            marker = f"[{key}]"
            label_lines = textwrap.wrap(str(label), width=max(8, inner_width - len(marker) - 1),
                                        break_long_words=True, break_on_hyphens=False) or [""]
            card_lines = [f"{marker} {label_lines[0]}"]
            card_lines.extend((" " * (len(marker) + 1)) + line for line in label_lines[1:])
            cards.append(card_lines)
        height = max(map(len, cards), default=1) + 2
        for row in range(height):
            if fill and not card_styles:
                parts = []
                for card in cards:
                    if row == 0 or row == height - 1:
                        content = " " * (cell_width - 2)
                    else:
                        content = card[row - 1] if row - 1 < len(card) else ""
                        content = " " + content[:inner_width].ljust(inner_width) + " "
                    parts.append(fill + text_color + content.ljust(cell_width)[:cell_width] + RESET)
                print(gap.join(parts))
                continue
            if row == 0:
                parts = [item_color + "╭" + "─" * (cell_width - 2) + "╮" + RESET for item_color in group_colors]
            elif row == height - 1:
                parts = []
                for item_color, card_style in zip(group_colors, group_card_styles):
                    if card_style:
                        background, foreground = card_style
                        parts.append(background + foreground + " " * cell_width + RESET)
                    else:
                        parts.append(item_color + "╰" + "─" * (cell_width - 2) + "╯" + RESET)
            else:
                parts = []
                for card, item_color, card_style in zip(cards, group_colors, group_card_styles):
                    content = card[row - 1] if row - 1 < len(card) else ""
                    if card_style:
                        background, foreground = card_style
                        padded = (" " + content[:inner_width].ljust(inner_width) + " ").ljust(cell_width)
                        parts.append(background + foreground + padded + RESET)
                    elif fill:
                        padded = (" " + content[:inner_width].ljust(inner_width) + " ").ljust(cell_width)
                        parts.append(fill + text_color + padded + RESET)
                    else:
                        parts.append(item_color + "│ " + content[:inner_width].ljust(inner_width) + " │" + RESET)
            if row == 0 and card_styles:
                parts = []
                for item_color, card_style in zip(group_colors, group_card_styles):
                    if card_style:
                        background, foreground = card_style
                        parts.append(background + foreground + " " * cell_width + RESET)
                    else:
                        parts.append(item_color + "╭" + "─" * (cell_width - 2) + "╮" + RESET)
            print(gap.join(parts))


def settings_option_cards(title: str, groups: list[tuple[str, list[tuple[str, str, str]]]], *,
                          subtitle: str, clear: bool = True) -> None:
    """Render a grouped two-column settings menu with a clear visual hierarchy."""
    if clear:
        clear_screen()
    width = max(44, min(shutil.get_terminal_size((80, 24)).columns, 80))
    columns = 2 if width >= 62 else 1
    gap = 2 if columns == 2 else 0
    cell_width = (width - gap * (columns - 1)) // columns
    inner_width = cell_width - 4
    action_count = sum(1 for _name, items in groups for key, _label, _color in items if key)
    card_bg = SETTINGS_CARD_BG
    text_color = SETTINGS_TEXT
    muted_color = SETTINGS_MUTED

    count_label = f"{action_count} actions"
    padding = max(1, width - len(title) - len(count_label) - 5)
    # Keep this heading representable in legacy Windows console code pages.
    print(f"\n{YELLOW}\033[1m  {title}\033[0m{' ' * padding}{BLUE}* {count_label}{RESET}")
    print(f"{muted_color}  {subtitle}{RESET}")
    print(f"{BLUE}{'─' * width}{RESET}")
    for group_name, items in groups:
        if not items:
            continue
        print(f"\n{CYAN}\033[1m  {group_name.upper()}{RESET}")
        for start in range(0, len(items), columns):
            row = items[start:start + columns]
            cards: list[list[str]] = []
            colors: list[str] = []
            for key, label, color in row:
                colors.append(color)
                content = f"[{key}]  {label}"
                cards.append(textwrap.wrap(content, width=inner_width,
                                           break_long_words=True, break_on_hyphens=False) or [""])
            height = max(map(len, cards), default=1) + 2
            for line_no in range(height):
                rendered = []
                for index, lines in enumerate(cards):
                    color = colors[index]
                    if line_no == 0:
                        rendered.append(card_bg + color + "╭" + "─" * (cell_width - 2) + "╮" + RESET)
                    elif line_no == height - 1:
                        rendered.append(card_bg + color + "╰" + "─" * (cell_width - 2) + "╯" + RESET)
                    else:
                        text = lines[line_no - 1] if line_no - 1 < len(lines) else ""
                        prefix = next((f"[{key}]" for key, _label, _item_color in row
                                       if text.startswith(f"[{key}]")), "")
                        if prefix:
                            styled = color + "\033[1m" + prefix + RESET + card_bg + text_color + text[len(prefix):]
                        else:
                            styled = text_color + text
                        padding = " " * max(0, inner_width - len(text))
                        rendered.append(color + "│" + RESET + card_bg + " " + styled + padding + " " +
                                        card_bg + color + "│" + RESET)
                if columns == 2 and len(rendered) == 1:
                    rendered.append(" " * cell_width)
                print((" " * gap).join(rendered))
    print(f"\n{BLUE}{'┄' * width}{RESET}")
def metric_cards(items: list[tuple[str, object]], *, columns: int = 4, color: str = CYAN) -> None:
    """Render compact dashboard metrics in evenly sized terminal cards."""
    if not items:
        return
    width = max(36, min(shutil.get_terminal_size((80, 24)).columns, 80))
    gap = "  "
    columns = max(1, min(columns, len(items), max(1, (width + len(gap)) // 20)))
    cell_width = max(18, (width - len(gap) * (columns - 1)) // columns)
    for start in range(0, len(items), columns):
        group = items[start:start + columns]
        value_lines = [textwrap.wrap(str(value), width=cell_width - 4, break_long_words=True,
                                     break_on_hyphens=False) or [""] for _label, value in group]
        print(color + gap.join("╭" + "─" * (cell_width - 2) + "╮" for _ in group) + RESET)
        labels = [str(label)[:cell_width - 4] for label, _value in group]
        print(color + gap.join("│ " + label.center(cell_width - 4) + " │" for label in labels) + RESET)
        for row in range(max(map(len, value_lines), default=1)):
            values = [lines[row] if row < len(lines) else "" for lines in value_lines]
            print(GREEN + gap.join("│ " + value.center(cell_width - 4) + " │" for value in values) + RESET)
        print(color + gap.join("╰" + "─" * (cell_width - 2) + "╯" for _ in group) + RESET)


def detail_card(title: str, fields: list[tuple[str, object]], *, note: str = "", color: str = GREEN) -> None:
    width = max(62, min(shutil.get_terminal_size((80, 24)).columns, 100))
    inner = width - 8
    print(f"\n{color}╭{'─' * (width - 2)}╮")
    print(f"│ {title[:width - 4].center(width - 4)} │")
    print(f"├{'─' * (width - 2)}┤{RESET}")
    # Connection URIs are printed after the card as plain, isolated lines. Keeping
    # them out of a fixed-width box avoids inserting indentation or border text
    # into manual terminal selections, especially in narrow SSH clients.
    links = [(label, str(value)) for label, value in fields if label.lower().startswith("link ")]
    fields = [(label, value) for label, value in fields if not label.lower().startswith("link ")]
    label_width = min(28, max(18, max((len(str(label)) for label, _ in fields), default=18)))
    value_width = max(20, inner - label_width)
    for label, value in fields:
        if str(label).casefold() == "section":
            section = str(value).strip().upper()[:width - 6]
            print(f"{color}├{'─' * (width - 2)}┤{RESET}")
            print(f"{color}│ {section.center(width - 4)} │{RESET}")
            continue
        label_lines = textwrap.wrap(str(label), width=label_width, break_long_words=True,
                                    break_on_hyphens=False) or [""]
        value_lines = textwrap.wrap(str(value), width=value_width, break_long_words=True,
                                    break_on_hyphens=False) or [""]
        row_count = max(len(label_lines), len(value_lines))
        for index in range(row_count):
            key = label_lines[index] if index < len(label_lines) else ""
            val = value_lines[index] if index < len(value_lines) else ""
            print(f"{CYAN}│ {key:<{label_width}}{RESET} {color}│ {val:<{value_width}} │{RESET}")
    if note:
        print(f"{color}├{'─' * (width - 2)}┤{RESET}")
        note_width = width - 4
        for line in textwrap.wrap(note, width=note_width):
            print(f"{YELLOW}│ {line.ljust(note_width)} │{RESET}")
    print(f"{color}╰{'─' * (width - 2)}╯{RESET}")
    for label, value in links:
        print(f"\n{CYAN}{label}:{RESET}")
        # Deliberately do not wrap or truncate: terminals may visually wrap the
        # line, but the output itself stays a single exact, copyable URI.
        print(f"{GREEN}{value}{RESET}")


def select_account(title: str, names: list[str], *, expired: dict[str, str] | None = None) -> str | None:
    """Show the roster before an account action; return a selected name or None."""
    if not names:
        print(f"{title}: no accounts are registered.")
        return None
    names = sorted(set(names), key=str.casefold)
    expired = expired or {}
    account_roster(title + " — SELECT ACCOUNT", [
        {"name": name, "connection": "OFFLINE" if name in expired else "—",
         "status": "EXPIRED" if name in expired else "SELECT",
         "expires": expired.get(name, "—")}
        for name in names
    ])
    print(f"{YELLOW}[0] Cancel{RESET}")
    choice = input("Select account number: ").strip()
    if choice in {"", "0"}:
        return None
    if choice.isdigit():
        index = int(choice)
        if 1 <= index <= len(names):
            return names[index - 1]
        print("Invalid account number.")
        return None
    print("That username is not in the registered account list.")
    return None


def expiry_status(expires: object) -> str:
    """Return a date-based status without claiming that a session is online."""
    if not expires:
        return "NO EXPIRY"
    try:
        value = str(expires)
        try:
            return "EXPIRED" if date.fromisoformat(value) <= date.today() else "ACTIVE"
        except ValueError:
            import datetime as dt
            parsed = dt.datetime.fromisoformat(value)
            return "EXPIRED" if parsed <= dt.datetime.now(parsed.tzinfo) else "ACTIVE"
    except ValueError:
        return "UNKNOWN"


def remaining_days(expires: object, *, today: date | None = None,
                   now: datetime | None = None) -> str:
    """Format the account's remaining validity in whole days."""
    if not expires:
        return "No expiry"
    value = str(expires).strip()
    try:
        try:
            end_date = date.fromisoformat(value)
            days = (end_date - (today or date.today())).days
        except ValueError:
            expiry = datetime.fromisoformat(value)
            current = now or datetime.now(expiry.tzinfo or timezone.utc)
            if expiry.tzinfo is None and current.tzinfo is not None:
                current = current.replace(tzinfo=None)
            if expiry.tzinfo is not None and current.tzinfo is None:
                current = current.replace(tzinfo=expiry.tzinfo)
            days = math.ceil((expiry - current).total_seconds() / 86400)
    except (TypeError, ValueError, OverflowError):
        return "Unknown"
    if days <= 0:
        return "Expired"
    return f"{days} day" if days == 1 else f"{days} days"


def account_roster(title: str, rows: list[dict[str, object]], *, note: str = "") -> None:
    """Render compact, numbered account rows with clear connection and expiry state."""
    heading(title, CYAN)
    if not rows:
        print(f"{YELLOW}No accounts are registered.{RESET}")
        return
    width = max(64, min(shutil.get_terminal_size((100, 24)).columns, 120))
    name_width = max(16, min(28, width - 63))
    print(f"{BLUE}{'#':>3}  {'ACCOUNT':<{name_width}}  {'CONNECTION':<12}  {'STATUS':<10}  {'VALID UNTIL':<10}  {'DAYS LEFT':<11}{RESET}")
    print(f"{BLUE}{'─' * min(width - 4, name_width + 56)}{RESET}")
    for index, row in enumerate(rows, 1):
        name = str(row.get("name", "?"))
        connection = str(row.get("connection", "UNKNOWN")).upper()
        status = str(row.get("status", expiry_status(row.get("expires")))).upper()
        expires = str(row.get("expires", "—"))
        days_left = remaining_days(row.get("expires"))
        if len(name) > name_width:
            name = name[:name_width - 1] + "…"
        if len(expires) > 10:
            expires = expires[:10]
        numeric_count = connection.split(maxsplit=1)[0] if connection else ""
        has_live_count = numeric_count.isdigit() and int(numeric_count) > 0 and (
            connection.endswith((" SESSIONS", " IP", " IPS")))
        connection_color = GREEN if connection in {"ONLINE", "CONNECTED", "RUNNING", "RECENT"} or has_live_count else YELLOW if connection in {"UNKNOWN", "N/A"} else RESET
        status_color = GREEN if status == "ACTIVE" else MAGENTA if status == "EXPIRED" else YELLOW
        days_color = GREEN if days_left not in {"Expired", "No expiry", "Unknown"} else MAGENTA if days_left == "Expired" else YELLOW
        print(f"{CYAN}{index:>3}{RESET}  {name:<{name_width}}  {connection_color}{connection:<12}{RESET}  {status_color}{status:<10}{RESET}  {expires:<10}  {days_color}{days_left:<11}{RESET}")
        detail = row.get("details")
        if detail:
            print(f"     {YELLOW}↳ {detail}{RESET}")
    if note:
        print(f"{YELLOW}{note}{RESET}")


def copy_prompt(items: list[tuple[str, str]]) -> None:
    """Offer OSC 52 clipboard copy for SSH terminal clients, with a visible fallback."""
    if not items:
        return
    import sys
    if not sys.stdin.isatty():
        return
    print("Copy a connection link to your local terminal clipboard:")
    for index, (label, _value) in enumerate(items, 1):
        print(f"{index}. {label}")
    print("0. Skip (select the printed link manually)")
    try:
        choice = input("Copy: ").strip()
    except EOFError:
        return
    if not choice.isdigit() or not 1 <= int(choice) <= len(items):
        return
    label, value = items[int(choice) - 1]
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    # OSC 52 lets compatible local terminal emulators set their clipboard over SSH.
    sys.stdout.write(f"\033]52;c;{encoded}\a")
    sys.stdout.flush()
    print(f"{label} sent to the terminal clipboard. If your terminal blocks OSC 52, select and copy the printed link manually.")
