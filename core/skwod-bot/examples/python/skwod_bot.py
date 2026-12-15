"""A tiny helper for Skwod bots written in Python (standard library only).

`skwod-bot run -- python3 your_bot.py` starts your program and talks to it over standard input
and output, one JSON object per line. This module reads events, writes requests and matches
commands. Your program never sees the bot's keys.
"""

import itertools
import json
import sys

_ids = itertools.count(1)


def events():
    """Yield each event `skwod-bot` sends (a dict with a "type")."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except ValueError:
            continue


def request(kind, **fields):
    """Send a request; returns its id. The answer arrives later as an "ok" or "error" event."""
    rid = next(_ids)
    fields.update({"type": kind, "id": rid})
    sys.stdout.write(json.dumps(fields, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return rid


def send(channel, text="", reply_to=None, cards=None, rows=None):
    """cards and rows: see "Cards, buttons and menus" in docs/BOTS.md. With them, text may be empty."""
    return request("send", channel=channel, text=text, reply_to=reply_to, cards=cards, rows=rows)


def edit(channel, message_id, text="", cards=None, rows=None):
    """Replace one of the bot's own messages, its cards and buttons included."""
    return request("edit", channel=channel, message_id=message_id, text=text, cards=cards, rows=rows)


def upload(channel, path, caption=None, reply_to=None):
    """Send a file from this computer (a chart, a log); needs the Attach Files permission."""
    return request("upload", channel=channel, path=path, caption=caption, reply_to=reply_to)


def download(channel, message_id, to):
    """Fetch the file of a message that arrived in `channel` (its event has "attachment": name,
    mime, size, kind, caption) into `to`, a directory or a new file's path. skwod-bot fetches,
    checks and decrypts it; the answer ("ok") carries "path", "name", "mime" and "size".
    Your program never sees the file's key."""
    return request("download", channel=channel, message_id=message_id, to=to)


def disabled(rows):
    """The same buttons and menus, turned off (for an edit once one was pressed)."""
    out = json.loads(json.dumps(rows))
    for row in out:
        for button in row.get("buttons", []):
            if not button.get("url"):
                button["disabled"] = True
        if row.get("select"):
            row["select"]["disabled"] = True
    return out


def react(channel, message_id, emoji):
    return request("react", channel=channel, message_id=message_id, emoji=emoji)


def register_commands(commands):
    """commands: a list of {"name": "roll", "description": "Roll a die"}."""
    return request("register_commands", commands=commands)
