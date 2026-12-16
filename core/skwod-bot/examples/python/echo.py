"""Echo bot: answers every message in its channels with the same text, and /ping with pong.

Run it with:  skwod-bot run --dir ./mybot --passphrase-env SKWOD_BOT_PASSPHRASE -- python3 echo.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import skwod_bot  # noqa: E402

for event in skwod_bot.events():
    kind = event.get("type")
    if kind == "ready":
        skwod_bot.register_commands([{"name": "ping", "description": "Answers pong"}])
    elif kind == "command" and event.get("name") == "ping":
        skwod_bot.send(event["channel"], "pong", reply_to=event["id"])
    elif kind == "message" and event.get("attachment"):
        # A file arrives as metadata; skwod_bot.download(channel, id, "/some/dir") fetches it.
        a = event["attachment"]
        skwod_bot.send(event["channel"], "got %s (%s, %d bytes)" % (a["name"], a["mime"], a["size"]), reply_to=event["id"])
    elif kind == "message" and event.get("text") and not event["text"].startswith("/"):
        skwod_bot.send(event["channel"], "echo: " + event["text"], reply_to=event["id"])
    elif kind == "error":
        print("skwod-bot said:", event.get("error"), file=sys.stderr)
