"""Approval bot: /deploy NAME posts a card with buttons only the bot's creator can press, and
/chart sends a picture (the file BOT_CHART names).

Run it with:  skwod-bot run --dir ./mybot --passphrase-env SKWOD_BOT_PASSPHRASE -- python3 cards.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import skwod_bot  # noqa: E402

CHART = os.environ.get("BOT_CHART")
LOG = os.environ.get("BOT_LOG")


def card(name):
    c = {
        "title": f"Deploy {name}?",
        "color": "#f5a623",
        "description": "Waiting for **approval**.",
        "fields": [
            {"name": "Service", "value": name, "inline": True},
            {"name": "Environment", "value": "production", "inline": True},
        ],
        "footer": "Approvals",
    }
    if CHART:
        c["image"] = {"path": CHART, "alt": "Errors in the last hour"}
    return c


ROWS = [
    {"buttons": [
        {"id": "approve", "label": "Approve", "style": "success", "allow": ["creator"]},
        {"id": "deny", "label": "Deny", "style": "danger", "allow": ["creator"],
         "confirm": {"title": "Deny this deploy?", "text": "It is canceled for everyone."}},
        {"label": "Runbook", "url": "https://example.com/runbook"},
    ]},
    {"select": {"id": "why", "placeholder": "Ask for details", "options": [
        {"value": "changes", "label": "What changed?"},
        {"value": "risk", "label": "What is the risk?", "description": "Tests and rollback"},
    ]}},
]

for event in skwod_bot.events():
    kind = event.get("type")
    if kind == "ready":
        skwod_bot.register_commands([
            {"name": "deploy", "description": "Ask for approval"},
            {"name": "chart", "description": "Send the chart"},
        ])
    elif kind == "command" and event["name"] == "deploy":
        skwod_bot.send(event["channel"], cards=[card(event["args"] or "web")], rows=ROWS, reply_to=event["id"])
    elif kind == "command" and event["name"] == "chart" and CHART:
        skwod_bot.upload(event["channel"], CHART, caption="Errors in the last hour")
    elif kind == "press":
        if LOG:
            with open(LOG, "a") as f:
                f.write(json.dumps([event["action"], event["user"], event["values"]]) + "\n")
        who = event.get("user_name") or "someone"
        if event["action"] == "why":
            skwod_bot.send(event["channel"], f"{who} asked: {event['values'][0]}", reply_to=event["message_id"])
            continue
        yes = event["action"] == "approve"
        cards = event["message"]["cards"]
        cards[0]["color"] = "#2ecc71" if yes else "#e74c3c"
        cards[0]["description"] = f"{'Approved' if yes else 'Denied'} by **{who}**."
        skwod_bot.edit(event["channel"], event["message_id"], cards=cards,
                       rows=skwod_bot.disabled(event["message"]["rows"]))
    elif kind == "error":
        print("skwod-bot said:", event.get("error"), file=sys.stderr)
