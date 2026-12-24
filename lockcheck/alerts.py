import json
import platform
from datetime import datetime, timezone


def make(severity, title, technique="", entity="", evidence="", user="", next_step="", host=""):
    return {"schema": "defence-alert/1", "tool": "lock-check", "layer": "device",
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "severity": severity, "title": title,
            "technique": technique, "host": host or platform.node(), "user": user, "ip": "", "entity": entity,
            "evidence": evidence, "next_step": next_step}


def line(a):
    return json.dumps(a) + "\n"
