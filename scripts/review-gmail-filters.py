#!/usr/bin/env python3
"""Compare a private Gmail filter export to a generated MailShield Gmail export."""
import argparse
import collections
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ATOM = "{http://www.w3.org/2005/Atom}"
APPS = "{http://schemas.google.com/apps/2006}"
LIMIT = 2 * 1024 * 1024
CRITERIA = ("from", "to", "subject", "hasTheWord", "doesNotHaveTheWord",
            "hasAttachment", "excludeChats", "size", "sizeOperator", "sizeUnit")
FLAGS = ("shouldArchive", "shouldMarkAsRead", "shouldStar", "shouldTrash",
         "shouldNeverSpam", "shouldAlwaysMarkAsImportant", "shouldNeverMarkAsImportant")
ACTIONS = ("label", "forwardTo", "smartLabelToApply", *FLAGS)


def read_feed(path):
    with path.open("rb") as source:
        data = source.read(LIMIT + 1)
    if len(data) > LIMIT or b"\x00" in data:
        raise ValueError("Unsupported Gmail XML encoding or size.")
    data = data.decode("utf-8-sig")
    if "<!DOCTYPE" in data or "<!ENTITY" in data:
        raise ValueError("Document type definitions and entities are not accepted.")
    root = ET.fromstring(data)
    if root.tag != ATOM + "feed":
        raise ValueError("Expected an Atom Gmail filter feed.")
    return root


def filters(root):
    for entry in root.findall(ATOM + "entry"):
        categories = entry.findall(ATOM + "category")
        if not any(node.get("term") == "filter" for node in categories):
            raise ValueError("Expected a Gmail filter entry.")
        props = {}
        for prop in entry.findall(APPS + "property"):
            name, value = prop.get("name"), prop.get("value")
            if not name or value is None or name in props:
                raise ValueError("Malformed or duplicate filter property.")
            props[name] = value
        if not props:
            raise ValueError("Filter entry has no properties.")
        yield props


def criteria_key(props):
    # Compare exactly, except surrounding whitespace and unused size defaults.
    # Unknown properties on private entries make the comparison conservative.
    key = {key: value.strip() for key, value in props.items()
           if key not in ACTIONS and value.strip()}
    if not key.get("size"):
        key.pop("sizeOperator", None)
        key.pop("sizeUnit", None)
    for name in ("hasAttachment", "excludeChats"):
        if key.get(name) == "false":
            del key[name]
    return tuple(sorted(key.items()))


def actions_key(props):
    return tuple(sorted((key, props[key]) for key in ACTIONS if props.get(key)
                        and (key not in FLAGS or props[key] != "false")))


def compare(current, proposed):
    existing = list(filters(current))
    by_criteria = collections.defaultdict(set)
    for props in existing:
        by_criteria[criteria_key(props)].add(actions_key(props))

    totals = collections.Counter()
    seen = set()
    for props in filters(proposed):
        key = criteria_key(props)
        action = actions_key(props)
        if (set(props) - set(CRITERIA) - {"label"}
                or action != (("label", "Verdacht"),) or not key or key in seen):
            raise ValueError("Expected unique label-only MailShield proposals.")
        seen.add(key)
        totals["alreadyCovered" if action in by_criteria[key]
               else "needsReviewExisting" if by_criteria[key]
               else "newForReview"] += 1

    return {
        "gmailFilters": len(existing),
        "gmailTrashRules": sum(props.get("shouldTrash") == "true" for props in existing),
        "gmailForwardRules": sum(bool(props.get("forwardTo")) for props in existing),
        "mailShieldProposals": len(seen),
        "alreadyCovered": totals["alreadyCovered"],
        "needsReviewExisting": totals["needsReviewExisting"],
        "newForReview": totals["newForReview"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gmail_export", type=Path)
    parser.add_argument("mailshield_export", type=Path)
    args = parser.parse_args()
    try:
        result = compare(read_feed(args.gmail_export), read_feed(args.mailshield_export))
    except (OSError, UnicodeError, ET.ParseError, ValueError):
        # Never echo filenames, queries, XML, label values, or addresses.
        print("Could not compare the two Gmail filter exports.", file=sys.stderr)
        return 2
    import json
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
