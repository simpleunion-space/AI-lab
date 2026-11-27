from _shared.mcp_reconcile import check as check_owner


def check(profile: dict) -> bool:
    return check_owner(profile, "confluence-mcp")
