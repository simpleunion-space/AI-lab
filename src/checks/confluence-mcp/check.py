from _shared.mcp import check as check_backend


def check(profile: dict) -> bool:
    return check_backend(profile, "confluence-mcp")
