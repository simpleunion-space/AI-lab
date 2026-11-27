from _shared.reconcile import check as check_service


def check(profile: dict) -> bool:
    return check_service(profile, "agentgateway-reconcile")
