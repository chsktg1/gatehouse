"""RBAC + ABAC policy evaluation.

Roles come from group membership (provisioned over SCIM). Each policy binds
a role to an action/resource pattern with optional attribute conditions
(ABAC): subject attributes (department), resource attributes and request
context are matched with eq / in / prefix operators. Explicit deny wins
over allow; no matching allow means deny (default-deny).
"""
import fnmatch

def _match_condition(expected, actual):
    if isinstance(expected, dict):
        if "eq" in expected: return actual == expected["eq"]
        if "in" in expected: return actual in expected["in"]
        if "prefix" in expected: return isinstance(actual, str) and actual.startswith(expected["prefix"])
        return False
    return actual == expected

def conditions_hold(conditions, subject_attrs, resource_attrs, context):
    pools = {"subject": subject_attrs, "resource": resource_attrs, "context": context}
    for key, expected in (conditions or {}).items():
        scope, _, attr = key.partition(".")
        pool = pools.get(scope)
        if pool is None or attr not in pool:
            return False
        if not _match_condition(expected, pool[attr]):
            return False
    return True

def evaluate(policies, roles, action, resource, subject_attrs, resource_attrs, context):
    """Return (allowed: bool, reason: str, matched_policy_ids: list)."""
    matched_allow, matched_deny = [], []
    for p in policies:
        if p["role_name"] not in roles:
            continue
        if not fnmatch.fnmatchcase(action, p["action"]):
            continue
        if not fnmatch.fnmatchcase(resource, p["resource"]):
            continue
        if not conditions_hold(p.get("conditions"), subject_attrs, resource_attrs, context):
            continue
        (matched_deny if p["effect"] == "deny" else matched_allow).append(p["id"])
    if matched_deny:
        return False, "explicit deny", matched_deny
    if matched_allow:
        return True, "allow", matched_allow
    return False, "default deny: no matching allow policy", []
