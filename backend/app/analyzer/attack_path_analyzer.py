"""
Attack-path analyzer.

This module does NOT call AWS and does NOT perform any action. It is a
pure, read-only graph analysis over data the IAMCollector already
retrieved in a normal scan. It answers a question an attacker (or a red
teamer, or an auditor) would ask: "starting from this low-privilege
identity, is there a *chain* of existing permissions that reaches
Administrator-equivalent access?"

Each step in a path is backed by evidence already present in the scan
(an attached/inline policy statement, or a role trust policy). Nothing
here executes an AWS API call that changes state, and nothing here
assumes a role, creates a key, or modifies a policy.

Model
-----
Nodes:   every IAM user ARN and every IAM role ARN, plus one synthetic
         node "ADMIN" representing administrator-equivalent control.
Edges:   a directed edge A -> B means "a principal holding A's
         permissions can reach B's level of access", labelled with the
         technique that makes it possible.

Edge types produced
--------------------
1. user/role --(sts:AssumeRole)--> role
   The source principal's policies allow assuming the target role.
2. user/role --(iam:PassRole + launch service)--> role --(ADMIN)
   The source can pass a role to a service it can also invoke
   (e.g. Lambda, EC2), and reach ADMIN through that role if the role is
   itself administrator-equivalent or chains onward.
3. user/role --(self privilege escalation)--> ADMIN
   The source already has IAM actions (iam:PutUserPolicy,
   iam:AttachUserPolicy, iam:CreatePolicyVersion, etc.) that let it grant
   itself more permissions directly — this is the privilege_escalation
   finding, reused here as an edge.
4. role --(already administrator)--> ADMIN
   The role/user already matches the administrator_access finding.
"""

from __future__ import annotations

from collections import deque
from fnmatch import fnmatchcase

ADMIN_NODE = "ADMIN"

LAUNCHABLE_SERVICES = {
    "ec2.amazonaws.com": "EC2 instance",
    "lambda.amazonaws.com": "Lambda function",
    "ecs-tasks.amazonaws.com": "ECS task",
    "glue.amazonaws.com": "Glue job",
    "sagemaker.amazonaws.com": "SageMaker notebook",
    "codebuild.amazonaws.com": "CodeBuild project",
}


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _all_statements(entity: dict):
    """Yield every Allow statement from an entity's attached + inline policies."""

    for policy in entity.get("_resolved_attached_policies", []):
        document = policy.get("PolicyDocument") or policy.get("policy_document") or {}
        for statement in _as_list(document.get("Statement")):
            if isinstance(statement, dict) and str(statement.get("Effect", "")).lower() == "allow":
                yield statement

    for policy in entity.get("inline_policies", []):
        document = policy.get("PolicyDocument") or policy.get("document") or {}
        for statement in _as_list(document.get("Statement")):
            if isinstance(statement, dict) and str(statement.get("Effect", "")).lower() == "allow":
                yield statement


def _actions_of(statement) -> list[str]:
    return [str(a).lower() for a in _as_list(statement.get("Action"))]


def _resources_of(statement) -> list[str]:
    return [str(r) for r in _as_list(statement.get("Resource"))]


def _has_action(actions, pattern) -> bool:
    return any(fnmatchcase(action, pattern) for action in actions)


def _is_admin_entity(entity: dict) -> bool:
    for statement in _all_statements(entity):
        actions = _actions_of(statement)
        resources = _resources_of(statement)
        if "*" in actions and "*" in resources and not statement.get("Condition"):
            return True
    return False


def _resolve_policy_documents(entity: dict, policy_map: dict) -> dict:
    """Attach full policy documents to an entity's attached_policies so this
    module can read the actual Statement list (the collector only stores
    the policy ARN/name on the entity itself)."""

    resolved = []
    for attached in entity.get("attached_policies", []):
        arn = attached.get("PolicyArn") or attached.get("policy_arn")
        policy = policy_map.get(arn)
        if policy:
            resolved.append(policy)
    entity["_resolved_attached_policies"] = resolved
    return entity


def _assumable_role_arns(entity: dict) -> list[str]:
    """Role ARNs (or '*') this entity's own policies allow it to assume."""

    targets = []
    for statement in _all_statements(entity):
        actions = _actions_of(statement)
        if _has_action(actions, "sts:assumerole"):
            targets.extend(_resources_of(statement))
    return targets


def _passrole_targets(entity: dict) -> list[tuple[str, bool]]:
    """Returns (resource_pattern, is_broad) for every iam:PassRole grant."""

    targets = []
    for statement in _all_statements(entity):
        actions = _actions_of(statement)
        if _has_action(actions, "iam:passrole"):
            for resource in _resources_of(statement) or ["*"]:
                broad = resource == "*" or resource.endswith(":role/*")
                targets.append((resource, broad))
    return targets


def _can_launch_service(entity: dict, service_action_prefix: str) -> bool:
    for statement in _all_statements(entity):
        actions = _actions_of(statement)
        if _has_action(actions, f"{service_action_prefix}:*") or any(
            a.startswith(service_action_prefix + ":") for a in actions
        ) or "*" in actions:
            return True
    return False


SERVICE_LAUNCH_ACTION_PREFIX = {
    "ec2.amazonaws.com": "ec2",
    "lambda.amazonaws.com": "lambda",
    "ecs-tasks.amazonaws.com": "ecs",
    "glue.amazonaws.com": "glue",
    "sagemaker.amazonaws.com": "sagemaker",
    "codebuild.amazonaws.com": "codebuild",
}


def _self_escalation(entity: dict) -> bool:
    """Reuses the same action set as the existing privilege_escalation
    check: does this entity have IAM actions that let it grant itself
    more access directly (no role hop needed)?"""

    self_escalation_actions = {
        "iam:createpolicyversion",
        "iam:setdefaultpolicyversion",
        "iam:attachuserpolicy",
        "iam:putuserpolicy",
        "iam:addusertogroup",
        "iam:createaccesskey",
        "iam:createloginprofile",
        "iam:updateloginprofile",
    }

    for statement in _all_statements(entity):
        actions = _actions_of(statement)
        for pattern in actions:
            if any(fnmatchcase(target, pattern) for target in self_escalation_actions):
                return True
    return False


def build_attack_graph(scan_data: dict) -> dict:
    """
    Build a directed graph {node_arn: [(target_arn, label, mitre_id)]}
    from one completed scan's collected data. Read-only, no AWS calls.
    """

    data = scan_data.get("data", {})
    users = data.get("users", [])
    roles = data.get("roles", [])
    policies = data.get("policies", [])

    policy_map = {}
    for policy in policies:
        arn = policy.get("PolicyArn") or policy.get("policy_arn")
        if arn:
            policy_map[arn] = policy

    role_by_arn = {role.get("arn"): role for role in roles if role.get("arn")}
    role_name_to_arn = {role.get("role_name"): role.get("arn") for role in roles}

    graph: dict[str, list[tuple[str, str, str]]] = {}

    def add_edge(source, target, label, mitre_id):
        graph.setdefault(source, []).append((target, label, mitre_id))

    all_entities = []
    for user in users:
        entity = _resolve_policy_documents(dict(user), policy_map)
        entity["_node_id"] = user.get("arn") or f"user/{user.get('user_name')}"
        entity["_kind"] = "user"
        all_entities.append(entity)

    for role in roles:
        entity = _resolve_policy_documents(dict(role), policy_map)
        entity["_node_id"] = role.get("arn") or f"role/{role.get('role_name')}"
        entity["_kind"] = "role"
        all_entities.append(entity)

    for entity in all_entities:
        node = entity["_node_id"]

        # Edge type 4: already administrator.
        if _is_admin_entity(entity):
            add_edge(node, ADMIN_NODE, "already has Allow:*/Resource:* (administrator)", "T1098")

        # Edge type 3: self privilege escalation.
        if _self_escalation(entity):
            add_edge(node, ADMIN_NODE, "can grant itself more access (iam:Put/AttachUserPolicy, iam:CreatePolicyVersion, ...)", "T1548.005")

        # Edge type 1: sts:AssumeRole -> another role.
        for target_pattern in _assumable_role_arns(entity):
            if target_pattern == "*":
                for other_arn in role_by_arn:
                    if other_arn != node:
                        add_edge(node, other_arn, "sts:AssumeRole (wildcard resource)", "T1199")
            else:
                for other_arn in role_by_arn:
                    if other_arn == target_pattern or fnmatchcase(other_arn, target_pattern):
                        add_edge(node, other_arn, "sts:AssumeRole", "T1199")

        # Edge type 2: iam:PassRole + ability to launch the service that
        # will use that role. This is the classic PassRole escalation.
        passrole_targets = _passrole_targets(entity)
        if passrole_targets:
            for service_principal, friendly_name in LAUNCHABLE_SERVICES.items():
                prefix = SERVICE_LAUNCH_ACTION_PREFIX[service_principal]
                if not _can_launch_service(entity, prefix):
                    continue

                for resource_pattern, broad in passrole_targets:
                    candidate_roles = (
                        list(role_by_arn.keys())
                        if resource_pattern == "*" or broad
                        else [
                            arn for arn in role_by_arn
                            if arn == resource_pattern or fnmatchcase(arn, resource_pattern)
                        ]
                    )

                    for role_arn in candidate_roles:
                        role_entity = next(
                            (e for e in all_entities if e["_node_id"] == role_arn), None
                        )
                        # Only meaningful if the target role can actually be
                        # assumed by that service (its trust policy says so).
                        trust = (role_by_arn[role_arn].get("trust_policy") or {})
                        trust_statements = _as_list(trust.get("Statement")) if isinstance(trust, dict) else []
                        trusts_service = any(
                            isinstance(s, dict)
                            and str(s.get("Effect", "")).lower() == "allow"
                            and service_principal in _as_list(
                                (s.get("Principal") or {}).get("Service")
                                if isinstance(s.get("Principal"), dict) else None
                            )
                            for s in trust_statements
                        )
                        if trusts_service:
                            add_edge(
                                node,
                                role_arn,
                                f"iam:PassRole + launch {friendly_name} ({service_principal})",
                                "T1548.005",
                            )

    return {
        "graph": graph,
        "role_by_arn": role_by_arn,
    }


def find_attack_paths(scan_data: dict, max_paths: int = 25, max_depth: int = 4) -> list[dict]:
    """
    Run breadth-first search from every user/role node to ADMIN_NODE.
    Returns a ranked list of paths (shortest first), each as a list of
    human-readable steps plus the MITRE techniques involved.
    """

    built = build_attack_graph(scan_data)
    graph = built["graph"]

    # Collect every node that appears as a source (i.e. has any outgoing
    # edge) as a possible starting point.
    start_nodes = list(graph.keys())

    paths = []

    for start in start_nodes:
        if start == ADMIN_NODE:
            continue

        # BFS for the shortest path from `start` to ADMIN_NODE.
        queue = deque([(start, [])])
        visited = {start}
        found_path = None

        while queue:
            current, path_so_far = queue.popleft()

            if len(path_so_far) >= max_depth:
                continue

            for target, label, mitre_id in graph.get(current, []):
                new_path = path_so_far + [(current, target, label, mitre_id)]

                if target == ADMIN_NODE:
                    found_path = new_path
                    queue.clear()
                    break

                if target not in visited:
                    visited.add(target)
                    queue.append((target, new_path))

            if found_path:
                break

        if found_path:
            paths.append({
                "start": start,
                "length": len(found_path),
                "steps": [
                    {"from": s, "to": t, "technique": label, "mitre_id": mitre_id}
                    for (s, t, label, mitre_id) in found_path
                ],
            })

    paths.sort(key=lambda p: p["length"])
    return paths[:max_paths]
