"""Deletes AriGuard lab stacks and stray lab instances past their TTL (T.3, docs/lab-safety.md).

Runs every 15 minutes in the lab account. It touches only resources tagged ariguard-lab=true; a
lab resource without a valid ttl-expires tag counts as expired.
"""

import datetime
import json

LAB_TAG = "ariguard-lab"
TTL_TAG = "ttl-expires"
STACK_TAG = "aws:cloudformation:stack-name"
GONE_STACK = {"DELETE_IN_PROGRESS", "DELETE_COMPLETE"}
GONE_INSTANCE = {"shutting-down", "terminated"}


def tags_of(items) -> dict:
    return {t["Key"]: t["Value"] for t in items or []}


def expired(tags: dict, now: datetime.datetime) -> bool:
    if tags.get(LAB_TAG) != "true":
        return False
    try:
        ttl = datetime.datetime.fromisoformat(tags.get(TTL_TAG, ""))
    except ValueError:
        return True
    return ttl.tzinfo is None or ttl <= now


def stacks_to_delete(stacks, now) -> list[str]:
    """DescribeStacks entries past their TTL; a DELETE_FAILED stack is retried."""
    return [
        s["StackName"]
        for s in stacks
        if s["StackStatus"] not in GONE_STACK and expired(tags_of(s.get("Tags")), now)
    ]


def instances_to_terminate(reservations, now) -> list[str]:
    """Lab instances past their TTL that no stack owns (a stack deletes its own)."""
    out = []
    for r in reservations:
        for i in r["Instances"]:
            tags = tags_of(i.get("Tags"))
            if STACK_TAG in tags or i["State"]["Name"] in GONE_INSTANCE:
                continue
            if expired(tags, now):
                out.append(i["InstanceId"])
    return out


def handler(event, context, cfn=None, ec2=None, now=None):
    if cfn is None or ec2 is None:
        import boto3

        cfn, ec2 = boto3.client("cloudformation"), boto3.client("ec2")
    now = now or datetime.datetime.now(datetime.UTC)
    stacks = [s for p in cfn.get_paginator("describe_stacks").paginate() for s in p["Stacks"]]
    names = stacks_to_delete(stacks, now)
    for name in names:
        cfn.delete_stack(StackName=name)
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": f"tag:{LAB_TAG}", "Values": ["true"]}]
    )
    ids = instances_to_terminate([r for p in pages for r in p["Reservations"]], now)
    if ids:
        ec2.terminate_instances(InstanceIds=ids)
    result = {"deleted_stacks": names, "terminated_instances": ids}
    print(json.dumps(result))
    return result
