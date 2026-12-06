import datetime

from reaper import expired, handler, instances_to_terminate, stacks_to_delete

NOW = datetime.datetime(2026, 12, 6, 12, 0, tzinfo=datetime.UTC)


def tags(**kv):
    return [{"Key": k.replace("_", "-"), "Value": v} for k, v in kv.items()]


def lab(ttl):
    return {"ariguard-lab": "true", "ttl-expires": ttl}


def test_expired():
    assert expired(lab("2026-12-06T11:00:00+00:00"), NOW)
    assert expired(lab("2026-12-06T12:00:00+00:00"), NOW)
    assert not expired(lab("2026-12-06T13:00:00+00:00"), NOW)
    assert expired(lab("tomorrow"), NOW), "an unparseable TTL counts as expired"
    assert expired(lab("2026-12-07T00:00:00"), NOW), "a TTL without a time zone counts as expired"
    assert expired({"ariguard-lab": "true"}, NOW), "a lab resource without a TTL counts as expired"
    assert not expired({"ttl-expires": "2026-01-01T00:00:00+00:00"}, NOW), "not a lab resource"
    assert not expired({"ariguard-lab": "false"}, NOW)


def stack(name, status, **kv):
    return {"StackName": name, "StackStatus": status, "Tags": tags(**kv)}


def test_stacks_to_delete():
    old, new = "2026-12-06T10:00:00+00:00", "2026-12-06T16:00:00+00:00"
    stacks = [
        stack("old", "CREATE_COMPLETE", ariguard_lab="true", ttl_expires=old),
        stack("failed", "DELETE_FAILED", ariguard_lab="true", ttl_expires=old),
        stack("deleting", "DELETE_IN_PROGRESS", ariguard_lab="true", ttl_expires=old),
        stack("young", "CREATE_COMPLETE", ariguard_lab="true", ttl_expires=new),
        stack("other", "CREATE_COMPLETE", ttl_expires=old),
    ]
    assert stacks_to_delete(stacks, NOW) == ["old", "failed"]


def instance(iid, state, **kv):
    return {"InstanceId": iid, "State": {"Name": state}, "Tags": tags(**kv)}


def test_instances_to_terminate():
    old = "2026-12-06T10:00:00+00:00"
    reservations = [
        {
            "Instances": [
                instance("i-stray", "running", ariguard_lab="true", ttl_expires=old),
                instance("i-stopped", "stopped", ariguard_lab="true", ttl_expires=old),
                instance("i-gone", "terminated", ariguard_lab="true", ttl_expires=old),
                {
                    "InstanceId": "i-stack",
                    "State": {"Name": "running"},
                    "Tags": tags(ariguard_lab="true", ttl_expires=old)
                    + [{"Key": "aws:cloudformation:stack-name", "Value": "old"}],
                },
            ]
        }
    ]
    assert instances_to_terminate(reservations, NOW) == ["i-stray", "i-stopped"]


class Pages:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **_):
        return self.pages


class Fake:
    def __init__(self, pages):
        self.pages, self.calls = pages, []

    def get_paginator(self, _):
        return Pages(self.pages)

    def delete_stack(self, **kw):
        self.calls.append(("delete_stack", kw))

    def terminate_instances(self, **kw):
        self.calls.append(("terminate_instances", kw))


def test_handler():
    old = "2026-12-06T10:00:00+00:00"
    cfn = Fake([{"Stacks": [stack("old", "CREATE_COMPLETE", ariguard_lab="true", ttl_expires=old)]}])
    ec2 = Fake([{"Reservations": [{"Instances": [instance("i-1", "running", ariguard_lab="true")]}]}])
    got = handler({}, None, cfn=cfn, ec2=ec2, now=NOW)
    assert got == {"deleted_stacks": ["old"], "terminated_instances": ["i-1"]}
    assert cfn.calls == [("delete_stack", {"StackName": "old"})]
    assert ec2.calls == [("terminate_instances", {"InstanceIds": ["i-1"]})]

    ec2 = Fake([{"Reservations": []}])
    handler({}, None, cfn=Fake([{"Stacks": []}]), ec2=ec2, now=NOW)
    assert ec2.calls == [], "nothing to terminate: no call"
