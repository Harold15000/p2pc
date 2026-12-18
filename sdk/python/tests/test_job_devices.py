# SPDX-License-Identifier: Apache-2.0
"""Job devices in the SDK (H2 spec §7.8, §11.6; SI-H2-23).

A job gets a host device only if it names it: ``devices=["kvm"]`` on ``jobs.create`` (``jobs.run``),
``estimate`` and ``services.run`` becomes ``resources.devices``. The names are a closed list
(only ``kvm``): anything else, a path among them, is refused before a request is sent. A call
without ``devices`` sends exactly the body it sent before the field existed.

Every call runs against ``httpx.MockTransport`` (``FakeServer``): no network.
"""

from __future__ import annotations

import typing
from typing import Any

import httpx
import pytest
from helpers import KEY, FakeServer, job_json, json_response, key_json, node_json, problem
from pydantic import ValidationError

import p2pc
from p2pc import AsyncClient, Client
from p2pc import models as m

IMAGE = "python:3.12-slim"
COMMAND = ["python", "-c", "print(6*7)"]
# The job of AC-H2-15: it opens the device read-write and asks for KVM's API version.
KVM_PROBE = [
    "python3",
    "-c",
    "import fcntl,os; print(fcntl.ioctl(os.open('/dev/kvm', os.O_RDWR), 0xAE00))",
]
ESTIMATE = {"feasible": True, "matching_nodes": 1, "would_queue": False, "units_per_hour": 1000}
NEW_KEY = "p2pc_sk_" + "z" * 12 + "_" + "s" * 43  # obviously fake, as in the other test files


def client_for(server: FakeServer) -> Client:
    return Client(
        api_url="http://p2pc.example.invalid:7477",
        api_key=KEY,
        http_client=httpx.Client(transport=httpx.MockTransport(server)),
    )


def aclient_for(server: FakeServer) -> AsyncClient:
    return AsyncClient(
        api_url="http://p2pc.example.invalid:7477",
        api_key=KEY,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(server)),
    )


def job_server() -> FakeServer:
    return (
        FakeServer()
        .on("POST", "/v1/jobs", json_response(job_json(), 201))
        .on("POST", "/v1/estimate", json_response(ESTIMATE))
    )


# --- a request without devices is unchanged --------------------------------------------------
def test_a_call_without_devices_sends_the_body_it_always_sent() -> None:
    """SI-H2-23: a job that did not ask names no device. Without ``devices``, with ``None`` and
    with an empty list, the body has no ``devices`` member at all: the bytes (and so the
    idempotency hash the hub computes) are those of a client that never knew the field."""
    before = {
        "image": IMAGE,
        "command": COMMAND,
        "resources": {"cpu": 1, "memory_mb": 1024, "gpu": 0},
    }
    for kwargs in ({}, {"devices": None}, {"devices": []}, {"devices": ()}):
        server = job_server()
        client = client_for(server)
        client.jobs.create(IMAGE, COMMAND, **kwargs)
        assert server.body() == before, kwargs
        assert b"devices" not in server.requests[-1].content
        client.jobs.run(IMAGE, COMMAND, **kwargs)
        assert server.body() == before, kwargs
        client.estimate(IMAGE, COMMAND, **kwargs)
        assert server.body() == before, kwargs
        client.services.run(IMAGE, COMMAND, ports=[8080], **kwargs)
        assert "devices" not in server.body()["resources"], kwargs
        assert server.body()["resources"] == before["resources"]
    assert "devices" not in m.Resources().model_dump(mode="json", exclude_none=True)
    assert "devices" not in m.JobSpec(image=IMAGE, command=COMMAND).to_wire()["resources"]


# --- asking for a device ----------------------------------------------------------------------
def test_devices_become_resources_devices_on_every_job_call() -> None:
    """SI-H2-23: the device a job asks for travels as ``resources.devices``, and nowhere else."""
    server = job_server()
    client = client_for(server)
    want = {"cpu": 1, "memory_mb": 1024, "gpu": 0, "devices": ["kvm"]}

    client.jobs.create("python:3.12-slim", KVM_PROBE, devices=["kvm"])
    assert server.body()["resources"] == want
    assert server.body()["command"] == KVM_PROBE
    assert set(server.body()) == {"image", "command", "resources"}
    client.jobs.run(IMAGE, COMMAND, devices=("kvm",))
    assert server.body()["resources"] == want
    client.estimate(IMAGE, COMMAND, devices=["kvm"])
    assert server.requests[-1].url.path == "/v1/estimate"
    assert server.body()["resources"] == want
    client.services.run(IMAGE, COMMAND, ports=[8080], devices=["kvm"])
    assert server.body()["kind"] == "service"
    assert server.body()["resources"] == want


@pytest.mark.asyncio
async def test_the_async_client_sends_the_same_bodies() -> None:
    """SI-H2-23, async client: the same ``resources.devices``, and the same unchanged body
    without it."""
    server = job_server()
    async with aclient_for(server) as client:
        await client.jobs.create(IMAGE, COMMAND, devices=["kvm"])
        assert server.body()["resources"]["devices"] == ["kvm"]
        await client.jobs.run(IMAGE, COMMAND, devices=["kvm"])
        assert server.body()["resources"]["devices"] == ["kvm"]
        await client.estimate(IMAGE, COMMAND, devices=["kvm"])
        assert server.body()["resources"]["devices"] == ["kvm"]
        await client.services.run(IMAGE, COMMAND, ports=[8080], devices=["kvm"])
        assert server.body()["resources"]["devices"] == ["kvm"]

        for kwargs in ({}, {"devices": None}, {"devices": []}):
            await client.jobs.create(IMAGE, COMMAND, **kwargs)
            assert server.body() == {
                "image": IMAGE,
                "command": COMMAND,
                "resources": {"cpu": 1, "memory_mb": 1024, "gpu": 0},
            }
            await client.estimate(IMAGE, COMMAND, **kwargs)
            assert "devices" not in server.body()["resources"]
            await client.services.run(IMAGE, COMMAND, ports=[8080], **kwargs)
            assert "devices" not in server.body()["resources"]


# --- the names are a closed list --------------------------------------------------------------
BAD_DEVICES: list[Any] = [
    ["fuse"],
    ["/dev/kvm"],
    ["/dev/sda"],
    ["KVM"],
    ["kvm "],
    [""],
    ["kvm", "kvm"],
    ["kvm", "fuse"],
    ["kvm"] * 5,
    [7],
    [None],
    "kvm",
]


@pytest.mark.parametrize("bad", BAD_DEVICES, ids=repr)
def test_a_name_outside_the_closed_list_is_refused_before_any_request(bad: Any) -> None:
    """SI-H2-23: only ``kvm`` exists. An unknown name, a path such as ``/dev/sda``, another
    spelling, a name twice, five names and a bare string are refused client-side: nothing the
    caller wrote can reach the hub as a device, let alone a node as a path."""
    server = job_server()
    client = client_for(server)
    with pytest.raises(ValidationError):
        client.jobs.create(IMAGE, COMMAND, devices=bad)
    with pytest.raises(ValidationError):
        client.estimate(IMAGE, COMMAND, devices=bad)
    with pytest.raises(ValidationError):
        client.services.run(IMAGE, COMMAND, ports=[8080], devices=bad)
    with pytest.raises(ValidationError):
        m.Resources.model_validate({"devices": bad})
    assert server.requests == []


@pytest.mark.asyncio
async def test_the_async_client_refuses_the_same_names() -> None:
    server = job_server()
    async with aclient_for(server) as client:
        for bad in (["fuse"], ["/dev/sda"], ["kvm", "kvm"], ["kvm"] * 5, "kvm"):
            with pytest.raises(ValidationError):
                await client.jobs.create(IMAGE, COMMAND, devices=bad)  # type: ignore[arg-type]
            with pytest.raises(ValidationError):
                await client.estimate(IMAGE, COMMAND, devices=bad)  # type: ignore[arg-type]
    assert server.requests == []


def test_a_refused_name_is_not_echoed_in_the_error() -> None:
    """The request models hide their input in errors: a refused name does not come back."""
    with pytest.raises(ValidationError) as caught:
        m.Resources.model_validate({"devices": ["/dev/sda"]})
    assert "/dev/sda" not in str(caught.value)


def test_the_closed_list_is_one_literal_shared_by_the_request_models() -> None:
    """SI-H2-23: the request side is typed ``Literal["kvm"]`` and the constant says the same,
    so adding a device is one visible change."""
    assert typing.get_args(m.JobDevice) == ("kvm",)
    assert frozenset({"kvm"}) == m.JOB_DEVICES
    assert p2pc.JOB_DEVICES is m.JOB_DEVICES
    for model, field in ((m.Resources, "devices"), (m.CreateApiKey, "allowed_devices")):
        items = model.model_json_schema()["properties"][field]["anyOf"][0]
        assert items["maxItems"] == 4, model
        inner = items["items"]
        assert inner.get("const") == "kvm" or inner.get("enum") == ["kvm"], model


# --- responses: plain strings -----------------------------------------------------------------
def test_a_job_shows_the_devices_it_asked_for() -> None:
    body = job_json()
    body["spec"]["resources"]["devices"] = ["kvm"]
    server = FakeServer().on("GET", "/v1/jobs/job_1", json_response(body))
    job = client_for(server).jobs.get("job_1")
    assert job.spec.resources.devices == ["kvm"]
    # A hub without the field (H1, or a job that asked for none): an empty list.
    plain = FakeServer().on("GET", "/v1/jobs/job_1", json_response(job_json()))
    assert client_for(plain).jobs.get("job_1").spec.resources.devices == []


def test_responses_keep_names_this_sdk_does_not_know() -> None:
    """A newer hub may list a device this SDK has no literal for: the response side is
    ``list[str]``, so the job, the node and the key still parse."""
    body = job_json()
    body["spec"]["resources"]["devices"] = ["kvm", "tpm"]
    node = node_json()
    node["inventory"]["devices"] = ["tpm", "kvm"]
    server = (
        FakeServer()
        .on("GET", "/v1/jobs/job_1", json_response(body))
        .on("GET", "/v1/nodes/node_1", json_response(node))
        .on(
            "GET",
            "/v1/keys",
            json_response({"items": [key_json(allowed_devices=["tpm"])], "next_cursor": None}),
        )
    )
    client = client_for(server)
    assert client.jobs.get("job_1").spec.resources.devices == ["kvm", "tpm"]
    assert client.nodes.get("node_1").inventory.devices == ["tpm", "kvm"]
    assert client.keys.list()[0].allowed_devices == ["tpm"]


def test_a_node_lists_the_devices_it_offers() -> None:
    node = node_json()
    node["inventory"]["devices"] = ["kvm"]
    server = (
        FakeServer()
        .on("GET", "/v1/nodes/node_1", json_response(node))
        .on("GET", "/v1/nodes/node_2", json_response(node_json("node_2")))
    )
    client = client_for(server)
    assert client.nodes.get("node_1").inventory.devices == ["kvm"]
    # An older agent, or an owner who did not turn a device on: none.
    assert client.nodes.get("node_2").inventory.devices == []


# --- keys: allowed_devices --------------------------------------------------------------------
def test_keys_create_sends_allowed_devices_only_when_asked() -> None:
    """SI-H2-23: only a key that lists ``kvm`` (or an ``admin`` key) may ask for it. Creating
    a key without ``allowed_devices`` sends the body it always sent."""
    created = key_json("zzzzzzzzzzzz", scopes=["jobs:write"], allowed_devices=["kvm"], key=NEW_KEY)
    server = FakeServer().on("POST", "/v1/keys", json_response(created, 201))
    client = client_for(server)
    key = client.keys.create(["jobs:write"], allowed_devices=["kvm"])
    assert server.body() == {"scopes": ["jobs:write"], "allowed_devices": ["kvm"]}
    assert key.allowed_devices == ["kvm"]

    for kwargs in ({}, {"allowed_devices": None}, {"allowed_devices": []}):
        client.keys.create(["jobs:write"], **kwargs)
        assert server.body() == {"scopes": ["jobs:write"]}, kwargs

    sent = len(server.requests)
    for bad in (["fuse"], ["/dev/sda"], ["kvm", "kvm"], ["kvm"] * 5, "kvm"):
        with pytest.raises(ValidationError):
            client.keys.create(["jobs:write"], allowed_devices=bad)  # type: ignore[arg-type]
    # `admin` already implies every device: the hub answers 422 to a list on an admin key.
    with pytest.raises(ValidationError, match="admin"):
        client.keys.create(["admin"], allowed_devices=["kvm"])
    with pytest.raises(ValidationError, match="admin"):
        client.keys.create(["jobs:write", "admin"], allowed_devices=["kvm"])
    assert len(server.requests) == sent
    client.keys.create(["admin"], allowed_devices=[])
    assert server.body() == {"scopes": ["admin"]}


@pytest.mark.asyncio
async def test_the_async_keys_create_sends_allowed_devices() -> None:
    created = key_json("zzzzzzzzzzzz", scopes=["jobs:write"], allowed_devices=["kvm"], key=NEW_KEY)
    server = FakeServer().on("POST", "/v1/keys", json_response(created, 201))
    async with aclient_for(server) as client:
        key = await client.keys.create(["jobs:write"], allowed_devices=["kvm"])
        assert server.body() == {"scopes": ["jobs:write"], "allowed_devices": ["kvm"]}
        assert key.allowed_devices == ["kvm"]
        await client.keys.create(["jobs:write"])
        assert server.body() == {"scopes": ["jobs:write"]}


def test_whoami_and_the_key_list_show_allowed_devices() -> None:
    me = {"account_id": "acc_1", "project_id": "prj_1", "key_id": "abcdefghijkl"}
    server = (
        FakeServer()
        .on(
            "GET",
            "/v1/whoami",
            json_response({**me, "scopes": ["jobs:write"], "allowed_devices": ["kvm"]}),
            # An admin key, a device, or a key with no device: the member is left out.
            json_response({**me, "scopes": ["admin"]}),
        )
        .on(
            "GET",
            "/v1/keys",
            json_response(
                {
                    "items": [key_json("k1", allowed_devices=["kvm"]), key_json("k2")],
                    "next_cursor": None,
                }
            ),
        )
    )
    client = client_for(server)
    assert client.whoami().allowed_devices == ["kvm"]
    assert client.whoami().allowed_devices == []
    assert [k.allowed_devices for k in client.keys.list()] == [["kvm"], []]


# --- the hub's refusals -----------------------------------------------------------------------
def test_a_key_that_may_not_ask_gets_a_permission_error_with_the_code() -> None:
    """SI-H2-23: ``403 job_device_not_allowed`` for a key without ``kvm`` in its
    ``allowed_devices``, and for every paired device."""
    refusal = problem(403, "job_device_not_allowed", "This caller may not ask for `kvm`.")
    server = FakeServer().on("POST", "/v1/jobs", refusal).on("POST", "/v1/estimate", refusal)
    client = client_for(server)
    with pytest.raises(p2pc.PermissionDeniedError) as caught:
        client.jobs.create(IMAGE, COMMAND, devices=["kvm"])
    assert (caught.value.status, caught.value.code) == (403, "job_device_not_allowed")
    with pytest.raises(p2pc.PermissionDeniedError) as caught:
        client.estimate(IMAGE, COMMAND, devices=["kvm"])
    assert caught.value.code == "job_device_not_allowed"


def test_unsupported_device_from_the_hub_is_an_unprocessable_error() -> None:
    """A hub with a shorter list than this SDK answers ``422 unsupported_device``; the field
    error's code is one the SDK lists."""
    body = {
        "type": "about:blank",
        "title": "Unprocessable Content",
        "status": 422,
        "detail": "see errors",
        "code": "unsupported_device",
        "errors": [
            {
                "field": "resources.devices[0]",
                "code": "unsupported_device",
                "message": "not a job device this hub supports",
            }
        ],
    }
    response = httpx.Response(422, headers={"content-type": "application/problem+json"}, json=body)
    server = FakeServer().on("POST", "/v1/jobs", response)
    with pytest.raises(p2pc.UnprocessableError) as caught:
        client_for(server).jobs.create(IMAGE, COMMAND, devices=["kvm"])
    err = caught.value
    assert (err.status, err.code) == (422, "unsupported_device")
    assert [(e.field, e.code) for e in err.errors] == [
        ("resources.devices[0]", "unsupported_device")
    ]
    assert "unsupported_device" in p2pc.FIELD_ERROR_CODES
