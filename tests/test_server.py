import base64
import hashlib
from urllib.parse import parse_qs, urlparse

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

from lfs_shimmy.config import ProjectSettings, settings
from lfs_shimmy.server import app
from lfs_shimmy.storage import get_s3_client

BUCKET = "lfs-bucket"
EXISTING_OID = "a" * 64
MISSING_OID = "b" * 64


def _auth(username: str, password: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()}


AUTH = _auth("alice", "secret")


@pytest.fixture(autouse=True)
def s3(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setattr(settings, "users", {"alice": [hashlib.sha256(b"secret").hexdigest()], "bob": []})
    monkeypatch.setattr(
        settings,
        "projects",
        {"proj/repo": ProjectSettings(bucket_name=BUCKET, prefix="lfs", authorized_users=["alice"])},
    )

    with mock_aws():
        get_s3_client.cache_clear()
        client = boto3.client("s3")
        client.create_bucket(Bucket=BUCKET)
        client.put_object(Bucket=BUCKET, Key=f"lfs/repo/{EXISTING_OID}", Body=b"12345")
        yield client
    get_s3_client.cache_clear()


@pytest.fixture
def client():
    return TestClient(app)


def _batch(client, operation, objects, **extra):
    return client.post(
        "/proj/repo/objects/batch", json={"operation": operation, "objects": objects, **extra}, headers=AUTH
    )


def test_requires_auth(client):
    response = client.post("/proj/repo/objects/batch", json={"operation": "download", "objects": []})
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Basic")
    assert response.json() == {"message": "Unauthorized"}


def test_rejects_wrong_password(client):
    response = client.post(
        "/proj/repo/objects/batch", json={"operation": "download", "objects": []}, headers=_auth("alice", "nope")
    )
    assert response.status_code == 401


def test_unknown_project(client):
    response = client.post("/proj/other/objects/batch", json={"operation": "download", "objects": []}, headers=AUTH)
    assert response.status_code == 404


def test_transfers_defaults_to_basic(client):
    response = _batch(client, "download", [])
    assert response.status_code == 200
    assert response.json() == {"transfer": "basic", "objects": []}


def test_unsupported_transfer(client):
    response = _batch(client, "download", [], transfers=["tus"])
    assert response.status_code == 422
    assert response.json() == {"message": "Unsupported transfer method"}


@pytest.mark.parametrize(
    "body",
    [
        {"operation": "delete", "objects": []},
        {"operation": "upload", "objects": [{"oid": "../../other/" + "a" * 53, "size": 1}]},
        {"operation": "upload", "objects": [{"oid": "A" * 64, "size": 1}]},
        {"operation": "upload", "objects": [{"oid": MISSING_OID, "size": -1}]},
    ],
)
def test_invalid_request(client, body):
    response = client.post("/proj/repo/objects/batch", json=body, headers=AUTH)
    assert response.status_code == 422
    assert response.json() == {"message": "Invalid request"}


def test_download(client):
    response = _batch(client, "download", [{"oid": EXISTING_OID, "size": 5}, {"oid": MISSING_OID, "size": 5}])
    assert response.status_code == 200
    existing, missing = response.json()["objects"]

    assert f"/lfs/repo/{EXISTING_OID}" in existing["actions"]["download"]["href"]
    assert existing["actions"]["download"]["expires_in"] == 120
    assert "error" not in existing

    assert "actions" not in missing
    assert missing["error"] == {"code": 404, "message": "Object missing from store"}


def test_upload_new_object(client):
    response = _batch(client, "upload", [{"oid": MISSING_OID, "size": 42}])
    assert response.status_code == 200
    (obj,) = response.json()["objects"]

    upload = urlparse(obj["actions"]["upload"]["href"])
    assert upload.path.endswith(f"/lfs/repo/{MISSING_OID}")
    assert "content-length" in parse_qs(upload.query)["X-Amz-SignedHeaders"][0].split(";")
    assert obj["actions"]["verify"] == {"href": "http://testserver/proj/repo/verify"}


def test_upload_existing_object_is_skipped(client):
    response = _batch(client, "upload", [{"oid": EXISTING_OID, "size": 5}])
    assert response.status_code == 200
    assert response.json()["objects"] == [{"oid": EXISTING_OID, "size": 5, "authenticated": False}]


@pytest.mark.parametrize(
    ("oid", "size", "status_code"),
    [(EXISTING_OID, 5, 200), (EXISTING_OID, 6, 422), (MISSING_OID, 5, 404)],
)
def test_verify(client, oid, size, status_code):
    response = client.post("/proj/repo/verify", json={"oid": oid, "size": size}, headers=AUTH)
    assert response.status_code == status_code
