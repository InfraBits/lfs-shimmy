"""
LFS Shimmy

This is a simple API that creates pre-signed S3 URLs based on Git LFS requests,
it implements the Git LFS Batch API with the Basic transfer adapter.

MIT License

Copyright (c) 2026 Infra Bits

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

import logging
from functools import cache
from typing import Literal

import boto3
from botocore.client import BaseClient
from botocore.config import Config
from botocore.exceptions import ClientError

from lfs_shimmy.config import settings
from lfs_shimmy.models import LFSObject, Repository

logger = logging.getLogger(__name__)

PRESIGNED_URL_EXPIRES_IN = 120

# Matches the upper bound of asyncio's default executor, which the S3 calls run in.
MAX_S3_CONNECTIONS = 32


@cache
def get_s3_client() -> BaseClient:
    return boto3.session.Session().client(
        service_name="s3",
        use_ssl=True,
        region_name=settings.s3.region_name,
        endpoint_url=settings.s3.endpoint_url,
        aws_access_key_id=settings.s3.access_key_id,
        aws_secret_access_key=settings.s3.secret_access_key,
        # SigV4 is required for the Content-Length header to be included in pre-signed upload URLs.
        config=Config(signature_version="s3v4", max_pool_connections=MAX_S3_CONNECTIONS),
    )


def build_object_key(repository: Repository, oid: str) -> str:
    """Generate the S3 key (path) for a given object."""
    if repository.settings.prefix:
        return f"{repository.settings.prefix}/{repository.name}/{oid}"
    return f"{repository.name}/{oid}"


def get_object_size(repository: Repository, oid: str) -> int | None:
    """Return the size of a stored object, or None if it does not exist, using the S3 API."""
    try:
        response = get_s3_client().head_object(
            Bucket=repository.settings.bucket_name, Key=build_object_key(repository, oid)
        )
    except ClientError as e:
        if e.response["Error"]["Code"] == "404":
            return None
        raise
    return response["ContentLength"]


def generate_presigned_url(
    operation: Literal["get_object", "put_object"], repository: Repository, lfs_object: LFSObject
) -> str:
    """Generate a pre-signed S3 URL for the given operation."""
    params = {"Bucket": repository.settings.bucket_name, "Key": build_object_key(repository, lfs_object.oid)}
    if operation == "put_object":
        # Bind the upload to the declared size, so the client cannot store a different sized object
        params["ContentLength"] = lfs_object.size
    return get_s3_client().generate_presigned_url(operation, Params=params, ExpiresIn=PRESIGNED_URL_EXPIRES_IN)
