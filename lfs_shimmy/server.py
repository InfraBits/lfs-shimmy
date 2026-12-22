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

import asyncio
import logging
from typing import Annotated

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette import status
from starlette.exceptions import HTTPException

from lfs_shimmy.auth import require_valid_user
from lfs_shimmy.models import (
    BatchRequest,
    BatchResponse,
    BatchResponseObject,
    DownloadActions,
    ErrorResponse,
    LFSObject,
    ObjectAction,
    ObjectError,
    Repository,
    UploadActions,
)
from lfs_shimmy.storage import PRESIGNED_URL_EXPIRES_IN, generate_presigned_url, get_object_size

logger = logging.getLogger(__name__)

app = FastAPI()


def _error_response(status_code: int, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    """Build an error response in the Git LFS format."""
    return JSONResponse(status_code=status_code, content=ErrorResponse(message=message).model_dump(), headers=headers)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    return _error_response(exc.status_code, str(exc.detail), exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    logger.warning("Invalid request: %s", exc.errors())
    return _error_response(status.HTTP_422_UNPROCESSABLE_CONTENT, "Invalid request")


async def _handle_object_upload(repository: Repository, lfs_object: LFSObject, verify_url: str) -> BatchResponseObject:
    """Generate pre-signed urls for an upload request, using the S3 API."""
    logger.info("Handling upload for %s: %s", repository.path, lfs_object.oid)

    # Per the batch API spec, actions are omitted for objects the server already has, so the client skips them
    if await asyncio.to_thread(get_object_size, repository, lfs_object.oid) is not None:
        logger.debug("Object already exists for %s: %s", repository.path, lfs_object.oid)
        return BatchResponseObject(oid=lfs_object.oid, size=lfs_object.size)

    return BatchResponseObject(
        oid=lfs_object.oid,
        size=lfs_object.size,
        actions=UploadActions(
            upload=ObjectAction(
                href=generate_presigned_url("put_object", repository, lfs_object),
                expires_in=PRESIGNED_URL_EXPIRES_IN,
            ),
            verify=ObjectAction(href=verify_url),
        ),
    )


async def _handle_object_download(repository: Repository, lfs_object: LFSObject) -> BatchResponseObject:
    """Generate pre-signed urls for a download request, using the S3 API."""
    logger.info("Handling download for %s: %s", repository.path, lfs_object.oid)

    if await asyncio.to_thread(get_object_size, repository, lfs_object.oid) is None:
        logger.warning("Missing object for %s: %s", repository.path, lfs_object.oid)
        return BatchResponseObject(
            oid=lfs_object.oid,
            size=lfs_object.size,
            error=ObjectError(code=status.HTTP_404_NOT_FOUND, message="Object missing from store"),
        )

    return BatchResponseObject(
        oid=lfs_object.oid,
        size=lfs_object.size,
        actions=DownloadActions(
            download=ObjectAction(
                href=generate_presigned_url("get_object", repository, lfs_object),
                expires_in=PRESIGNED_URL_EXPIRES_IN,
            )
        ),
    )


@app.post("/{project}/{repo}/objects/batch", response_model=None)
async def batch(
    project: str,
    repo: str,
    body: BatchRequest,
    request: Request,
    repository: Annotated[Repository, Depends(require_valid_user)],
) -> JSONResponse:
    """Git LFS API endpoint."""
    # We only implement the basic transfer adapter
    if "basic" not in body.transfers:
        logger.warning("Unsupported transfers type: %s", body.transfers)
        return _error_response(status.HTTP_422_UNPROCESSABLE_CONTENT, "Unsupported transfer method")

    if body.operation == "download":
        tasks = [_handle_object_download(repository, obj) for obj in body.objects]
    else:
        verify_url = str(request.url_for("verify", project=project, repo=repo))
        tasks = [_handle_object_upload(repository, obj, verify_url) for obj in body.objects]

    response = BatchResponse(transfer="basic", objects=await asyncio.gather(*tasks))
    return JSONResponse(content=response.model_dump(exclude_none=True))


@app.post("/{project}/{repo}/verify", response_model=None)
async def verify(
    body: LFSObject,
    repository: Annotated[Repository, Depends(require_valid_user)],
) -> Response:
    """Object verification API endpoint."""
    logger.info("Handling verification for %s: %s", repository.path, body.oid)

    size = await asyncio.to_thread(get_object_size, repository, body.oid)
    if size is None:
        return _error_response(status.HTTP_404_NOT_FOUND, "Object missing from store")
    if size != body.size:
        logger.warning("Size mismatch for %s: %s (%d != %d)", repository.path, body.oid, size, body.size)
        return _error_response(status.HTTP_422_UNPROCESSABLE_CONTENT, "Object size mismatch")
    return Response(status_code=status.HTTP_200_OK)
