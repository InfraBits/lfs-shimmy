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

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, Field

from lfs_shimmy.config import ProjectSettings


@dataclass(frozen=True)
class Repository:
    """An authorised repository, along with the settings for the project it belongs to."""

    project: str
    name: str
    settings: ProjectSettings

    @property
    def path(self) -> str:
        return f"{self.project}/{self.name}"


class LFSObject(BaseModel):
    # Per https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md the oid is a lowercase hex sha256 hash.
    oid: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0)


class BatchRequest(BaseModel):
    transfers: list[str] = Field(default_factory=lambda: ["basic"])
    operation: Literal["upload", "download"]
    objects: list[LFSObject]


class ErrorResponse(BaseModel):
    message: str


class ObjectError(BaseModel):
    code: int
    message: str


class ObjectAction(BaseModel):
    href: str
    expires_in: int | None = None


class DownloadActions(BaseModel):
    download: ObjectAction


class UploadActions(BaseModel):
    upload: ObjectAction
    verify: ObjectAction


class BatchResponseObject(BaseModel):
    oid: str
    size: int
    actions: UploadActions | DownloadActions | None = None
    error: ObjectError | None = None
    authenticated: bool = Field(default=False)


class BatchResponse(BaseModel):
    transfer: str
    objects: list[BatchResponseObject]
