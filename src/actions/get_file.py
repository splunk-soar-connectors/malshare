# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import hashlib
import re

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import (
    ActionOutput,
    OutputField,
    PermissiveActionOutput,
)
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import MalshareError, parse_response, request


class GetFileParams(Params):
    hash: str = Param(
        description="The hash of the file to be queried",
        primary=True,
        cef_types=["sha256", "sha1", "md5"],
    )


class GetFileOutput(ActionOutput):
    file_found: bool = OutputField(example_values=[True, False])
    name: str | None = OutputField(
        cef_types=["md5"],
        example_values=["c1736b814389cb6602329186c8181b35"],  # pragma: allowlist secret
        column_name="HASH",
    )
    vault_id: str | None = OutputField(
        cef_types=["sha1", "vault id"],
        example_values=[
            "db0680862044d6c60a410388c93955c2c757002f"  # pragma: allowlist secret
        ],
        column_name="VAULT ID",
    )


class GetFileSummary(PermissiveActionOutput):
    file_found: bool = OutputField(example_values=[True, False])
    vault_id: str | None = OutputField(
        cef_types=["sha1", "vault id"],
        example_values=[
            "51fbcaba1f6832dae1d3b8060a874e71c52e93c8"  # pragma: allowlist secret
        ],
    )
    name: str | None = OutputField(
        cef_types=["md5"],
        example_values=["ec091d840d8e6e179804cf5a2ea81e58"],  # pragma: allowlist secret
    )


def _sample_matches_hash(content: bytes, sample_hash: str) -> bool:
    algorithm = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(sample_hash))
    if algorithm is None:
        return False
    digest = hashlib.new(algorithm, content, usedforsecurity=False).hexdigest()
    return digest.casefold() == sample_hash.casefold()


def _safe_vault_error_detail(error: Exception, api_key: str, sample_hash: str) -> str:
    detail = str(error)
    for sensitive_value in (api_key, sample_hash):
        if sensitive_value:
            detail = detail.replace(sensitive_value, "[redacted]")
    detail = re.sub(r"https?://\S+", "[URL redacted]", detail)
    detail = " ".join(detail.split())[:240]
    return detail or type(error).__name__


def get_file(params: GetFileParams, soar: SOARClient, asset: Asset) -> GetFileOutput:
    soar.set_message("")
    try:
        response = request(f"getfile&hash={params.hash}", asset.api_key)
        content = parse_response(response, f"getfile&hash={params.hash}")
    except MalshareError as error:
        raise ActionFailure(str(error)) from None

    if content is None:
        soar.set_summary(GetFileSummary(file_found=False))
        soar.set_message("Sample not found by hash")
        return GetFileOutput(file_found=False, name=params.hash)
    if not isinstance(content, bytes):
        raise ActionFailure("Could not process the downloaded sample")
    if not _sample_matches_hash(content, params.hash):
        if "sample not found by hash" in response.text.lower():
            soar.set_summary(GetFileSummary(file_found=False))
            soar.set_message("Sample not found by hash")
            return GetFileOutput(file_found=False, name=params.hash)
        raise ActionFailure(
            "Downloaded content does not match the requested sample hash"
        )

    try:
        vault_id = soar.vault.create_attachment(
            container_id=soar.get_executing_container_id(),
            file_content=content,
            file_name=params.hash,
        )
    except Exception as error:
        reason = _safe_vault_error_detail(error, asset.api_key, params.hash)
        raise ActionFailure(
            f"Unable to add downloaded file to the SOAR vault: {reason}"
        ) from None

    soar.set_summary(
        GetFileSummary(file_found=True, vault_id=vault_id, name=params.hash)
    )
    return GetFileOutput(file_found=True, vault_id=vault_id, name=params.hash)
