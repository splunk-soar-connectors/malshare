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
from pydantic import ValidationError
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import (
    MalshareError,
    is_hex_digest,
    parse_raw_hash_list,
    parse_response,
    request,
)

_HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}


class ListHashesParams(Params):
    file_type: str | None = Param(description="The file type to retrieve hashes for")


class ListHashesOutput(ActionOutput):
    md5: str | None = OutputField(
        cef_types=["md5"],
        example_values=["64584e3e6a53cf2b078f363575826c8b"],  # pragma: allowlist secret
        column_name="MD5",
    )
    sha1: str | None = OutputField(
        cef_types=["sha1"],
        example_values=[
            "7d6f0f1f281bbc1446fcb8f42213c0d542557375"  # pragma: allowlist secret
        ],
    )
    sha256: str | None = OutputField(
        cef_types=["sha256"],
        example_values=[
            "bdf3eac218cda881ec145d4b3c650fc26b5fe434dcefc971686819f85447f334"  # pragma: allowlist secret
        ],
    )


class ListHashesSummary(ActionOutput):
    hash_count: int = OutputField(example_values=[485, 0])


def _parse_filtered_entries(entries: object) -> tuple[list[ListHashesOutput], int]:
    if not isinstance(entries, list):
        raise ActionFailure("Could not process the hash list response")
    output = []
    invalid_count = 0
    for entry in entries:
        if isinstance(entry, str):
            normalized = {"md5": entry}
        elif isinstance(entry, dict):
            # Normalize typed hashes to top-level fields supported by the SDK.
            nested_hashes = entry.get("md5")
            values = (
                {**entry, **nested_hashes} if isinstance(nested_hashes, dict) else entry
            )
            normalized = {key: values[key] for key in _HASH_LENGTHS if key in values}
        else:
            invalid_count += 1
            continue

        if not normalized or any(
            not is_hex_digest(value, _HASH_LENGTHS[key])
            for key, value in normalized.items()
        ):
            invalid_count += 1
            continue
        try:
            output.append(ListHashesOutput(**normalized))
        except ValidationError:
            invalid_count += 1
    return output, invalid_count


def list_hashes(
    params: ListHashesParams, soar: SOARClient, asset: Asset
) -> list[ListHashesOutput]:
    soar.set_message("")
    try:
        if params.file_type:
            response = request("type", asset.api_key, [("type", params.file_type)])
            output, invalid_count = _parse_filtered_entries(
                parse_response(response, "type")
            )
        else:
            response = request("getlistraw", asset.api_key)
            hashes, invalid_count = parse_raw_hash_list(
                response.text, status_code=response.status_code
            )
            output = [ListHashesOutput(md5=md5) for md5 in hashes]
    except MalshareError as error:
        raise ActionFailure(str(error)) from None

    count = len(output)
    soar.set_summary(ListHashesSummary(hash_count=count))
    if invalid_count:
        soar.set_message(f"Skipped {invalid_count} malformed hash row(s)")
    elif not count:
        soar.set_message("No hashes processed from hash list")
    return output
