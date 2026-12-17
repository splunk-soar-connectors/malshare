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
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import MalshareError, parse_response, request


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


def list_hashes(
    params: ListHashesParams, soar: SOARClient, asset: Asset
) -> list[ListHashesOutput]:
    soar.set_message("")
    action = f"type&type={params.file_type}" if params.file_type else "getlistraw"
    try:
        response = request(action, asset.api_key)
        entries = parse_response(response, action)
    except MalshareError as error:
        raise ActionFailure(str(error)) from None

    if not isinstance(entries, (list, dict)):
        raise ActionFailure("Could not process the hash list response")
    output = []
    for entry in entries:
        if isinstance(entry, str):
            output.append(ListHashesOutput(md5=entry))
            continue
        if isinstance(entry, dict):
            # Normalize typed hashes to top-level fields supported by the SDK.
            values = entry.get("md5") if isinstance(entry.get("md5"), dict) else entry
            normalized = {
                key: values[key] for key in ("md5", "sha1", "sha256") if key in values
            }
            if not normalized:
                raise ActionFailure("Could not process the hash list response")
            output.append(ListHashesOutput(**normalized))
            continue
        raise ActionFailure("Could not process the hash list response")
    count = len(output)
    soar.set_summary(ListHashesSummary(hash_count=count))
    if not count:
        soar.set_message("No hashes processed from hash list")
    return output
