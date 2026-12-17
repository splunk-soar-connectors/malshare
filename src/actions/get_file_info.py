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
from soar_sdk.action_results import ActionOutput, OutputField, PermissiveActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import MalshareError, parse_response, request


class GetFileInfoParams(Params):
    hash: str = Param(
        description="The hash of the file to be queried",
        primary=True,
        cef_types=["sha256", "sha1", "md5"],
    )


class GetFileInfoOutput(PermissiveActionOutput):
    MD5: str = OutputField(
        cef_types=["md5"],
        example_values=["637015ee34d7a22de65b9eb24ed75105"],  # pragma: allowlist secret
        column_name="MD5",
    )
    SHA1: str = OutputField(
        cef_types=["sha1"],
        example_values=[
            "a4a0a781622de17cb20c4982d5e24efd674627d9"  # pragma: allowlist secret
        ],
        column_name="SHA1",
    )
    SHA256: str = OutputField(
        cef_types=["sha256"],
        example_values=[
            "dd598071d081d02bde1aadf7fcadd59c78e30a8307b552da8f6cce6c5c39fa78"  # pragma: allowlist secret
        ],
        column_name="SHA256",
    )
    SSDEEP: str = OutputField(
        example_values=[
            "768:CnIhn202izqt/rngcsP2u5BFs7PEA+NTIbBdz/7+0g8YaAAaiOIEOf3yb1f:Cni2ezMsums4A+NTs1Fq0a2ywf3c1f"
        ],
        column_name="SSDEEP",
    )
    F_TYPE: str = OutputField(
        example_values=["PE32"],
        column_name="FILE TYPE",
    )
    SOURCES: str = OutputField(
        cef_types=["file name", "url"],
        example_values=["http://top-rank.eu/dll.exe"],
        column_name="SOURCE",
    )


class GetFileInfoSummary(ActionOutput):
    file_info_found: bool = OutputField(example_values=[True, False])


def get_file_info(
    params: GetFileInfoParams, soar: SOARClient, asset: Asset
) -> list[GetFileInfoOutput]:
    soar.set_message("")
    try:
        response = request(f"details&hash={params.hash}", asset.api_key)
        details = parse_response(response, f"details&hash={params.hash}")
    except MalshareError as error:
        raise ActionFailure(str(error)) from None

    if details is None:
        soar.set_summary(GetFileInfoSummary(file_info_found=False))
        soar.set_message(f"Sample not found by hash {params.hash}")
        return []
    if not isinstance(details, dict):
        raise ActionFailure("Could not process the file information response")
    soar.set_summary(GetFileInfoSummary(file_info_found=True))
    return [GetFileInfoOutput(**details)]
