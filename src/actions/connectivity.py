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
from soar_sdk.exceptions import ActionFailure

from ..asset import Asset
from ..client import MalshareError, is_md5_hash, parse_response, request


def _check_connectivity(api_key: str) -> None:
    try:
        response = request("getlistraw", api_key)
        entries = parse_response(response, "getlistraw")
    except MalshareError as error:
        raise ActionFailure(str(error)) from None

    if (
        not isinstance(entries, list)
        or not entries
        or not all(is_md5_hash(entry) for entry in entries)
    ):
        raise ActionFailure("Did not receive expected hash list")


def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    """Validate the asset configuration for connectivity using supplied configuration."""
    _check_connectivity(asset.api_key)
