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

    content_type = response.headers.get("Content-Type", "unknown")
    is_html_response = "html" in content_type.lower()
    first_entry_length = (
        len(entries[0]) if isinstance(entries, list) and entries else None
    )

    if (
        not isinstance(entries, list)
        or not entries
        or first_entry_length != 32
        or is_html_response
    ):
        entry_count = len(entries) if isinstance(entries, list) else 0
        invalid_md5_entries = (
            sum(not is_md5_hash(entry) for entry in entries)
            if isinstance(entries, list)
            else None
        )
        content_type = content_type.split(";", maxsplit=1)[0].strip()
        content_type = (
            content_type.replace("\r", " ").replace("\n", " ")[:80] or "unknown"
        )
        raise ActionFailure(
            "Did not receive expected hash list "
            f"(HTTP {response.status_code}; content type={content_type}; "
            f"entries={entry_count}; first entry length={first_entry_length}; "
            f"invalid MD5 entries={invalid_md5_entries})"
        )


def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    """Validate the asset configuration for connectivity using supplied configuration."""
    _check_connectivity(asset.api_key)
