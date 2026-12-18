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
from io import BytesIO

import pytest
from requests import Response
from soar_sdk.exceptions import ActionFailure

from src.actions.list_hashes import _parse_filtered_entries
from src.client import parse_response


MD5 = "a" * 32
LATER_MD5 = "b" * 32
SHA1 = "c" * 40


def _filtered_entries(body: str) -> object:
    response = Response()
    response.status_code = 200
    response.encoding = "utf-8"
    response.raw = BytesIO(body.encode("utf-8"))
    return parse_response(response, "type")


@pytest.mark.parametrize("leading_whitespace", ["", " \r\n\t"])
def test_filtered_feed_rejects_a_json_object(leading_whitespace):
    body = leading_whitespace + '{ "value": ' + "1" * 32 + " }"

    with pytest.raises(ActionFailure, match="Could not process the hash list"):
        _parse_filtered_entries(_filtered_entries(body))


def test_filtered_feed_keeps_valid_rows_around_a_malformed_row():
    body = (
        f' \n[{{"md5": {{"md5": "{MD5}", "sha1": "{SHA1}"}}}}, '
        f'{{"md5": "invalid"}}, {{"md5": "{LATER_MD5}"}}]'
    )

    rows, invalid_count = _parse_filtered_entries(_filtered_entries(body))

    assert [row.md5 for row in rows] == [MD5, LATER_MD5]
    assert rows[0].sha1 == SHA1
    assert invalid_count == 1


def test_filtered_feed_accepts_an_empty_json_list():
    assert _parse_filtered_entries(_filtered_entries(" \r\n []")) == ([], 0)


def test_filtered_feed_accepts_legacy_plaintext():
    rows, invalid_count = _parse_filtered_entries(_filtered_entries(f" {MD5}\n"))

    assert [row.md5 for row in rows] == [MD5]
    assert invalid_count == 0
