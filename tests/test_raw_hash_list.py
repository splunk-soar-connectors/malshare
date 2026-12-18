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
import pytest

from src.client import MalshareError, parse_raw_hash_list


MD5 = "a" * 32
OTHER_MD5 = "B" * 32
SHA1 = "c" * 40
SHA256 = "D" * 64


def test_raw_feed_returns_one_md5_per_row():
    body = f"{MD5}\t{SHA1} {SHA256}\r\n\r\n  {OTHER_MD5}  \r\n"

    assert parse_raw_hash_list(body, status_code=200) == ([MD5, OTHER_MD5], 0)


def test_raw_feed_counts_malformed_rows_without_discarding_valid_rows():
    body = (
        f"{MD5} {SHA1} {SHA256}\n"
        f"{MD5} {'z' * 40} {SHA256}\n"
        f"{MD5} {SHA256} {SHA1}\n"
        f"{MD5} {SHA1}\n"
        f"{OTHER_MD5}\n"
    )

    assert parse_raw_hash_list(body, status_code=200) == ([MD5, OTHER_MD5], 3)


@pytest.mark.parametrize(
    ("body", "status_code"),
    [
        (" \r\n\t", 200),
        ("z" * 32, 200),
        (f"<html>\n{MD5}\n</html>", 200),
        (f"{MD5}\n<div>Unexpected page fragment</div>", 200),
        (f"{MD5} {SHA1} {SHA256}", 403),
    ],
)
def test_raw_feed_rejects_unexpected_responses(body, status_code):
    with pytest.raises(MalshareError, match="Did not receive expected hash list"):
        parse_raw_hash_list(body, status_code=status_code)
