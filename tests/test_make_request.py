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
from soar_sdk.exceptions import ActionFailure

from src.actions.make_request import _parse_query_parameters


@pytest.mark.parametrize(
    "query",
    [
        None,
        "",
        " ",
        "type=PE32",
        "action=",
        "action=+++",
        "action=getlistraw&action=getlist",
        '{"action": "", "action": "getlistraw"}',
        '{"action": [null, "getlistraw"]}',
        '{"action": true}',
    ],
)
def test_query_requires_exactly_one_nonblank_action(query):
    with pytest.raises(ActionFailure, match="exactly one MalShare action"):
        _parse_query_parameters(query)


@pytest.mark.parametrize(
    "query",
    [
        "?action=type&type=PE32&type=ASCII",
        '{"action": "type", "type": ["PE32", "ASCII"]}',
        '{"action": ["type"], "type": ["PE32", "ASCII"]}',
    ],
)
def test_query_preserves_one_action_and_other_repeated_parameters(query):
    assert _parse_query_parameters(query) == [
        ("action", "type"),
        ("type", "PE32"),
        ("type", "ASCII"),
    ]
