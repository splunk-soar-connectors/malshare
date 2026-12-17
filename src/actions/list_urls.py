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
from soar_sdk.params import Params

from ..asset import Asset
from ..client import MalshareError, parse_response, request


class ListUrlsParams(Params):
    pass


class ListUrlsOutput(ActionOutput):
    source: str = OutputField(
        cef_types=["url", "file name"],
        example_values=["http://trelawnyrose.com/immcld.exe"],
        column_name="Source",
    )


class ListUrlsSummary(ActionOutput):
    source_count: int = OutputField(example_values=[862, 0])


def list_urls(
    params: ListUrlsParams, soar: SOARClient, asset: Asset
) -> list[ListUrlsOutput]:
    soar.set_message("")
    try:
        response = request("getsourcesraw", asset.api_key)
        entries = parse_response(response, "getsourcesraw")
    except MalshareError as error:
        raise ActionFailure(str(error)) from None

    if not isinstance(entries, list):
        raise ActionFailure("Could not process the source list response")
    sources = [url for url in entries if url[:4] == "http"]
    output = [ListUrlsOutput(source=url) for url in sources]
    soar.set_summary(ListUrlsSummary(source_count=len(output)))
    if not output:
        soar.set_message("No sources processed from the source list")
    return output
