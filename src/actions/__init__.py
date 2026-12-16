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
from soar_sdk.app import App

from .get_file import GetFileOutput, GetFileParams, GetFileSummary, get_file
from .get_file_info import (
    GetFileInfoOutput,
    GetFileInfoParams,
    GetFileInfoSummary,
    get_file_info,
)
from .list_hashes import (
    ListHashesOutput,
    ListHashesParams,
    ListHashesSummary,
    list_hashes,
)
from .list_urls import ListUrlsOutput, ListUrlsParams, ListUrlsSummary, list_urls


def register_actions(app: App) -> App:
    app.register_action(
        action=list_hashes,
        name="list hashes",
        identifier="list_hashes",
        description="List the MD5 hashes from the past 24 hours",
        action_type="investigate",
        read_only=True,
        params_class=ListHashesParams,
        output_class=ListHashesOutput,
        summary_type=ListHashesSummary,
        render_as="table",
    )
    app.register_action(
        action=list_urls,
        name="list urls",
        identifier="list_urls",
        description="List the sample sources from the past 24 hours",
        action_type="investigate",
        read_only=True,
        params_class=ListUrlsParams,
        output_class=ListUrlsOutput,
        summary_type=ListUrlsSummary,
        render_as="table",
    )
    app.register_action(
        action=get_file_info,
        name="get file info",
        identifier="get_file_info",
        description="Get the file details associated with a hash",
        action_type="investigate",
        read_only=True,
        params_class=GetFileInfoParams,
        output_class=GetFileInfoOutput,
        summary_type=GetFileInfoSummary,
        render_as="table",
    )
    app.register_action(
        action=get_file,
        name="get file",
        identifier="get_file",
        description="Get the file associated with a hash",
        action_type="investigate",
        read_only=False,
        params_class=GetFileParams,
        output_class=GetFileOutput,
        summary_type=GetFileSummary,
        render_as="table",
    )
    return app
