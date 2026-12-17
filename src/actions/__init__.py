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
from collections.abc import Callable
from functools import wraps
from typing import TypeVar, cast

from soar_sdk.action_results import ActionOutput, ActionResult
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Params

from .connectivity import test_connectivity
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
from .make_request import make_request

ActionReturn = TypeVar("ActionReturn", bound=ActionOutput)


def _preserve_failure_parameters[ActionReturn: ActionOutput](
    action: Callable[..., ActionReturn], action_name: str
) -> Callable[..., ActionReturn]:
    """Keep action inputs in SDK failure results, matching legacy behavior."""

    @wraps(action)
    def wrapped(params: Params, *args: object, **kwargs: object) -> ActionReturn:
        try:
            return action(params, *args, **kwargs)
        except ActionFailure as error:
            error.set_action_name(action_name)
            return cast(
                ActionReturn,
                ActionResult(
                    status=False,
                    message=str(error),
                    param=params.model_dump(),
                ),
            )

    return wrapped


def register_actions(app: App) -> App:
    app.make_request()(make_request)
    app.test_connectivity()(test_connectivity)
    app.register_action(
        action=_preserve_failure_parameters(list_hashes, "list hashes"),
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
        action=_preserve_failure_parameters(list_urls, "list urls"),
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
        action=_preserve_failure_parameters(get_file_info, "get file info"),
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
        action=_preserve_failure_parameters(get_file, "get file"),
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
