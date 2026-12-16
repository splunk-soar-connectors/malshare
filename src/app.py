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
from soar_sdk.app import App

from .actions import register_actions
from .asset import Asset
from .make_request import make_request
from .test_connectivity import test_connectivity as check_connectivity


def create_app() -> App:
    app = App(
        name="MalShare",
        app_type="information",
        logo="logo_malshare.svg",
        logo_dark="logo_malshare_dark.svg",
        product_vendor="MalShare",
        product_name="MalShare",
        publisher="Splunk",
        appid="7729b756-27d2-4d46-87e2-443c9aad6813",
        fips_compliant=True,
        encrypt_cache_state=True,
        encrypt_ingest_state=True,
        asset_cls=Asset,
    )

    app.make_request()(make_request)

    @app.test_connectivity()
    def test_connectivity(soar: SOARClient, asset: Asset) -> None:
        """Validate the asset configuration for connectivity using supplied configuration."""
        check_connectivity(asset.api_key)

    return register_actions(app)


app = create_app()


if __name__ == "__main__":
    app.cli()
