**Unreleased**

* Ported MalShare actions to the Splunk SOAR SDK while preserving summaries, read-only metadata, and vault behavior.
* Normalized `list_hashes` outputs to top-level typed hash fields and `get_file` not-found output to `file_found`; legacy datapaths are not retained.
* Added the SDK Make Request action for MalShare's `api.php` endpoint; the asset supplies the API key, and requests must include a MalShare action parameter.
* Restored legacy table column labels for the `get_file` and `get_file_info` actions in SDK output metadata.
