**Unreleased**

* Ported MalShare actions to the Splunk SOAR SDK while preserving summaries, read-only metadata, and vault behavior.
* Normalized `list_hashes` outputs to top-level typed hash fields and `get_file` not-found output to `file_found`; legacy datapaths are not retained.
