# Roadmap

Ideas to improve AutoRecon, the most useful first. An idea moves to **Done** with the version that brings it.

## Done

### Engine 1.5.0

- **Compare two scans of a target.** The report says what is new, what is still there, what is no longer found, and what this scan could not check again, with the reason. A problem is never called "no longer found" when its check did not run.
- **Sort the findings.** Each one can be confirmed, set as a false positive or accepted as a risk, with a note. The decision is kept for the next scans and shown in the PDF. A finding that was set aside comes back if it becomes more serious.
- **Explain how to fix.** Each type of finding says what it means, the steps to fix it, an example of configuration or code, and how to check the fix. In English or in French, like the report.
- **Keep and read the previous scans.** Every scan of a target is kept as a ZIP archive in its `backup` folder, checked before the originals are removed. The app and the CLI open them without extracting anything.
- **Read the reports in the app.** PDF, images and text files open in the app, without a browser or another program.
- **Order the CVEs by real danger.** Those used in real attacks come first (CISA), then those likely to be attacked soon (EPSS), then the most severe.
- **Finish an interrupted scan.** The hosts already done are kept, and only the others are scanned.
- **Sign in with a cookie or a token.** For sites with two-factor sign-in or SSO.
- **Test sites made of scripts.** The addresses and the screens that only the scripts know are read and tested.
- **Say when a site stops answering.** The checks that ran meanwhile are marked as incomplete, instead of "nothing found".
- **Measure the detection.** `tests/detection/measure.py` scans Juice Shop in a local container. The result is in [DETECTION.md](DETECTION.md).

## Next

| Idea | Why | Where to start |
|------|-----|----------------|
| **Export to CSV and Markdown** | To put the findings in a ticket tool or a wiki | `core/findings.py` gives one list for every type of finding |
| **Test APIs** | Many sites are now an API behind a page | Read an OpenAPI or Swagger file, and detect GraphQL |
| **Test the forms sent by scripts** | A login that sends JSON is not tested for SQL injection: Juice Shop shows it | `core/script_links.py` finds the address, the names of the fields are still missing |
| **Schedule scans, with an alert** | To hear about a new problem without looking | The comparison already knows what is new: only send that |
| **Tell that a new version exists** | People keep an old version without knowing | Ask GitHub for the last release, with a setting to turn it off |

## Under the hood

- **Split `core/orchestrator.py` by step.** It is over 1,300 lines, and every new check makes it longer.
- **Measure the detection on more sites.** Juice Shop only shows one kind of site. An older PHP site, such as DVWA, would show the others.
