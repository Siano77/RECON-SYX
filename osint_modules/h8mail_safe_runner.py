"""Execute h8mail in its own venv and emit only provider/count metadata."""
import contextlib
import io
import json
import sys

from h8mail.utils import run as h8run


SAFE_SOURCES = {
    "HIBP", "HUNTER_PUB", "HUNTER_RELATED", "EMAILREP", "SNUS", "LOCAL",
    "BC_PASS", "LEAKLOOKUP", "LKLP", "WLI", "SCYLLA", "DHASHD", "INTELX",
    "BREACHDR",
}


def main() -> int:
    if len(sys.argv) != 3:
        return 2
    target, config_path = sys.argv[1:]
    counts: dict[str, int] = {}

    def collect_safe_summary(results, hide=False):
        for item in results:
            for record in getattr(item, "data", []) or []:
                if not isinstance(record, (list, tuple)) or len(record) < 2:
                    continue
                label = str(record[0]).upper()
                source = next((candidate for candidate in SAFE_SOURCES if candidate in label), None)
                if source and record[1] not in (None, "", [], {}):
                    counts[source] = counts.get(source, 0) + 1

    h8run.print_results = collect_safe_summary
    args = h8run.parse_args([
        "--targets", target,
        "--config", config_path,
        "--skip-defaults",
    ])
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        h8run.h8mail(args)
    print("SAFE_SUMMARY:" + json.dumps(counts, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
