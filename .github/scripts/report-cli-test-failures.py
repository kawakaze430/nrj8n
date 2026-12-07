"""Put failed CLI test names in GitHub check annotations."""

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def escape_message(message):
    return message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


report = Path(sys.argv[1])
if not report.is_file():
    print("::notice::The CLI test runner did not produce a JUnit report.")
    sys.exit(0)

failures = []
for case in ET.parse(report).iter("testcase"):
    if case.find("failure") is None and case.find("error") is None:
        continue
    failures.append(f"{case.get('classname', '')}: {case.get('name', 'unnamed test')}")

for failure in failures[:15]:
    print(f"::error title=CLI test failed::{escape_message(failure)}")
if len(failures) > 15:
    print(f"::notice::{len(failures) - 15} additional failed CLI tests are in the job log.")
if not failures:
    print("::notice::The JUnit report contains no failed test cases. Check the test runner exit.")
