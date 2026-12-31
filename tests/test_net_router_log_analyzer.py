import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from net_router_log_analyzer import analyse_lines, parse_line  # noqa: E402

SAMPLE_LINES = [
    "Jan  1 00:00:01 LAB-RTR1 %LINK-5-CHANGED: Interface GigabitEthernet0/1, changed state to down",
    "Jan  1 00:00:07 LAB-RTR1 %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to down",
    "Jan  1 00:00:12 LAB-RTR1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up",
    "Jan  1 00:01:00 LAB-RTR1 %SYS-5-CONFIG_I: Configured from console by lab-user",
    "a line that is not a device log at all",
    "",
]


class ParseLineTests(unittest.TestCase):
    def test_cisco_link_line(self):
        rec = parse_line(SAMPLE_LINES[0])
        self.assertEqual(rec["facility"], "LINK")
        self.assertEqual(rec["severity"], "5")
        self.assertEqual(rec["mnemonic"], "CHANGED")
        self.assertEqual(rec["interface"], "GigabitEthernet0/1")
        self.assertEqual(rec["host"], "LAB-RTR1")

    def test_blank_line(self):
        self.assertIsNone(parse_line("   "))

    def test_unparsed_line_still_returned(self):
        rec = parse_line("a line that is not a device log at all")
        self.assertEqual(rec["mnemonic"], "UNPARSED")


class AnalyseTests(unittest.TestCase):
    def test_counts_by_mnemonic_and_interface(self):
        result = analyse_lines(SAMPLE_LINES)
        self.assertEqual(result["total_parsed"], 5)
        self.assertEqual(result["unparsed_lines"], 1)
        self.assertEqual(result["by_mnemonic"]["CHANGED"], 1)
        self.assertEqual(result["by_mnemonic"]["UPDOWN"], 2)
        self.assertEqual(result["by_interface"]["GigabitEthernet0/1"], 3)

    def test_interface_filter(self):
        result = analyse_lines(SAMPLE_LINES, interface="GigabitEthernet0/1")
        self.assertEqual(result["total_parsed"], 3)

    def test_keyword_filter(self):
        result = analyse_lines(SAMPLE_LINES, keyword="changed state to down")
        self.assertEqual(result["total_parsed"], 2)


if __name__ == "__main__":
    unittest.main()
