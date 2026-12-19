"""Checks for the acceptance criteria used by the CPU and parser drills."""

import importlib.util
import io
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("loki", Path(__file__).with_name("loki-cpu.py"))
loki = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loki)


class Delivery(unittest.TestCase):
    def check(self, *metrics, **kwargs):
        body = "\n".join(f"logagent_{line}" for line in metrics)
        agent = Mock()
        agent.poll.return_value = None
        with patch.object(urllib.request, "urlopen", side_effect=[io.BytesIO(body.encode())]), \
                patch.object(loki.time, "sleep"):
            return loki.wait_for_delivery(agent, 3, **kwargs)

    def test_delivery(self):
        sent = 'sink_sent_total{sink="loki"} 3'
        wire = 'loki_sent_bytes_total{sink="loki"} 123'
        self.assertEqual(self.check(sent, wire, verify="raw"), 123)
        with self.assertRaisesRegex(RuntimeError, "no compressed"):
            self.check(sent)
        with self.assertRaisesRegex(RuntimeError, "expected only 3"):
            self.check(sent, sent, wire)
        for name in ("sink_dropped", "records_dropped", "sink_errors", "sink_sent_unverified"):
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "delivery failed"):
                self.check(sent, wire, f'{name}_total{{reason="example"}} 1')

    def test_fanout_per_sink(self):
        destinations = ("loki", "es", "otlp")
        for totals in ((3, 3, 3), (3, 4, 2), (6, 3, 0)):
            metrics = [f'sink_sent_total{{sink="{s}"}} {n}' for s, n in zip(destinations, totals)]
            metrics.append('loki_sent_bytes_total{sink="loki"} 456')
            if totals == (3, 3, 3):
                self.assertEqual(self.check(*metrics, destinations=destinations), 456)
            else:
                with self.assertRaisesRegex(RuntimeError, "of 3 records"):
                    self.check(*metrics, destinations=destinations)

    def test_parser_counters(self):
        metrics = ('sink_sent_total{sink="loki"} 3', 'loki_sent_bytes_total{sink="loki"} 321',
                   'text_parsed_total{format="logfmt"} 3')
        self.assertEqual(self.check(*metrics, "fields_lifted_total 72", proxy="istio"), 321)
        with self.assertRaisesRegex(RuntimeError, "lifted 71"):
            self.check(*metrics, "fields_lifted_total 71", proxy="istio")
        for want in ("raw", "json"):
            with self.assertRaisesRegex(RuntimeError, "parsed 3"):
                self.check(*metrics, verify=want)
        with self.assertRaisesRegex(RuntimeError, "parsed 1"):
            self.check(*metrics, "json_parsed_total 1", verify="text")


class Output(unittest.TestCase):
    def test_single_deterministic_sample(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            loki.generate(root, "plain", 300, files=2)
            original = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}

            def push(binary, sample, expected, **kwargs):
                self.assertEqual(expected, 257)
                files = list(sample.glob("pods/*/*/0.log"))
                self.assertEqual(len(files), 1)
                self.assertEqual(files[0].read_bytes().count(b"\n"), expected)
                config = (sample / "config.yaml").read_text()
                self.assertIn("batch_entries: 257\n", config)
                url = config.split('url: "', 1)[1].split('"', 1)[0]
                req = urllib.request.Request(url, data=binary, headers={"Content-Encoding": "snappy"})
                with urllib.request.urlopen(req, timeout=2) as response:
                    self.assertEqual(response.status, 204)
                return 0, 0, len(binary)

            with patch.object(loki, "measure", side_effect=push):
                self.assertEqual(loki.verify_output(b"abc", b"abc", root, None, None, False), 257)
                with self.assertRaisesRegex(RuntimeError, "request changed"):
                    loki.verify_output(b"abc", b"abd", root, None, None, False)
            self.assertEqual(original, {p: p.read_bytes() for p in root.rglob("*") if p.is_file()})


if __name__ == "__main__":
    unittest.main()
