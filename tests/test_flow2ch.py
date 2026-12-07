import importlib.util
import json
import os
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FLOW2CH_PATH = os.path.join(REPO_ROOT, "flow2ch.py")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


flow2ch = load_module("net8_flow2ch", FLOW2CH_PATH)


class TestParseJsonRecords(unittest.TestCase):
    def test_single_object(self):
        self.assertEqual(list(flow2ch.parse_json_records('{"a": 1}')), [{"a": 1}])

    def test_two_joined(self):
        line = json.dumps({"a": 1}) + json.dumps({"b": 2})
        self.assertEqual(list(flow2ch.parse_json_records(line)), [{"a": 1}, {"b": 2}])

    def test_three_joined_with_whitespace(self):
        objs = [{"a": 1}, {"b": 2}, {"c": 3}]
        line = " ".join(json.dumps(o) for o in objs)
        self.assertEqual(list(flow2ch.parse_json_records(line)), objs)

    def test_truncated_tail_keeps_good_prefix(self):
        good = [{"a": 1}, {"b": 2}]
        line = "".join(json.dumps(o) for o in good) + '{"c":'
        collected = []
        with self.assertRaises(json.JSONDecodeError):
            for obj in flow2ch.parse_json_records(line):
                collected.append(obj)
        self.assertEqual(collected, good)

    def test_garbage_tail_keeps_good_prefix(self):
        good = [{"a": 1}]
        line = json.dumps(good[0]) + "not json"
        collected = []
        with self.assertRaises(json.JSONDecodeError):
            for obj in flow2ch.parse_json_records(line):
                collected.append(obj)
        self.assertEqual(collected, good)


if __name__ == "__main__":
    unittest.main()
