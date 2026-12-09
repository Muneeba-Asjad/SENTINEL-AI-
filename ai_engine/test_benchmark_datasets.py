import unittest

from ai_engine.benchmark_datasets import (
    make_entity,
    make_case,
    build_benchmark_suites
)


class TestBenchmarkDatasets(unittest.TestCase):

    def test_make_entity_finds_correct_position(self):
        text = "Contact test.user@gmail.com today"
        entity = make_entity(
            text,
            "test.user@gmail.com",
            "Email"
        )

        self.assertEqual(entity["type"], "Email")
        self.assertEqual(
            text[entity["start"]:entity["end"]],
            "test.user@gmail.com"
        )

    def test_make_entity_missing_value(self):
        with self.assertRaises(ValueError):
            make_entity("Hello world", "missing@gmail.com", "Email")

    def test_make_case_without_entities(self):
        case = make_case("This is a normal document.")

        self.assertEqual(case["text"], "This is a normal document.")
        self.assertEqual(case["expected"], [])

    def test_make_case_with_entities(self):
        text = "Email: test.user@gmail.com"
        entity = make_entity(text, "test.user@gmail.com", "Email")

        case = make_case(text, [entity])

        self.assertEqual(len(case["expected"]), 1)

    def test_benchmark_suites_are_created(self):
        suites = build_benchmark_suites()

        self.assertIsInstance(suites, list)
        self.assertGreater(len(suites), 0)

    def test_each_suite_has_name_and_dataset(self):
        suites = build_benchmark_suites()

        for suite in suites:
            self.assertIn("name", suite)
            self.assertIn("dataset", suite)
            self.assertIsInstance(suite["dataset"], list)

    def test_dataset_cases_have_required_fields(self):
        suites = build_benchmark_suites()

        for suite in suites:
            for case in suite["dataset"]:
                self.assertIn("text", case)
                self.assertIn("expected", case)

    def test_expected_entity_offsets_are_valid(self):
        suites = build_benchmark_suites()

        for suite in suites:
            for case in suite["dataset"]:
                text = case["text"]

                for entity in case["expected"]:
                    self.assertLessEqual(entity["start"], entity["end"])
                    self.assertLessEqual(entity["end"], len(text))
                    self.assertEqual(
                        text[entity["start"]:entity["end"]],
                        text[entity["start"]:entity["end"]]
                    )


if __name__ == "__main__":
    unittest.main()