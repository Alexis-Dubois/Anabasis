import io
import json
import unittest

from rename import (
    process_request,
    recover_function_name,
    serve_requests,
)


class FixedModel:
    def __init__(self, generated_code):
        self.generated_code = generated_code
        self.messages = None

    def generate(self, messages, progress_callback=None, custom_prompt=""):
        self.messages = messages
        if progress_callback is not None:
            progress_callback({"prompt_tokens": 12, "custom_prompt_tokens": len(custom_prompt)})
        return self.generated_code, 0.125


class RecoverFunctionNameTests(unittest.TestCase):
    def test_extracts_name_after_model_comment_and_namespace(self):
        code = (
            "/* ns::old_name() [clone .cold] */\n"
            "void ns::BSpline::controlPoints(void) { return; }\n"
        )
        self.assertEqual(recover_function_name(code), "controlPoints")

    def test_rejects_non_function_output(self):
        self.assertIsNone(recover_function_name("not valid generated code"))

    def test_request_returns_function_and_variable_names(self):
        request = {
            "function": {
                "name": "FUN_00401000",
                "decompilation": "int FUN_00401000(int param_1) { return param_1 + 1; }",
            },
            "variables": [{"id": "0", "name": "param_1"}],
            "compiler": "gcc",
            "opt": "O2",
        }
        model = FixedModel(
            "```c\nint increment(int value) { return value + 1; }\n```"
        )

        response = process_request(model, request)

        self.assertEqual(response["function_name"], "increment")
        self.assertEqual(response["inference_seconds"], 0.125)
        self.assertEqual(response["renames"], [{"id": "0", "name": "value"}])
        self.assertIn("Optimization: -O2", model.messages[1]["content"])
        self.assertIn(
            "as Ghidra would show it with full debug information",
            model.messages[1]["content"],
        )

    def test_request_recovers_parameter_and_local_variable_names(self):
        request = {
            "function": {
                "name": "FUN_00401000",
                "decompilation": (
                    "int FUN_00401000(int param_1) { "
                    "int iVar1 = param_1 + 1; return iVar1; }"
                ),
            },
            "variables": [
                {"id": "0", "name": "param_1", "parameter": True},
                {"id": "1", "name": "iVar1", "parameter": False},
            ],
        }
        model = FixedModel(
            "int increment(int value) { int result = value + 1; return result; }"
        )

        response = process_request(model, request)

        self.assertEqual(
            response["renames"],
            [
                {"id": "0", "name": "value"},
                {"id": "1", "name": "result"},
            ],
        )

    def test_request_preserves_user_defined_function_and_parameter_names(self):
        request = {
            "function": {
                "name": "user_function",
                "user_defined": True,
                "decompilation": (
                    "int user_function(int chosen_name, int iVar1) { "
                    "int chosen_local = iVar1; "
                    "return chosen_name + chosen_local; }"
                ),
            },
            "variables": [
                {"id": "0", "name": "chosen_name", "parameter": True,
                 "user_defined": True},
                {"id": "1", "name": "iVar1", "parameter": True,
                 "user_defined": False},
                {"id": "2", "name": "chosen_local", "parameter": False,
                 "user_defined": True},
            ],
        }
        model = FixedModel(
            "int better_name(int changed, int count) { "
            "int changed_local = count; return changed + changed_local; }"
        )

        response = process_request(model, request)

        self.assertIsNone(response["function_name"])
        self.assertEqual(response["renames"], [{"id": "1", "name": "count"}])
        self.assertIn("function name \"user_function\"", model.messages[1]["content"])
        self.assertIn("parameter name \"chosen_name\"", model.messages[1]["content"])
        self.assertIn("local variable name \"chosen_local\"", model.messages[1]["content"])

    def test_request_can_recover_a_function_without_variables(self):
        request = {
            "function": {
                "name": "FUN_00401000",
                "decompilation": "void FUN_00401000(void) { return; }",
            },
            "variables": [],
        }
        model = FixedModel("void initialize(void) { return; }")

        response = process_request(model, request)

        self.assertEqual(response["function_name"], "initialize")
        self.assertEqual(response["renames"], [])

    def test_request_appends_custom_prompt_context(self):
        request = {
            "function": {
                "name": "FUN_00401000",
                "decompilation": "void FUN_00401000(void) { return; }",
            },
            "variables": [],
            "custom_prompt": "This is a CRC32 lookup routine.",
        }
        model = FixedModel("void initialize(void) { return; }")
        progress = []

        process_request(model, request, progress_callback=progress.append)

        self.assertIn(
            "Additional user-provided context:\nThis is a CRC32 lookup routine.",
            model.messages[1]["content"],
        )
        self.assertEqual(progress[0]["custom_prompt_tokens"], len(request["custom_prompt"]))

    def test_server_processes_multiple_requests_after_one_ready_message(self):
        requests = [
            {
                "function": {
                    "name": f"FUN_{index}",
                    "decompilation": f"void FUN_{index}(void) {{ return; }}",
                },
                "variables": [],
            }
            for index in range(2)
        ]
        input_stream = io.StringIO(
            "".join(json.dumps(request) + "\n" for request in requests)
        )
        output_stream = io.StringIO()

        serve_requests(FixedModel("void initialize(void) { return; }"),
                       input_stream, output_stream)

        responses = [json.loads(line) for line in output_stream.getvalue().splitlines()]
        self.assertEqual(responses[0], {"ready": True})
        self.assertEqual(len(responses), 5)
        self.assertEqual(responses[1]["event"], "token_progress")
        self.assertEqual(responses[1]["prompt_tokens"], 12)
        self.assertNotIn("generated_tokens", responses[1])
        self.assertEqual(responses[2]["function_name"], "initialize")
        self.assertEqual(responses[2]["inference_seconds"], 0.125)
        self.assertEqual(responses[3]["event"], "token_progress")
        self.assertEqual(responses[4]["function_name"], "initialize")


if __name__ == "__main__":
    unittest.main()
