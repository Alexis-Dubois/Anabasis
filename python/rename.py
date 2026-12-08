from __future__ import annotations

import argparse
import difflib
import json
import logging
import os
import re
import sys
import time
from pathlib import Path

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

try:
    from prompting import build_messages, extract_code
except ImportError:
    from .prompting import build_messages, extract_code


LOGGER = logging.getLogger("anabasis.rename")

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = SCRIPT_DIR / "configs" / "Anbasisv3.json"

IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
FUNCTION_DECLARATION_RE = re.compile(
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*(?:::\s*[A-Za-z_][A-Za-z0-9_]*)*"
    r"(?:\s*<[^;{}()]*>)?)\s*\("
)

# C keywords and common type keywords are not useful variable names.
C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default",
    "do", "double", "else", "enum", "extern", "float", "for", "goto",
    "if", "inline", "int", "long", "register", "restrict", "return",
    "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
    "union", "unsigned", "void", "volatile", "while", "_Bool",
    "_Complex", "_Imaginary",
}


def synchronize_cuda_devices():
    for device_index in range(torch.cuda.device_count()):
        torch.cuda.synchronize(device_index)


def check_gpu():
    if not torch.cuda.is_available():
        print(
            "ERROR: CUDA is unavailable. "
            "GPU inference cannot start.",
            file=sys.stderr
        )
        sys.exit(10)

    print(f"Using GPU: {torch.cuda.get_device_name(0)}", file=sys.stderr)


class RenameModel:
    def __init__(self, config_path: Path):
        with config_path.open("r", encoding="utf-8") as f:
            config = json.load(f)

        self.base_model_name = config["base_model"]

        finetune_path = Path(config["finetune_path"])
        if not finetune_path.is_absolute():
            finetune_path = SCRIPT_DIR / finetune_path

        self.adapter_path = finetune_path

        if not self.adapter_path.exists():
            raise FileNotFoundError(
                f"LoRA adapter not found: {self.adapter_path}"
            )

        LOGGER.info("Loading tokenizer: %s", self.base_model_name)

        self.tokenizer = AutoTokenizer.from_pretrained(
            self.adapter_path,
            trust_remote_code=True,
        )

        if self.tokenizer.pad_token is None:
            self.tokenizer.pad_token = self.tokenizer.eos_token

        LOGGER.info("Loading base model: %s", self.base_model_name)

        self.model = AutoModelForCausalLM.from_pretrained(
            self.base_model_name,
            device_map="auto",
            torch_dtype="auto",
            trust_remote_code=True,
        )

        LOGGER.info("Loading LoRA adapter: %s", self.adapter_path)

        self.model = PeftModel.from_pretrained(
            self.model,
            str(self.adapter_path),
        )

        self.model.eval()

        LOGGER.info("Model loaded successfully.")

    @torch.inference_mode()
    def generate(self, messages: list[dict], progress_callback=None,
                 custom_prompt: str = "") -> tuple[str, float]:
        prompt = self.tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True,
        )

        inputs = self.tokenizer(
            prompt,
            return_tensors="pt",
        )

        # With device_map="auto", send inputs to the model's input device.
        input_device = self.model.get_input_embeddings().weight.device
        inputs = {k: v.to(input_device) for k, v in inputs.items()}
        prompt_tokens = int(inputs["input_ids"].shape[-1])
        if progress_callback is not None:
            custom_prompt_tokens = len(
                self.tokenizer.encode(custom_prompt.strip(), add_special_tokens=False)
            ) if custom_prompt.strip() else 0
            progress_callback({
                "prompt_tokens": prompt_tokens,
                "custom_prompt_tokens": custom_prompt_tokens,
            })

        synchronize_cuda_devices()
        started = time.perf_counter()
        output = self.model.generate(
            **inputs,
            max_new_tokens=2048,
            do_sample=False,
            repetition_penalty=1.1,
            pad_token_id=self.tokenizer.pad_token_id,
            eos_token_id=self.tokenizer.eos_token_id,
        )
        synchronize_cuda_devices()
        inference_seconds = time.perf_counter() - started

        generated_tokens = output[0][inputs["input_ids"].shape[1]:]

        generated_text = self.tokenizer.decode(
            generated_tokens,
            skip_special_tokens=True,
        )

        return extract_code(generated_text), inference_seconds


def tokenize_c(code: str) -> list[str]:
    """Tokenize identifiers and punctuation sufficiently for name alignment."""
    token_pattern = re.compile(
        r"[A-Za-z_][A-Za-z0-9_]*"
        r"|(?:0[xX][0-9A-Fa-f]+)"
        r"|(?:[0-9]+)"
        r"|(?:->|==|!=|<=|>=|&&|\|\||<<|>>|\+\+|--)"
        r"|[^\s]"
    )
    return token_pattern.findall(code)


def recover_variable_names(
    original_code: str,
    generated_code: str,
    variables: list[dict],
) -> dict[str, str]:
    """
    Recover variable substitutions by comparing the original and generated
    code. Only variables known to Ghidra are returned.
    """
    known_names = {
        variable["name"]
        for variable in variables
        if (
            not variable.get("user_defined", False) and
            isinstance(variable.get("name"), str)
        )
    }

    original_tokens = tokenize_c(original_code)
    generated_tokens = tokenize_c(generated_code)

    matcher = difflib.SequenceMatcher(
        None,
        original_tokens,
        generated_tokens,
        autojunk=False,
    )

    candidates: dict[str, dict[str, int]] = {}

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "replace":
            continue

        old_tokens = original_tokens[i1:i2]
        new_tokens = generated_tokens[j1:j2]

        # A direct token substitution is the strongest evidence of a rename.
        if len(old_tokens) != len(new_tokens):
            continue

        for old, new in zip(old_tokens, new_tokens):
            if old not in known_names:
                continue

            if not IDENTIFIER_RE.fullmatch(new):
                continue

            if new in C_KEYWORDS:
                continue

            if old == new:
                continue

            candidates.setdefault(old, {})
            candidates[old][new] = candidates[old].get(new, 0) + 1

    result = {}

    for old_name, replacements in candidates.items():
        # Select the most frequently aligned replacement.
        new_name = max(
            replacements.items(),
            key=lambda item: item[1],
        )[0]

        result[old_name] = new_name

    return result


def recover_function_name(generated_code: str) -> str | None:
    code = re.sub(r"/\*.*?\*/|//[^\r\n]*", " ", generated_code, flags=re.DOTALL)
    opening_brace = code.find("{")
    signature = code[:opening_brace] if opening_brace >= 0 else code
    match = FUNCTION_DECLARATION_RE.search(signature)
    if not match:
        return None

    name = match.group("name").split("::")[-1]
    name = re.sub(r"\s*<.*$", "", name).strip()
    if not IDENTIFIER_RE.fullmatch(name) or name in C_KEYWORDS:
        return None
    return name


def process_request(model: RenameModel, request: dict, log_generated: bool = True,
        progress_callback=None) -> dict:
    # Accept either a training example or a Ghidra bridge request.
    
    if "input" in request:
        function = {}
        original_code = request["input"]
        variables = [
            {"id": name, "name": name}
            for name in request.get("input_params", [])
        ]
    else:
        function = request.get("function", {})
        original_code = function.get("decompilation", "")
        variables = request.get("variables", [])

    if not isinstance(original_code, str) or not original_code.strip():
        raise ValueError("Missing input code")
    custom_prompt = request.get("custom_prompt", "")
    if not isinstance(custom_prompt, str):
        raise ValueError("'custom_prompt' must be a string")

    record = {
        "input": original_code,
        "compiler": request.get("compiler"),
        "opt": request.get("opt"),
    }
    protected_symbols = []
    if function.get("user_defined", False):
        function_name = function.get("name")
        if isinstance(function_name, str) and function_name:
            protected_symbols.append({"kind": "function", "name": function_name})
    for variable in variables:
        if variable.get("user_defined", False) and isinstance(variable.get("name"), str):
            protected_symbols.append({
                "kind": "parameter" if variable.get("parameter", False) else "local variable",
                "name": variable["name"],
            })
    record["protected_symbols"] = protected_symbols

    messages = build_messages(
        record,
        task="dwarf",
        with_compiler=True,
        with_opt=True,
        include_answer=False,
        custom_prompt=custom_prompt,
    )

    if progress_callback is None:
        generated_code, inference_seconds = model.generate(
            messages, custom_prompt=custom_prompt
        )
    else:
        generated_code, inference_seconds = model.generate(
            messages, progress_callback=progress_callback, custom_prompt=custom_prompt
        )

    name_mapping = recover_variable_names(
        original_code,
        generated_code,
        variables,
    )

    if log_generated:
        print("GENERATED CODE:\n", generated_code, file=sys.stderr)
        print("NAME MAPPING:", name_mapping, file=sys.stderr)
        LOGGER.info("Model inference took %.3f seconds", inference_seconds)

    return {
        "function_name": (
            None if function.get("user_defined", False)
            else recover_function_name(generated_code)
        ),
        "inference_seconds": inference_seconds,
        "renames": [
            {"id": variable["id"], "name": name_mapping[variable["name"]]}
            for variable in variables
            if (
                not variable.get("user_defined", False) and
                variable["name"] in name_mapping
            )
        ]
    }


def write_progress_event(output_stream, progress: dict) -> None:
    event = {"event": "token_progress"}
    event.update(progress)
    output_stream.write(json.dumps(event) + "\n")
    output_stream.flush()


def serve_requests(model: RenameModel, input_stream, output_stream) -> None:
    output_stream.write(json.dumps({"ready": True}) + "\n")
    output_stream.flush()

    for request_text in input_stream:
        if not request_text.strip():
            continue
        response = process_request(
            model,
            json.loads(request_text),
            log_generated=False,
            progress_callback=lambda progress: write_progress_event(output_stream, progress),
        )
        output_stream.write(json.dumps(response) + "\n")
        output_stream.flush()


def main():
    check_gpu()
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", action="store_true")
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    try:
        if args.server:
            model = RenameModel(args.config)
            serve_requests(model, sys.stdin, sys.stdout)
            return

        # The Java bridge sends one JSON request through stdin.
        request_text = sys.stdin.read()

        if not request_text.strip():
            raise ValueError("No JSON request received on stdin")

        request = json.loads(request_text)
        print(json.dumps(request, indent=2), file=sys.stderr)

        model = RenameModel(args.config)
        response = process_request(
            model,
            request,
            progress_callback=lambda progress: write_progress_event(sys.stdout, progress),
        )

        # stdout contains progress events followed by the Java bridge response.
        sys.stdout.write(json.dumps(response))
        sys.stdout.write("\n")
        sys.stdout.flush()

    except Exception:
        LOGGER.exception("Rename request failed.")
        sys.exit(1)


if __name__ == "__main__":
    main()