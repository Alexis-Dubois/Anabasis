# Anabasis

Anabasis is a Ghidra extension that suggests clearer names for functions, parameters, and local
variables from decompiler output. It does not change data types or structure layouts.

## Build from source

With JDK 17 and Ghidra installed, run `.\gradlew.bat buildExtension` on Windows or
`./gradlew buildExtension` on Linux/macOS. The extension ZIP is created in `dist`.

## Install

1. Install the Anabasis extension ZIP using Ghidra's **File > Install Extensions**.
2. Restart Ghidra.
3. In CodeBrowser, open **File > Configure**, enable **AnabasisPlugin** under **Miscellaneous**,
   and apply the change.

If the Anabasis actions or options do not appear, confirm the plugin is enabled in the CodeBrowser
tool and restart Ghidra after installing the extension.

## Model setup

The Anabasisv3 fine-tuned adapter must be present before the first run. Download the repository
contents from [Hugging Face](https://huggingface.co/Alexis-Dubois/Anabasisv3/tree/main) into
`python/model/finetune/Anabasisv3`. From the project root, install the Hugging Face CLI if needed
and download the files:

```text
python -m pip install -U huggingface_hub
hf download Alexis-Dubois/Anabasisv3 --local-dir python/model/finetune/Anabasisv3
```

## First use

The first run downloads and prepares the Python runtime and base model. An internet connection and
several gigabytes of free disk space are required. Anabasis currently supports 64-bit Windows and
Linux systems with a compatible NVIDIA GPU.

## Use Anabasis

Open a program in CodeBrowser and choose an action from **Tools**:

- **Anabasis this function** — rename the function at the cursor.
- **Anabasis changed functions** — process functions with user-defined symbol changes since their
  last Anabasis run.
- **Anabasis all functions** — process all defined functions in the program.

The changed-functions action records a baseline the first time Anabasis runs. Existing user-defined
names are considered changed once, so they can be processed on the first run. Later, changes to
user-defined function names, signatures, parameters, and local names are detected.

Batch actions show progress and let you stop after the current function. Completed work is kept;
run the action again to resume. Save the Ghidra program to keep its progress between sessions.

## Settings

Open **Edit > Tool Options > Anabasis**:

- **Model** — optionally set the compiler and optimization level if known. These provide context
  to the model. The Python entry point is for users running a custom Anabasis script.
- **Rename Behavior** — **Let Anabasis overwrite user's changes** allows Anabasis to replace names
  marked **User Defined**. It is off by default; leave it off to protect manual names.

Anabasis only renames symbols. It does not update data types, structure layouts, or function
behavior.

## For developers

### Architecture

- `src/main/java/AnabasisPlugin.java` provides the Ghidra actions, options, decompilation,
  single-function and batch workflows, and batch progress/checkpoint handling. It sends a
  function's decompilation and symbol metadata to the Python bridge, then applies returned names
  in a Ghidra transaction. User-defined names are protected by default, and conflicting variable
  names are resolved before they are applied.
- `src/main/java/PythonVariableBridge.java` locates the bundled Python entry point, prepares a
  private Python environment under `~/.ghidra/anabasis`, and manages communication with Python.
  Batch jobs keep one Python server running so the model is loaded once; requests and responses
  use newline-delimited JSON on standard input/output.
- `python/rename.py` loads the configured base model and fine-tuned adapter, generates a
  decompiler-style result, and aligns generated identifiers with variables known to Ghidra. It
  returns only the proposed function and variable names; Java remains responsible for changing
  the program.
- `python/prompting.py` builds model prompts. Model and adapter settings are in
  `python/configs/Anbasisv3.json`.

### Developing and testing

Build the installable extension with `.\gradlew.bat buildExtension` on Windows, or
`./gradlew buildExtension` on Linux/macOS. To run the Python unit tests, go to the `python`
directory and run `python -m unittest test_rename.py` (with the project's Python dependencies
installed). The tests exercise request processing, generated-name recovery, and the server
protocol.
