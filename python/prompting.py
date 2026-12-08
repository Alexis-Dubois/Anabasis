from __future__ import annotations

import json
import re

SYSTEM_PROMPT = (
    "You are an expert reverse engineer. You make Ghidra decompiler output readable "
    "by recovering meaningful names, without changing what the code does."
)

INSTRUCTION = {
    "rename": (
        "Rewrite this Ghidra decompiled function with meaningful names for the function itself, "
        "the functions it calls, global variables and parameters. Keep every type, statement and "
        "comment exactly as it is; only replace names. Reply with the code only."
    ),
    "source": (
        "Recover the original C source code of this Ghidra decompiled function, with meaningful "
        "names for the function, its parameters and variables. Reply with the code only."
    ),
    "dwarf": (
        "Rewrite this Ghidra decompiled function as Ghidra would show it with full debug information: "
        "recover the function name, parameter and variable names, types, and structure field accesses, "
        "keeping the same control flow and statements. Reply with the code only."
    ),
}

OPT_FLAG = {"O0": "-O0", "O1": "-O1", "O2": "-O2", "O3": "-O3", "Os": "-Os", "Og": "-Og", "Oz": "-Oz"}


def context_header(rec: dict, with_compiler: bool = True, with_opt: bool = True) -> str:
    parts = []
    if with_compiler and rec.get("compiler"):
        parts.append(f"Compiler: {rec['compiler']}")
    if with_opt and rec.get("opt"):
        parts.append(f"Optimization: {OPT_FLAG.get(rec['opt'], rec['opt'])}")
    return "\n".join(parts)


def user_message(rec: dict, task: str = "dwarf", with_compiler: bool = True, with_opt: bool = True,
                 custom_prompt: str = "") -> str:
    header = context_header(rec, with_compiler, with_opt)
    code = rec["input"].rstrip("\n")
    instruction = INSTRUCTION[task]
    protected_symbols = rec.get("protected_symbols", [])
    if protected_symbols:
        constraints = [
            "Preserve these user-defined names exactly; do not rename or alter them:"
        ]
        for symbol in protected_symbols:
            constraints.append(
                "- {} name {}".format(
                    symbol["kind"],
                    json.dumps(symbol["name"], ensure_ascii=False),
                )
            )
        instruction += "\n\n" + "\n".join(constraints)
    body = f"{instruction}\n\n```c\n{code}\n```"
    if custom_prompt.strip():
        body += "\n\nAdditional user-provided context:\n" + custom_prompt.strip()
    return f"{header}\n\n{body}" if header else body


def assistant_message(rec: dict, task: str = "dwarf") -> str:
    code = (rec["source"] if task == "source" else rec["target"]).rstrip("\n")
    return f"```c\n{code}\n```"


def build_messages(rec: dict, task: str = "dwarf", with_compiler: bool = True, with_opt: bool = True,
                include_answer: bool = True, custom_prompt: str = "") -> list[dict]:
    msgs = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_message(
            rec, task, with_compiler, with_opt, custom_prompt
        )},
    ]
    if include_answer:
        msgs.append({"role": "assistant", "content": assistant_message(rec, task)})
    return msgs


_FENCE_RE = re.compile(r"```[a-zA-Z0-9+]*\n(.*?)```", re.DOTALL)


def extract_code(text: str) -> str:
    """Code contenu dans la première clôture ``` ; sinon le texte brut (sans <think>...)."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    m = _FENCE_RE.search(text)
    if m:
        return m.group(1).rstrip("\n") + "\n"
    # clôture ouverte mais jamais fermée (génération tronquée)
    i = text.find("```")
    if i >= 0:
        j = text.find("\n", i)
        return text[j + 1 :].rstrip("\n") + "\n" if j >= 0 else ""
    return text.strip("\n") + "\n"


# Format de LLM4Decompile-Ref (pseudocode Ghidra -> source), pour la comparaison demandée.
def llm4decompile_prompt(rec: dict) -> str:
    return f"# This is the assembly code:\n{rec['input'].rstrip()}\n# What is the source code?\n"


def apply_oracle_callees(rec: dict) -> dict:
    """Variante « renommage ascendant » : les callees sont supposés déjà renommés (noms de référence
    injectés dans l'entrée) ; il reste à prédire la fonction propre, les globales et les paramètres.
    Retourne une copie de l'enregistrement avec `input` et `mapping` ajustés."""
    from .align import apply_mapping
    from .ctokens import symbol_class

    callees = {s: n for s, n in rec["mapping"].items() if symbol_class(s) == "func" and s != rec.get("own_symbol")}
    if not callees:
        return rec
    out = dict(rec)
    out["input"] = apply_mapping(rec["input"], callees)
    out["mapping"] = {s: n for s, n in rec["mapping"].items() if s not in callees}
    out["oracle_callees"] = len(callees)
    return out


def reveal_callees(rec: dict, fraction: float, rng) -> dict:
    """Variante d'entraînement du renommage ascendant : une fraction des callees est déjà nommée dans
    l'entrée (comme le fera le plugin en traitant les feuilles d'abord). La cible ne change pas : le
    modèle apprend à recopier les noms fournis et à nommer le reste en s'appuyant dessus.
    fraction = 0 : entrée inchangée ; 1 : tous les callees nommés (= apply_oracle_callees)."""
    from .align import apply_mapping
    from .ctokens import symbol_class

    callees = [s for s in rec["mapping"] if symbol_class(s) == "func" and s != rec.get("own_symbol")]
    chosen = {s: rec["mapping"][s] for s in callees if rng.random() < fraction}
    if not chosen:
        return rec
    out = dict(rec)
    out["input"] = apply_mapping(rec["input"], chosen)
    out["revealed_callees"] = len(chosen)
    return out
